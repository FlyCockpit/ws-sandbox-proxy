import { SUPPORTED_LOCALES } from "@wssp/config/locales";
import prisma from "@wssp/db";
import { verifyTransport } from "@wssp/mailer";
import { z } from "zod";

import { protectedProcedure, publicProcedure } from "../index";
import { createProcedureBudget } from "../lib/procedure-budget";

function passwordCapabilities({ hasPasswordCredential }: { hasPasswordCredential: boolean }) {
  return {
    canChangePassword: hasPasswordCredential,
  };
}

/**
 * One "email me a code" click is one point. 5 / 600 s covers that click, a
 * couple of retries when SMTP is flaky (the reason the preflight exists), and
 * a colleague or two behind shared egress — while cutting what one anonymous
 * IP can extract from the shared `/rpc` limiter's 100/min (~6,000 SMTP
 * handshakes per hour) to 30.
 *
 * Fail-CLOSED, per the procedure-budget contract: fail-open is "never for
 * spend, mail, or unbounded writes", and each uncached point here opens a real
 * outbound SMTP connection and confirms to an anonymous caller that email is
 * configured. Apply the doc's ten-minute test: losing this bucket for ten
 * minutes during a Redis blip would hand an anonymous client exactly the
 * unbounded SMTP-probe surface this budget exists to close. The availability
 * cost is contained — the web login caller catches any thrown error and
 * degrades to `{ ok: false }`, the user is told the code
 * could not be sent, and TOTP verification keeps working for the outage.
 * Like the other strict limiters it carries no insurance backstop: a
 * per-process ceiling is not a real bound across a scaled fleet, and here it
 * would be precisely the thing letting SMTP probes through.
 */
const consumeVerifyEmailTransportBudget = createProcedureBudget({
  keyPrefix: "rl:auth-verify-email-transport",
  points: 5,
  durationSeconds: 600,
  failClosed: true,
  overBudgetMessage: (retryAfterSeconds) =>
    `Too many email code requests. Try again in ${retryAfterSeconds}s.`,
  unavailableMessage:
    "Email delivery check is temporarily unavailable. Please try again in a moment.",
  unavailableLog: "[auth] verifyEmailTransport limiter unavailable, failing closed:",
});

/**
 * Keyed on the resolved client IP. `resolveClientIp` never returns undefined —
 * when it cannot identify a caller it returns the literal string `"unknown"`,
 * which is truthy — so compare against the sentinel, not truthiness. There
 * is no client input to fall back on, so unidentifiable callers share one
 * `ip:unknown` bucket. For an outbound-mail budget that is the safe direction: they are
 * metered together instead of each getting a fresh bucket, and the coarser
 * IP-keyed `rpcLimiter` on `/rpc/*` is in front of them either way.
 */
export function verifyEmailTransportBudgetKey(clientIp: string | undefined): string {
  if (clientIp && clientIp !== "unknown") return `ip:${clientIp}`;
  return "ip:unknown";
}

/**
 * Process-local verdict cache for the SMTP probe. Every
 * `verifyEmailTransport` call used to pay a full SMTP handshake against the
 * app's own configured host, so the login page's preflight could be turned
 * into a steady stream of outbound connections by anyone who can reach the
 * public procedure (the per-IP budget caps that, but a fleet of IPs or a
 * NAT-heavy network still multiplied handshakes). One probe now answers for
 * the whole process for 60 s — long enough to collapse bursts, short enough
 * that a fixed-or-broken SMTP config is reflected within a minute.
 *
 * `false` verdicts are cached too: an unreachable host would otherwise be
 * re-probed on every call, which is exactly the traffic this cache exists to
 * bound. Rejections are NEVER cached — the real `verifyTransport` never
 * rejects (it reports `false` instead), but a future transport that can
 * throw must not pin a stale failure (or hide a fresh success) behind the
 * TTL, and the next caller gets a real retry.
 */
const VERIFY_TRANSPORT_CACHE_MS = 60_000;

let verifyTransportCache: { ok: boolean; expiresAt: number } | undefined;
let verifyTransportInflight: PromiseLike<boolean> | undefined;

/**
 * `now` is injectable so tests can walk the clock past the TTL without
 * fake-timer bookkeeping around the router client.
 */
export async function verifyEmailTransportCached(now = Date.now()): Promise<boolean> {
  const cached = verifyTransportCache;
  if (cached && now < cached.expiresAt) return cached.ok;

  // Single-flight: concurrent callers arriving while a probe is still running
  // share its promise, so a burst of logins costs ONE SMTP handshake, not one
  // per caller. The shared promise is never mutated afterwards, so nobody can
  // observe another caller's rejection.
  verifyTransportInflight ??= (async () => {
    try {
      const ok = await verifyTransport();
      verifyTransportCache = { ok, expiresAt: Date.now() + VERIFY_TRANSPORT_CACHE_MS };
      return ok;
    } finally {
      verifyTransportInflight = undefined;
    }
  })();

  return verifyTransportInflight;
}

/** Test hook: the cache is module state, so sequential tests must reset it. */
export function resetVerifyEmailTransportCacheForTests(): void {
  verifyTransportCache = undefined;
  verifyTransportInflight = undefined;
}

export const authRouter = {
  /**
   * Whether the signed-in user may change a password-bearing credential.
   * Selects only an existence signal — never the password hash.
   */
  passwordCapabilities: protectedProcedure.handler(async ({ context }) => {
    const passwordCredential = await prisma.account.findFirst({
      where: {
        userId: context.session.user.id,
        providerId: "credential",
        password: { not: null },
      },
      select: { id: true },
    });

    return passwordCapabilities({
      hasPasswordCredential: passwordCredential !== null,
    });
  }),

  /**
   * Delivery-aware preflight for the email-OTP second factor. The login
   * challenge calls this BEFORE `authClient.twoFactor.sendOtp()` because
   * Better-Auth's send-otp endpoint swallows `sendOTP` failures and always
   * returns success — so without this check a user could be told "code sent"
   * when SMTP is unreachable.
   *
   * Public: the caller is mid-2FA (password verified, but no full session yet),
   * so a protected procedure can't be used. Each UNCACHED call makes the server
   * open a real SMTP connection against the app's OWN configured host — and
   * tells an anonymous caller whether email is configured — so it carries its
   * own procedure budget (see {@link consumeVerifyEmailTransportBudget}) rather
   * than relying on the shared `/rpc` limiter, and the verdict itself is shared
   * process-wide for 60 s via {@link verifyEmailTransportCached} so bursts cost
   * one handshake. Returns `{ ok }` rather than throwing so the client can
   * branch cleanly.
   */
  verifyEmailTransport: publicProcedure.handler(async ({ context }) => {
    await consumeVerifyEmailTransportBudget(verifyEmailTransportBudgetKey(context.clientIp));
    return { ok: await verifyEmailTransportCached() };
  }),
  /**
   * Persist the signed-in user's preferred UI locale. Called silently from
   * the LanguageSwitcher when an authenticated user picks a language so the
   * choice follows them across devices.
   *
   * Authenticated only. The session-derived `user.locale` is consumed by
   * `useUserLocaleSync()` on the next session refresh.
   */
  updateLocale: protectedProcedure
    .input(z.object({ locale: z.enum(SUPPORTED_LOCALES) }))
    .handler(async ({ input, context }) => {
      await prisma.user.update({
        where: { id: context.session.user.id },
        data: { locale: input.locale },
      });
      return { success: true };
    }),
};
