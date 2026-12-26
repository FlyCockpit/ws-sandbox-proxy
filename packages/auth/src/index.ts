import prisma from "@wssp/db";
import { AccountDeletionConflictError, requestAccountDeletion } from "@wssp/db/account-deletion";
import { LastAdminError } from "@wssp/db/admin-governance";
import { withAuthorityChange } from "@wssp/db/authority";
import { ADMIN_EMAILS, env, resolveAppName } from "@wssp/env/server";
import {
  isEmailConfigured,
  renderResetPassword,
  renderTwoFactorOtp,
  renderVerifyEmail,
  sendEmail,
} from "@wssp/mailer";
import { betterAuth } from "better-auth";
import { APIError, createAuthMiddleware, getSession, isAPIError } from "better-auth/api";
import { deleteSessionCookie } from "better-auth/cookies";
import { admin, deviceAuthorization, twoFactor } from "better-auth/plugins";
import { adminInvitePlugin } from "./admin-invite-verification";
import { resolveAuthCookieConfig } from "./cookie-config.js";
import {
  afterCredentialCommit,
  passwordChangeRevocationTarget,
  revokeCredentialsAfterPasswordChange,
  revokePasswordResetLinks,
} from "./credential-revocation.js";
import { dispatchAuthEmail } from "./email-dispatch.js";
import {
  DISABLED_BETTER_AUTH_PATHS,
  deviceIssuanceGuard,
  deviceVerificationUri,
  requireDeviceLoginScope,
} from "./host-device-login-scope.js";
import { refuseUnprovedUserUpdate, refuseVerifiedUserCreation } from "./mailbox-proof-policy.js";
import { resolveMcpPlugins } from "./mcp-plugins";
import { withCleanClientName } from "./oauth-client-name.js";
import { createPasswordChangeGuard } from "./password-change-guard.js";
import { createPasswordPepper } from "./password-pepper.js";
import { PASSWORD_MAX_LENGTH, PASSWORD_MIN_LENGTH } from "./password-policy.js";
import { createPasswordResetAdapter } from "./password-reset-adapter.js";
import {
  fencePasswordSessionAfter,
  fencePasswordSessionBefore,
  recordTwoFactorChallenge,
} from "./password-sign-in-fence.js";
import {
  confirmPasswordWriteLocked,
  guardPasswordAccountCreate,
  guardPasswordAccountUpdate,
  passwordChangePreExistingResetLinkIds,
} from "./password-write-lock.js";
import {
  notifySessionOwners,
  notifySessionRevocations,
  sessionRevocationsFor,
} from "./session-revocation-scope.js";
import { resolveSignupLocale } from "./signup-locale.js";
import { signupAdmission } from "./signup-policy";
import {
  markUserCreatedInRequest,
  neutralizeSignUpResponse,
  SIGN_UP_EMAIL_PATH,
} from "./signup-response.js";
import { createTerminalAuthHooks } from "./terminal-hooks.js";
import {
  resolveTwoFactorImageUrl,
  resolveTwoFactorIssuer,
  TWO_FACTOR_ALLOW_PASSWORDLESS_ENROLLMENT,
  withTwoFactorTotpImage,
} from "./two-factor-policy.js";
import {
  getAllowedUserCreationMode,
  getUserCreationBlockReason,
  runWithAllowedUserCreation,
} from "./user-creation-policy.js";
import { refuseInvalidUserName } from "./user-name-policy.js";
import { withVerificationCallback } from "./verification-callback.js";

const terminalHooks = createTerminalAuthHooks(async (headers, disableCache) =>
  auth.api.getSession({
    headers,
    query: { disableCookieCache: disableCache, disableRefresh: true },
  }),
);

const passwordChangeGuard = createPasswordChangeGuard(async (headers) =>
  auth.api.getSession({ headers, query: { disableRefresh: true } }),
);

const isCrossOrigin = !!env.CORS_ORIGIN;
const cookieConfig = resolveAuthCookieConfig({
  betterAuthUrl: env.BETTER_AUTH_URL,
  nodeEnv: env.NODE_ENV,
  isCrossOrigin,
});

// Better-Auth emits "user input failed validation" cases (wrong password, unknown
// email, unverified email, etc.) at level=error. Those are normal end-user mistakes,
// not server faults — downgrade them to warn so production error dashboards stay
// signal-y. Anything we don't recognize keeps its original level.
const USER_INPUT_ERROR_PATTERN =
  /invalid (password|email|credentials|token|otp|two[- ]?factor)|user not found|email not verified|password is incorrect|account not found|failed to verify|already exists|too many (requests|attempts)/i;

const twoFactorIssuer = resolveTwoFactorIssuer(resolveAppName());
const twoFactorImageUrl = resolveTwoFactorImageUrl(env.BETTER_AUTH_URL, env.CORS_ORIGIN);
// Better Auth 1.7.29's `twoFactor()` passes only `options.totpOptions` to its
// TOTP sub-plugin (not top-level `options.issuer`), so `/two-factor/get-totp-uri`
// reads `totpOptions.issuer || ctx.context.appName`. Supply the same normalized
// issuer on both surfaces so enable and URI retrieval never drift or fall back
// to "Better Auth"; `digits: 6, period: 30` also pins the defaults matched by
// `matchedTotpSteps` in `./terminal-proof.ts`.
const twoFactorTotpOptions = {
  digits: 6 as const,
  period: 30,
  issuer: twoFactorIssuer,
};

export const passwordPepper = createPasswordPepper({
  secret: env.BETTER_AUTH_SECRET,
  previousSecret: env.BETTER_AUTH_SECRET_PREVIOUS,
});

export const auth = betterAuth({
  database: createPasswordResetAdapter(
    prisma.$extends({
      query: {
        user: {
          update: ({ args, query }) => {
            const change = () =>
              query({ ...args, where: { ...args.where, deletionRequestedAt: null } });
            if (
              !["banned", "banExpires", "role", "twoFactorEnabled", "deletionRequestedAt"].some(
                (key) => key in args.data,
              )
            )
              return change();
            const ownerId = args.where.id;
            if (typeof ownerId !== "string") {
              throw new Error("Authority-affecting user.update requires a single string id.");
            }
            return withAuthorityChange({ ownerId }, change);
          },
          updateMany: ({ args, query }) => {
            const change = () =>
              query({ ...args, where: { ...args.where, deletionRequestedAt: null } });
            const touchesAuthority = [
              "banned",
              "banExpires",
              "role",
              "twoFactorEnabled",
              "deletionRequestedAt",
            ].some((key) => key in args.data);
            if (!touchesAuthority) return change();
            if (typeof args.where?.id !== "string") {
              throw new Error("Authority-affecting user.updateMany requires a single string id.");
            }
            return withAuthorityChange({ ownerId: args.where.id }, change);
          },
        },
        // Third-party client names are cleaned, never refused (oauth-client-name.ts).
        oauthClient: {
          create: ({ args, query }) => query({ ...args, data: withCleanClientName(args.data) }),
          update: ({ args, query }) => query({ ...args, data: withCleanClientName(args.data) }),
          updateMany: ({ args, query }) => query({ ...args, data: withCleanClientName(args.data) }),
          upsert: ({ args, query }) =>
            query({
              ...args,
              create: withCleanClientName(args.create),
              update: withCleanClientName(args.update),
            }),
          createMany: ({ args, query }) =>
            query({
              ...args,
              data: Array.isArray(args.data)
                ? args.data.map((row) => withCleanClientName(row))
                : withCleanClientName(args.data),
            }),
        },
        // C53: sign-out, revocation and ban delete session rows. Long-lived
        // browser sockets of the rows' OWNERS re-read their session on this
        // signal (it carries no authority; a missed one only waits for the
        // periodic re-read). The adapter's `where` is `{ token: { equals } }`
        // or `{ userId: { equals } }`, so the owners are resolved before the
        // delete (session-revocation-scope.ts, C53-CC-2).
        session: {
          delete: async ({ args, query }) => {
            const deleted = await query(args);
            if (typeof deleted?.userId === "string" && typeof deleted?.id === "string")
              afterCredentialCommit(() =>
                notifySessionRevocations([{ userId: deleted.userId, sessionId: deleted.id }]),
              );
            else
              afterCredentialCommit(() =>
                notifySessionOwners(typeof deleted?.userId === "string" ? [deleted.userId] : null),
              );
            return deleted;
          },
          deleteMany: async ({ args, query }) => {
            const scopes = await sessionRevocationsFor(args.where);
            const deleted = await query(args);
            afterCredentialCommit(() => notifySessionRevocations(scopes));
            return deleted;
          },
        },
      },
    }),
  ),

  logger: {
    log(level, message, ...args) {
      const effective =
        level === "error" && USER_INPUT_ERROR_PATTERN.test(message) ? "warn" : level;
      if (effective === "error") console.error(`[auth] ${message}`, ...args);
      else if (effective === "warn") console.warn(`[auth] ${message}`, ...args);
      else if (effective === "info") console.info(`[auth] ${message}`, ...args);
    },
  },

  trustedOrigins: isCrossOrigin ? [env.CORS_ORIGIN!, env.BETTER_AUTH_URL] : [env.BETTER_AUTH_URL],
  user: {
    additionalFields: {
      createdViaPoolInviteBy: { type: "string", required: false, input: false, returned: false },
      createdViaPoolInviteId: { type: "string", required: false, input: false, returned: false },
      // Surface the Prisma `User.locale` column on the typed session so the
      // web app can read `session.user.locale` (and the i18n hook can sync it
      // into i18next). Default mirrors the Prisma `@default("en-US")` so a
      // pre-existing user that hasn't picked a locale yet reads as en-US.
      locale: {
        type: "string",
        required: false,
        defaultValue: "en-US",
        input: false, // not settable via signUp/updateUser; goes through the dedicated procedure
      },
      operationalAlerts: {
        type: "boolean",
        required: false,
        defaultValue: true,
        input: false,
      },
    },
  },
  emailAndPassword: {
    password: { hash: passwordPepper.hash, verify: passwordPepper.verify },
    enabled: true,
    requireEmailVerification: true,
    // ./password-policy.ts: the new-password forms read the same numbers.
    minPasswordLength: PASSWORD_MIN_LENGTH,
    maxPasswordLength: PASSWORD_MAX_LENGTH,
    // A reset ends standing access: whoever else is signed in (a stolen
    // password, an administrator's temporary one) is signed out.
    revokeSessionsOnPasswordReset: true,
    // Sessions alone do not revoke SDK/CLI, agent or OAuth credentials.
    // The before-hook already revokes sessions and credentials atomically.
    // Sweep ALL sessions and credentials again after the password commit,
    // catching sign-ins that landed in the pre-sweep/write gap. Failures log and rethrow.
    onPasswordReset: async ({ user }) => {
      // Token/password/temporary-state cleanup has committed in the adapter.
      // Sweep again to catch authority minted while that transaction was open.
      await revokeCredentialsAfterPasswordChange(user.id, { revokeSessions: true });
    },
    sendResetPassword: ({ user, url }): Promise<void> => {
      // Same locale-resolution dance as sendVerificationEmail: Better-Auth's
      // callback `user` is typed against the base user shape, so `locale`
      // (an additionalField) isn't on it. Fetch the row via Prisma so the
      // reset email routes through the recipient's preferred locale (the
      // renderer falls back to en-US for any unsupported / missing value).
      //
      // `url` already points at Better-Auth's /api/auth/reset-password/:token
      // endpoint, which validates the token and redirects to the `redirectTo`
      // passed by the client (the web /$lang/reset-password page) with
      // `?token=` appended (or `?error=INVALID_TOKEN` on a bad token).
      //
      // The lookup and SMTP send run on the background dispatcher (below):
      // response timing must not reveal whether the address has an account.
      dispatchAuthEmail({
        label: "password_reset",
        run: async () => {
          const row = await prisma.user.findUnique({
            where: { id: user.id },
            select: { locale: true },
          });
          const { subject, html } = renderResetPassword({
            url,
            locale: row?.locale ?? "en-US",
          });
          await sendEmail({
            to: user.email,
            subject,
            html,
          });
        },
      });
      // Better-Auth awaits this hook: resolve immediately (the dispatch above
      // already runs detached) so the response never waits on SMTP.
      return Promise.resolve();
    },
  },
  emailVerification: {
    sendVerificationEmail: ({ user, url }): Promise<void> => {
      // Better-Auth's `additionalFields` are present at runtime but the
      // sendVerificationEmail callback's `user` is typed against the base
      // user shape — `locale` isn't on it. Fetch the row via Prisma so the
      // recipient's preferred locale routes through to the renderer (which
      // falls back to en-US for any unsupported / missing value).
      //
      // The lookup, render and SMTP send run on the background dispatcher
      // (./email-dispatch.ts): response timing must not reveal whether the
      // address has an account.
      dispatchAuthEmail({
        label: "email_verification",
        run: async () => {
          const row = await prisma.user.findUnique({
            where: { id: user.id },
            select: { locale: true },
          });
          const { subject, html } = renderVerifyEmail({
            // `url` points at Better-Auth's /api/auth/verify-email endpoint, which
            // validates the token and then redirects to the `callbackURL` query
            // param — defaulting to `/` if nobody sets one. Rewrite it here (rather
            // than at each call site) so every verification email, whatever
            // triggered it, lands on the web /$lang/verify-email page with either a
            // confirmation or Better-Auth's `?error=` code.
            // CORS_ORIGIN is the web app's origin when it is served from a
            // different host than this API. Passing it makes the callback absolute
            // so the emailed link lands on the app, not on the API hostname.
            url: withVerificationCallback(url, row?.locale, env.CORS_ORIGIN),
            locale: row?.locale ?? "en-US",
          });
          await sendEmail({
            to: user.email,
            subject,
            html,
          });
        },
      });
      // Better-Auth awaits this hook: resolve immediately (the dispatch above
      // already runs detached) so the response never waits on SMTP.
      return Promise.resolve();
    },
    sendOnSignUp: true,
    // `requireEmailVerification` above rejects a correct password on an
    // unverified account. Without this, that rejection is a dead end: the
    // original link expires after an hour and nothing re-sends it. The login
    // form additionally links to /$lang/verify-email for the case where the
    // re-sent mail doesn't arrive either.
    sendOnSignIn: true,
  },
  secret: env.BETTER_AUTH_SECRET,
  baseURL: env.BETTER_AUTH_URL,
  session: {
    // session:30d, refresh every 1d
    expiresIn: 60 * 60 * 24 * 30,
    updateAge: 60 * 60 * 24,
    // Route guards and identity checks must see revocations and role changes
    // on the next request, including requests carrying previously issued caches.
    cookieCache: {
      enabled: false,
    },
  },
  advanced: {
    // Emit `__Host-better-auth.*` on HTTPS/production (Secure, Path=/, no Domain)
    // and plain `better-auth.*` on plain-HTTP dev/test (./cookie-config.ts).
    ...cookieConfig,
  },
  // Better-Auth ships its own rate limiter, enabled by default in production
  // only. We turn it OFF and rely on the Redis-backed limiters in
  // `apps/server/src/rate-limit.ts`, which cover the same routes. This is a
  // consolidation, not a removal.
  //
  // Why: the built-in limiter defaults to `storage: "memory"` and keys on
  // `${ip}|${path}`. Two problems compound in a real deployment.
  //   1. Memory storage is per-process, so the effective limit multiplies by
  //      replica count and resets on every deploy.
  //   2. Its IP resolution returns null when `X-Forwarded-For` carries more
  //      than one entry and no `trustedProxies` is configured — the normal
  //      case behind Render or any two-hop proxy. The key then degenerates to
  //      the literal string "no-trusted-ip", SHARED BY EVERY CLIENT. Its
  //      built-in rule of 3 sign-ins per 10s would then apply to the whole
  //      deployment at once: a self-inflicted outage that is also no defense,
  //      announced by a single startup warning.
  // The limiters in apps/server are Redis-backed (correct across replicas,
  // survive deploys), key on the app's own proxy-aware `resolveClientIp`, and
  // are tunable via RATE_LIMIT_* env vars. Running both would double-count
  // and make 429s impossible to attribute.
  //
  // If you re-enable this, configure `advanced.ipAddress.trustedProxies` AND
  // a `secondaryStorage` first — the defaults are not safe behind a proxy.
  rateLimit: { enabled: false },
  hooks: {
    before: createAuthMiddleware(async (ctx) => {
      const expected =
        ctx.path === "/get-session" || ctx.path === "/sign-out"
          ? null
          : ctx.headers?.get("X-Expected-User");
      // Pinned 1.7.29: /update-user's sessionMiddleware accepts cookie cache
      // and setSessionCookie renews it. Check the signed token against the
      // durable row before any session-bearing write, including plugin paths.
      if (!isAnonymousAuthPath(ctx.path) && !isReadAuthRequest(ctx)) {
        const token = await ctx.getSignedCookie(
          ctx.context.authCookies.sessionToken.name,
          ctx.context.secret,
        );
        if (token) {
          const live = await ctx.context.internalAdapter
            .findSession(token)
            .catch((error: unknown) => {
              if (!expected) throw error;
              throw new APIError("SERVICE_UNAVAILABLE", {
                code: "SESSION_UNAVAILABLE",
                message: "Session verification unavailable",
              });
            });
          if (!live || live.session.expiresAt.getTime() <= Date.now()) {
            deleteSessionCookie(ctx);
            // The HTTP router catches before-hook errors outside dispatch's
            // header merger; carry the expiry cookies on the error itself.
            throw new APIError("UNAUTHORIZED", { message: "Session expired" }, ctx.responseHeaders);
          }
          ctx.context.session = live;
        }
      }
      if (expected) {
        const cookieHeaders = new Headers(ctx.headers ?? ctx.request?.headers);
        cookieHeaders.delete("authorization");
        const session =
          ctx.context.session ??
          (await getSession()({
            ...ctx,
            headers: cookieHeaders,
            method: "GET",
            asResponse: false,
            returnHeaders: false,
            returnStatus: false,
            query: {},
          }).catch(() => {
            throw new APIError("SERVICE_UNAVAILABLE", {
              code: "SESSION_UNAVAILABLE",
              message: "Session verification unavailable",
            });
          }));
        if (session?.user.id && session.user.id !== expected) {
          throw new APIError("CONFLICT", {
            code: "IDENTITY_CHANGED",
            message: "Document identity changed",
          });
        }
      }
      if (
        (ctx.path === SIGN_UP_EMAIL_PATH || ctx.path === "/update-user") &&
        ctx.body &&
        typeof ctx.body === "object"
      ) {
        // Refuse a name with controls before any lookup, so sign-up answers a
        // bad name the same way for a free and a registered address (the
        // database hooks below stay the backstop for every other writer).
        refuseInvalidUserName(ctx.body as { name?: unknown });
      }
      if (ctx.path === "/reset-password") {
        // Mirror the pinned endpoint's token lookup and strict expiry comparison.
        const token = ctx.body?.token || ctx.query?.token;
        if (typeof token === "string" && token) {
          try {
            const verification = await ctx.context.internalAdapter.findVerificationValue(
              `reset-password:${token}`,
            );
            if (verification && !(verification.expiresAt < new Date())) {
              await revokeCredentialsAfterPasswordChange(verification.value, {
                revokeSessions: true,
              });
              // A later failure before the password write leaves sessions and
              // credentials revoked, with the unchanged password/link retryable.
            }
          } catch {
            throw new APIError("SERVICE_UNAVAILABLE", {
              message:
                "We couldn't finish securing your account. Nothing was changed — try the link again.",
            });
          }
        }
      }
      if (ctx.path === "/two-factor/enable" && ctx.body && typeof ctx.body === "object") {
        // Better Auth prioritizes an optional request-body `issuer` over the
        // plugin option on `/two-factor/enable`. Enforce the server's canonical
        // normalized display name so callers cannot inject a slug or raw label.
        Object.assign(ctx.body, { issuer: twoFactorIssuer });
      }
      await deviceIssuanceGuard(ctx);
      await terminalHooks.before(ctx);
      return passwordChangeGuard.before(ctx);
    }),
    after: createAuthMiddleware(async (ctx) => {
      // Sign-up answers byte-identically for a free and a registered address,
      // so it is no account-existence oracle (signup-response.ts).
      if (ctx.path === SIGN_UP_EMAIL_PATH) {
        return neutralizeSignUpResponse(ctx, {
          signupEnabled: async () => (await signupAdmission(ctx.path, ctx.body)).signupEnabled,
        });
      }
      await terminalHooks.after(ctx);
      // Every successful password change kills the reset links already stored
      // when `/change-password` completed its owner-lock snapshot transaction
      // (the change leaves no session for their bearer, but each link would
      // still reset the password again). A link whose insert acquired the owner
      // lock after that snapshot is excluded from the exact-ID set and
      // survives. Links run before the main sweep with their own retry budget:
      // the links still die when that sweep exhausts its retries. A rejected
      // change (APIError) never reaches this.
      let linksRevocationError: unknown;
      if (
        ctx.path === "/change-password" &&
        isRecordContext(ctx.context.returned) &&
        typeof ctx.context.returned.user?.id === "string" &&
        ctx.context.returned.user.id.length > 0
      ) {
        try {
          await revokePasswordResetLinks(ctx.context.returned.user.id, {
            resetLinkIds: passwordChangePreExistingResetLinkIds(),
          });
        } catch (error) {
          // The links sweep has logged SECURITY and exhausted its own retries.
          // Hold the error and still run the main sweep below: an exhausted
          // links sweep must never starve the sign-out of other sessions,
          // machine credentials and OAuth grants (both sweeps share one
          // independent budget each, in either direction). Rethrown after the
          // committed change's remaining post-commit work, so the failure
          // still surfaces.
          linksRevocationError = error;
        }
      }
      const revocationTarget = passwordChangeRevocationTarget({
        path: ctx.path,
        body: ctx.body,
        returned: ctx.context.returned,
      });
      if (revocationTarget)
        await revokeCredentialsAfterPasswordChange(revocationTarget.userId, {
          keepSessionToken: revocationTarget.keepSessionToken,
        });
      if (ctx.path !== "/reset-password") await passwordChangeGuard.after(ctx);
      if (linksRevocationError !== undefined) throw linksRevocationError;
      if (
        (ctx.path === "/two-factor/enable" || ctx.path === "/two-factor/get-totp-uri") &&
        ctx.context.returned &&
        typeof ctx.context.returned === "object" &&
        !isAPIError(ctx.context.returned) &&
        !(ctx.context.returned instanceof Response) &&
        "totpURI" in ctx.context.returned &&
        typeof ctx.context.returned.totpURI === "string"
      ) {
        return ctx.json({
          ...ctx.context.returned,
          totpURI: withTwoFactorTotpImage(ctx.context.returned.totpURI, twoFactorImageUrl),
        });
      }
    }),
  },
  disabledPaths: [...DISABLED_BETTER_AUTH_PATHS],
  plugins: [
    adminInvitePlugin,
    ...resolveMcpPlugins({ enabled: env.MCP_ENABLED ?? true, baseUrl: env.BETTER_AUTH_URL }),
    admin({
      defaultRole: "user",
    }),
    twoFactor({
      issuer: twoFactorIssuer,
      totpOptions: twoFactorTotpOptions,
      allowPasswordless: TWO_FACTOR_ALLOW_PASSWORDLESS_ENROLLMENT,
      // Email OTP as a second factor — only wired when SMTP is configured.
      // TOTP + backup codes always remain available regardless.
      //
      // Caveat (documented, mitigated elsewhere): Better-Auth's send-otp
      // endpoint catches a thrown/rejected sendOTP and still returns
      // { status: true } (otp/index.ts) — it will NOT surface an SMTP failure to
      // the caller. The login challenge therefore preflights SMTP reachability
      // via `auth.verifyEmailTransport` (→ mailer `verifyTransport()`) before
      // claiming a code was sent. Here we just do the real send and let a
      // failure throw so it is logged server-side.
      ...(isEmailConfigured()
        ? {
            otpOptions: {
              // Hash codes at rest rather than storing them in plaintext
              // (Better-Auth's default).
              storeOTP: "hashed" as const,
              sendOTP: async ({
                user,
                otp,
              }: {
                user: { id: string; email: string };
                otp: string;
              }) => {
                // additionalFields like `locale` aren't on the callback's typed
                // user shape — fetch the row so the code email is localized
                // (renderer falls back to en-US for missing/unsupported values).
                const row = await prisma.user.findUnique({
                  where: { id: user.id },
                  select: { locale: true },
                });
                const { subject, html } = renderTwoFactorOtp({
                  otp,
                  locale: row?.locale ?? "en-US",
                });
                await sendEmail({ to: user.email, subject, html });
              },
            },
          }
        : {}),
    }),
    deviceAuthorization({
      verificationUri: deviceVerificationUri(env.BETTER_AUTH_URL, env.CORS_ORIGIN),
      expiresIn: "30m",
      interval: "5s",
      onDeviceAuthRequest: requireDeviceLoginScope,
      schema: { deviceCode: { modelName: "deviceCode" } },
    }),
  ],
  databaseHooks: {
    account: {
      create: {
        before: async (account, context) => guardPasswordAccountCreate(account, context),
        after: async () => confirmPasswordWriteLocked({ hash: passwordPepper.hash }),
      },
      update: {
        before: async (data) => guardPasswordAccountUpdate(data),
        after: async () => confirmPasswordWriteLocked({ hash: passwordPepper.hash }),
      },
    },
    session: {
      create: {
        before: async (session, context) => fencePasswordSessionBefore(session, context),
        after: async (session, context) => fencePasswordSessionAfter(session, context),
      },
    },
    verification: {
      create: { after: async (verification) => recordTwoFactorChallenge(verification) },
    },
    user: {
      delete: {
        before: async (user) => {
          try {
            await requestAccountDeletion(user.id);
            return false;
          } catch (error) {
            if (error instanceof LastAdminError)
              throw new APIError("CONFLICT", { message: error.message });
            if (error instanceof AccountDeletionConflictError) {
              throw new APIError("CONFLICT", { blockers: error.kinds });
            }
            throw error;
          }
        },
      },
      // Mailbox proof stays Better Auth's verify-email link: no Better Auth
      // write creates a verified user, changes an address, or sets
      // `emailVerified` outside /verify-email (mailbox-proof-policy.ts).
      update: {
        before: async (data, context) => {
          refuseUnprovedUserUpdate(data, context);
          refuseInvalidUserName(data);
        },
      },
      create: {
        before: async (user, context) => {
          refuseVerifiedUserCreation(user);
          refuseInvalidUserName(user);
          const email = user.email?.toLowerCase();
          const creationMode = getAllowedUserCreationMode();
          // Runs after Better Auth validation/password hashing on HTTP and direct API.
          // Bad/missing invite credentials follow the ordinary disabled-signup path.
          const { invitation, signupEnabled } = await signupAdmission(context?.path, context?.body);
          const blockReason = invitation
            ? await runWithAllowedUserCreation("pool-invite", () =>
                getUserCreationBlockReason({ signupEnabled }),
              )
            : getUserCreationBlockReason({ signupEnabled });
          if (blockReason) {
            throw new Error(blockReason);
          }
          const locale = resolveSignupLocale(context?.headers);
          // ADMIN_EMAILS promotion is only for the explicit email/password
          // bootstrap path wrapped by the server signup guard. Never infer it
          // from emailVerified claims.
          if (creationMode === "admin-bootstrap" && email && ADMIN_EMAILS.has(email)) {
            return {
              data: {
                ...user,
                locale,
                role: "admin",
              },
            };
          }
          return {
            data: {
              ...user,
              locale,
              // Caller-supplied provenance is never accepted, including when signup is open.
              createdViaPoolInviteBy: invitation?.ownerUserId ?? null,
              createdViaPoolInviteId: invitation?.id ?? null,
            },
          };
        },
        // Unless this fired, the sign-up after-hook answers a closed sign-up
        // with the same 422 a free address gets (signup-response.ts).
        after: async (_user, context) => markUserCreatedInRequest(context),
      },
    },
  },
});

export type Session = typeof auth.$Infer.Session;

/**
 * A successful /change-password's `returned`: `{ user: { id } }`, never an
 * APIError (the same success shape `passwordChangeRevocationTarget` reads,
 * without requiring its token or revokeOtherSessions flag).
 */
function isRecordContext(returned: unknown): returned is { user: { id?: unknown } } {
  return (
    typeof returned === "object" &&
    returned !== null &&
    !isAPIError(returned) &&
    "user" in returned &&
    typeof (returned as { user: unknown }).user === "object" &&
    (returned as { user: unknown }).user !== null
  );
}

// These endpoints authenticate by mailbox proof, password, challenge, client
// credentials or bearer token rather than by a browser session.
function isAnonymousAuthPath(path: string): boolean {
  return (
    path.startsWith("/sign-in/") ||
    path.startsWith("/sign-up/") ||
    path.startsWith("/reset-password/") ||
    [
      "/sign-out",
      "/reset-password",
      "/accept-admin-invite",
      "/request-password-reset",
      "/device/code",
      "/device/token",
      "/oauth2/token",
      "/oauth2/introspect",
      "/oauth2/revoke",
      "/oauth2/userinfo",
    ].includes(path)
  );
}

function isReadAuthRequest(ctx: { path: string; method?: string; request?: Request }): boolean {
  // Direct auth.api dispatch does not fill in the endpoint's default method
  // before global hooks (dist/api/dispatch.mjs); HTTP supplies request.method.
  const configured = Object.values(auth.api).find((endpoint) => endpoint.path === ctx.path)?.options
    .method;
  const method =
    ctx.request?.method ?? ctx.method ?? (Array.isArray(configured) ? configured[0] : configured);
  return method === "GET" || method === "HEAD" || method === "OPTIONS";
}
