/** Server-only OTP evidence, using exactly the plugin's public crypto/OTP exports. */
import { timingSafeEqual } from "node:crypto";
import { createOTP } from "@better-auth/utils/otp";
import type { TerminalFactor } from "@wssp/db/terminal-proof";
import { type SecretConfig, symmetricDecrypt } from "better-auth/crypto";

export async function matchedTotpSteps(
  factor: TerminalFactor,
  code: string,
  key: string | SecretConfig,
  at: number,
): Promise<number[]> {
  const secret = await symmetricDecrypt({ key, data: factor.secret });
  const otp = createOTP(secret, { digits: 6, period: 30 });
  const k = Math.floor(at / 30_000);
  const counters = [k - 1, k, k + 1].filter((counter) => counter >= 0);
  const codes = await Promise.all(counters.map((counter) => otp.hotp(counter)));
  // Compare EVERY candidate, including the rare equal-code adjacent steps.
  const candidate = Buffer.from(/^\d{6}$/.test(code) ? code : "------");
  return counters.filter((_, i) => timingSafeEqual(candidate, Buffer.from(codes[i]!)));
}

type SessionCookieNames = {
  sessionToken?: { name: string };
  sessionData?: { name: string };
};

function isChunkedCookie(name: string, base: string): boolean {
  if (!name.startsWith(`${base}.`)) return false;
  return /^\d+$/.test(name.slice(base.length + 1));
}

export function hasSessionCookies(headers: Headers, authCookies?: SessionCookieNames): boolean {
  const tokenName = authCookies?.sessionToken?.name;
  const dataName = authCookies?.sessionData?.name;
  return (headers.get("cookie") ?? "").split(";").some((pair) => {
    const name = pair.trim().split("=", 1)[0] ?? "";
    if (tokenName || dataName) {
      if (tokenName && name === tokenName) return true;
      if (dataName && (name === dataName || isChunkedCookie(name, dataName))) return true;
      return false;
    }
    return /^(?:__Host-)?(?:better-auth|better_auth)\.session_(?:token|data)(?:\.\d+)?$/.test(name);
  });
}
