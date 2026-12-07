import { describe, expect, it } from "vitest";

import {
  FORCE_2FA_DEFAULTS,
  forcedTwoFactorSettingKeyForRole,
  isForcedTwoFactorEnabled,
  isTwoFactorRequirementSatisfied,
  isWithinTwoFactorEnrollmentGrace,
  resolveTwoFactorImageUrl,
  resolveTwoFactorIssuer,
  TWO_FACTOR_ALLOW_PASSWORDLESS_ENROLLMENT,
  TWO_FACTOR_ENROLLMENT_GRACE_MS,
  twoFactorEnrollmentGraceEndsAt,
  withTwoFactorTotpImage,
} from "./two-factor-policy";

const NOW = Date.UTC(2026, 0, 10, 12, 0, 0);

describe("forced-2FA defaults", () => {
  it("requires 2FA for internal users when the setting row is absent", () => {
    expect(isForcedTwoFactorEnabled("force2faInternalUsers", undefined)).toBe(true);
    expect(isForcedTwoFactorEnabled("force2faInternalUsers", null)).toBe(true);
  });

  it("leaves public users unforced when the setting row is absent", () => {
    expect(isForcedTwoFactorEnabled("force2faPublicUsers", undefined)).toBe(false);
  });

  it("lets an explicit false turn internal enforcement off", () => {
    expect(isForcedTwoFactorEnabled("force2faInternalUsers", "false")).toBe(false);
  });

  it("treats any non-true stored value as off", () => {
    expect(isForcedTwoFactorEnabled("force2faInternalUsers", "yes")).toBe(false);
    expect(isForcedTwoFactorEnabled("force2faPublicUsers", "true")).toBe(true);
  });

  it("pins the shipped defaults so a silent weakening shows up as a failing test", () => {
    expect(FORCE_2FA_DEFAULTS).toEqual({
      force2faInternalUsers: true,
      force2faPublicUsers: false,
    });
  });

  it("routes admins to the internal key and everyone else to the public key", () => {
    expect(forcedTwoFactorSettingKeyForRole("admin")).toBe("force2faInternalUsers");
    expect(forcedTwoFactorSettingKeyForRole("editor,admin")).toBe("force2faInternalUsers");
    expect(forcedTwoFactorSettingKeyForRole("user")).toBe("force2faPublicUsers");
    expect(forcedTwoFactorSettingKeyForRole(undefined)).toBe("force2faPublicUsers");
  });
});

describe("enrollment grace window", () => {
  it("requires a credential password before TOTP enrollment", () => {
    expect(TWO_FACTOR_ALLOW_PASSWORDLESS_ENROLLMENT).toBe(false);
  });

  it("runs for 24 hours from account creation", () => {
    expect(TWO_FACTOR_ENROLLMENT_GRACE_MS).toBe(24 * 60 * 60 * 1000);
    expect(twoFactorEnrollmentGraceEndsAt(new Date(NOW))).toBe(
      NOW + TWO_FACTOR_ENROLLMENT_GRACE_MS,
    );
  });

  it("accepts a Date, an ISO string, or epoch milliseconds", () => {
    const expected = NOW + TWO_FACTOR_ENROLLMENT_GRACE_MS;
    expect(twoFactorEnrollmentGraceEndsAt(new Date(NOW).toISOString())).toBe(expected);
    expect(twoFactorEnrollmentGraceEndsAt(NOW)).toBe(expected);
  });

  it("has no grace for a missing or unreadable createdAt (fails closed)", () => {
    expect(twoFactorEnrollmentGraceEndsAt(null)).toBeNull();
    expect(twoFactorEnrollmentGraceEndsAt(undefined)).toBeNull();
    expect(twoFactorEnrollmentGraceEndsAt("not a date")).toBeNull();
    expect(isWithinTwoFactorEnrollmentGrace(null, NOW)).toBe(false);
  });

  it("ends exactly at the boundary", () => {
    const createdAt = NOW - TWO_FACTOR_ENROLLMENT_GRACE_MS;
    expect(isWithinTwoFactorEnrollmentGrace(createdAt, NOW - 1)).toBe(true);
    expect(isWithinTwoFactorEnrollmentGrace(createdAt, NOW)).toBe(false);
  });
});

describe("isTwoFactorRequirementSatisfied", () => {
  const justSignedUp = { createdAt: new Date(NOW - 60_000), twoFactorEnabled: false };
  const established = { createdAt: new Date(NOW - 30 * 86_400_000), twoFactorEnabled: false };

  it("allows an unenrolled user inside the grace window", () => {
    expect(isTwoFactorRequirementSatisfied(justSignedUp, true, NOW)).toBe(true);
  });

  it("rejects an unenrolled user past the grace window", () => {
    expect(isTwoFactorRequirementSatisfied(established, true, NOW)).toBe(false);
  });

  it("allows an enrolled user regardless of the window", () => {
    expect(
      isTwoFactorRequirementSatisfied({ ...established, twoFactorEnabled: true }, true, NOW),
    ).toBe(true);
  });

  it("allows an unenrolled user when the policy does not apply to them", () => {
    expect(isTwoFactorRequirementSatisfied(established, false, NOW)).toBe(true);
  });
});

describe("resolveTwoFactorIssuer", () => {
  it("preserves the default and custom deployment display names verbatim", () => {
    expect(resolveTwoFactorIssuer("WS Sandbox Proxy")).toBe("WS Sandbox Proxy");
    expect(resolveTwoFactorIssuer("Acme Sandboxes")).toBe("Acme Sandboxes");
  });

  it("strips Key URI colons, control characters, and extra whitespace", () => {
    expect(resolveTwoFactorIssuer("  Acme:   Prod\r\nSandboxes  ")).toBe("Acme Prod Sandboxes");
  });

  it("falls back to the product display name when normalization yields an empty string", () => {
    expect(resolveTwoFactorIssuer("")).toBe("WS Sandbox Proxy");
    expect(resolveTwoFactorIssuer("   ")).toBe("WS Sandbox Proxy");
    expect(resolveTwoFactorIssuer(":::")).toBe("WS Sandbox Proxy");
  });
});

describe("resolveTwoFactorImageUrl", () => {
  it("resolves /pwa-512x512.png against BETTER_AUTH_URL when same-origin", () => {
    expect(resolveTwoFactorImageUrl("https://sandbox.kapic.io")).toBe(
      "https://sandbox.kapic.io/pwa-512x512.png",
    );
    expect(resolveTwoFactorImageUrl("https://sandbox.kapic.io/api/auth/")).toBe(
      "https://sandbox.kapic.io/pwa-512x512.png",
    );
  });

  it("prefers the public web origin (CORS_ORIGIN) on split-origin deployments", () => {
    expect(resolveTwoFactorImageUrl("https://api.example.test", "https://app.example.test")).toBe(
      "https://app.example.test/pwa-512x512.png",
    );
  });

  it("returns undefined for blank or non-http(s) origins", () => {
    expect(resolveTwoFactorImageUrl("")).toBeUndefined();
    expect(resolveTwoFactorImageUrl("javascript:alert(1)")).toBeUndefined();
    expect(resolveTwoFactorImageUrl("not a url")).toBeUndefined();
  });
});

describe("withTwoFactorTotpImage", () => {
  const baseUri =
    "otpauth://totp/WS%20Sandbox%20Proxy:owner%40example.test?secret=JBSWY3DPEHPK3PXP&issuer=WS%20Sandbox%20Proxy&digits=6&period=30";

  it("appends a URL-encoded image query parameter while preserving issuer label and %20 encoding", () => {
    const out = withTwoFactorTotpImage(baseUri, "https://sandbox.kapic.io/pwa-512x512.png");
    expect(out).toBe(`${baseUri}&image=https%3A%2F%2Fsandbox.kapic.io%2Fpwa-512x512.png`);
    const parsed = new URL(out);
    expect(decodeURIComponent(parsed.pathname)).toBe("/WS Sandbox Proxy:owner@example.test");
    expect(parsed.searchParams.get("issuer")).toBe("WS Sandbox Proxy");
    expect(parsed.searchParams.get("image")).toBe("https://sandbox.kapic.io/pwa-512x512.png");
  });

  it("replaces an existing image parameter without duplicating it", () => {
    const withOld = `${baseUri}&image=https%3A%2F%2Fold.example.test%2Fold.png`;
    const out = withTwoFactorTotpImage(withOld, "https://sandbox.kapic.io/pwa-512x512.png");
    const parsed = new URL(out);
    expect(parsed.searchParams.getAll("image")).toEqual([
      "https://sandbox.kapic.io/pwa-512x512.png",
    ]);
  });

  it("leaves non-totp URIs and invalid image URLs untouched", () => {
    expect(withTwoFactorTotpImage(baseUri, undefined)).toBe(baseUri);
    expect(withTwoFactorTotpImage(baseUri, "javascript:alert(1)")).toBe(baseUri);
    const hotp = "otpauth://hotp/WS%20Sandbox%20Proxy:owner%40example.test?secret=ABC";
    expect(withTwoFactorTotpImage(hotp, "https://sandbox.kapic.io/pwa-512x512.png")).toBe(hotp);
  });
});
