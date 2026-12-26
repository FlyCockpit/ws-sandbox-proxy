import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { describe, expect, it } from "vitest";

// Fail closed on every changed/new reference, including computed proof claims.
// Each hash covers the COMPLETE reviewed source, not just a matching line.
const digest = (source: string) => createHash("sha256").update(source).digest("hex");
const reviewed: Record<string, string> = {
  "packages/db/src/terminal-proof.ts":
    "237f60137936aeaabd690be1365540e1f6e609f68240e6665bd29d733fc5f71e",
  "packages/api/src/sandbox/host-terminal-tickets.ts":
    "ec42d2b5527551376ad0e4d2fc882414e1cf4ee93fddb6a3c88d8f39baa00bc3",
  // Reviewed 12-06 (rel11-wssp): passes ctx.context.authCookies to hasSessionCookies for __Host- cookies; emailVerified read unchanged.
  "packages/auth/src/terminal-hooks.ts":
    "bf4b4b4c2fb714b5af88c6e071ba70ec68980f58ad3c00ab886d201ea4967905",
  // Pool invitations: acceptance and its preview require (read) a verified email.
  // Reviewed 11-26 (e2e5-fups): listPoolShares counts contributed hosts and the pool host-policy read; the emailVerified reads are unchanged, read only.
  // Reviewed 12-08 (login-wssp-1208): adds resolveUsablePoolRefs (fenced pool read for `wssp login --pools`); the emailVerified reads are unchanged, read only.
  // Reviewed 12-08 (build-wssp-1208): only `readableMembers` became an export (reused by the
  // template-build placement view); the emailVerified reads are unchanged, read only.
  // Reviewed 12-13 (b5mcp-wssp-1212): graph writes hold the grantees whose selected pool grants they remove; the emailVerified reads are unchanged, read only.
  "packages/api/src/sandbox/services/sharing.ts":
    "d18ac0b39250ee92637489545a275cd1b22d99c6bd0ba4a7b2bce66748b634cb",
  "apps/web/src/hooks/use-admin-navigation.ts":
    "edda6b0dc1e47f7ce522201510c3d5a4e16c14de20fc3d5652b2ee94eb39235e",
  // Reviewed 11-26 (home-nav): decideRootLanding removed; the emailVerified reads are unchanged, read only.
  "apps/web/src/lib/route-session-access.ts":
    "052afb3730c95ca4bee2ea7baea3a5f1ca35dd5aa712595c755452ed8e21cc7f",
  // Reviewed 11-26 (home-nav): root landing probe replaced by a session-cookie presence hint
  // (no session read); the session projection's emailVerified copy is unchanged, read only.
  // Reviewed 11-26 (identity-cache): a JSDoc points to resolveRouteSession; emailVerified copy unchanged, read only.
  // Reviewed 12-06 (rel11-wssp): SESSION_TOKEN_COOKIES switched to __Host-better-auth.session_token; emailVerified copy unchanged, read only.
  "apps/web/src/server/auth-session.ts":
    "8899923cfd8396255257f5fc6a195abcd72d94812204680d21a54322aed898a8",
  // Reviewed 11-26 (wssp-fix phase B): pending-state staticData added; the emailVerified reads are unchanged, read only.
  // Reviewed 11-26 (home-nav): the continue link targets APP_HOME; comment-only emailVerified mention unchanged.
  // Reviewed 11-27 (tpl-polish-final): gated pending/invalid descriptions without resend; comment-only emailVerified mention unchanged.
  "apps/web/src/routes/$lang/_app/verify-email.tsx":
    "66d0271366b99f489af54e88a7c565840ca5643c1edb028c72e831abf85a598e",
  // Reviewed 11-26 (wssp-fix): the unverified pill reads `user.emailVerified` only.
  // Reviewed 11-26 (viewport-pass): row/badge class names only; the emailVerified read is unchanged, read only.
  // Reviewed 11-26 (tpl-e2e5-fups lane C): invite "Email language" select and the archive Undo toast; the emailVerified read is unchanged, read only.
  // Reviewed 11-26 (e2e5-fups): the invite's temporary password uses the masked secret panel; the emailVerified read is unchanged, read only.
  // Reviewed 12-10 (bidiweb-wssp-1210): name, email and ban reason render as bidi isolates (BidiText); the emailVerified read is unchanged, read only.
  // Reviewed 12-10 (names-wssp-1210): the invite name field uses the shared display-text check (translated message); the emailVerified read is unchanged, read only.
  // Reviewed 12-11 (uiux16-wssp-1210): Admin users reorganizes list, invite and confirmation UI. The unverified pill still reads emailVerified; this page adds no proof writer.
  "apps/web/src/components/admin/admin-users-page.tsx":
    "f77876f16898646621c47406bb6c6f53d7988bcd8ac8d6475fbdc7e6e837940a",
  "apps/worker/src/operational-alerts.ts":
    "c60c93d8c519bfb0a69f84a088a27b57799a4f7e368070a872d7673cc9497d59",
  // Reviewed 11-24: comment only (sign-up answers are address-independent).
  // Reviewed 12-06 (boot-wssp-1206): adds `{ enabled }` gate (disabled without SMTP); comment-only mention unchanged.
  "apps/server/src/signup-gate.ts":
    "fc117c1f1b2d0ca6093507dcf6215a86116d3b13b4fd93e3866a876cbbc3d1c0",
  // Reviewed 12-06 (boot-wssp-1206): widens lockAdminGovernance tx parameter type; emailVerified read unchanged.
  "packages/db/src/admin-governance.ts":
    "1f5613fd606572bf46ee2956b08467f48c740df5edf631390b6a4e12bdff1c78",
  // Reviewed 11-23: adds the temporary-password guard to hooks.before/after and
  // revokeSessionsOnPasswordReset; no mailbox proof input or write.
  // Reviewed 11-24: adds the neutral sign-up after-hook and a user.create.after
  // mark (signup-response.ts); no mailbox proof input or write.
  // Password pepper supplies hash and verify callbacks; mailbox proof is unchanged.
  // Reviewed 11-27 (e2e5-fups T1): password length limits read from ./password-policy.ts (12 / 128, unchanged); no mailbox proof input or write.
  // Reviewed 11-27 (tpl-e2e5-fups r2): wires mailbox-proof-policy.ts as user.create.before
  // (first) and user.update.before; refusals only, no proof input or write.
  // Password recovery revokes standing credentials before and after reset; no mailbox proof input or write.
  // Round 3: durable session write checks and reset-link/temporary-password finalization; no mailbox proof input or write.
  // Reset-race: session/write fences and all-session post-sweep; mailbox proof unchanged.
  // Activation port: selective reset adapter preserves proof policy and defers session signals until commit.
  // Reviewed 11-27 (precut-signin-race): cookie cache disabled; mailbox proof configuration and writers unchanged.
  // Reviewed 12-06 (rel11-wssp): wires resolveAuthCookieConfig for __Host- cookies; mailbox proof configuration and writers unchanged.
  // Reviewed 12-06 (rel11-wssp): updates pinned Better Auth version comment to 1.7.29; mailbox proof unchanged.
  // Reviewed 12-07 (issuer-wssp-1207): passes resolveTwoFactorIssuer(resolveAppName()) to twoFactor({ issuer, totpOptions }), enforces it on /two-factor/enable, and attaches the deployment logo `image` parameter via withTwoFactorTotpImage in hooks.after; mailbox proof unchanged.
  // Reviewed 12-10 (names-wssp-1210): refuses names with control/direction characters (sign-up and update-user before-hook, user create/update database hooks) and cleans OAuth client names in the Prisma extension; mailbox proof configuration and writers unchanged.
  // Reviewed 12-25 (tpl-audit-backport): sendResetPassword and sendVerificationEmail
  // now dispatch their locale lookup + SMTP send through ./email-dispatch.ts in the
  // background (response timing must not reveal account existence); the callbacks are
  // no longer async and no mailbox proof input, writer or provider is added.
  // Reviewed 12-26 (reset-link-backport): every successful /change-password now also
  // revokes that account's still-unspent mailed reset links (revokePasswordResetLinks,
  // scoped by the exact pre-change owner-lock ID snapshot); mailbox proof unchanged.
  // Reviewed 12-26 (links-sweep isolation): the links sweep's exhaustion no longer
  // starves the main credential sweep — its error is rethrown after both post-commit
  // sweeps and the guard's flag clear have run.
  "packages/auth/src/index.ts": "53ad3046511f38c62b7b2a7aecc7f03e6f266fb9611e336c1a2eecab7d4e5a02",
  // Refusals only: no Better Auth create with emailVerified=true, no update carrying email,
  // no emailVerified write outside /verify-email. Writes nothing.
  // Activation: only mediates BA verify-email proof writes under PW -> owner,
  // with atomic reset-token deletion. Reset never writes mailbox proof.
  // Reviewed 12-06 (rel11-wssp): acquires owner fence before Better Auth 1.7.29's duplicate-reset deleteMany; activation/proof unchanged.
  // Reviewed 12-06 (boot-wssp-1206): serializes verified admin create and unverified->verified admin activation under lockAdminGovernance (490049 -> PW -> owner) and purges bootstrap/setup tokens; unverified signup leaves tokens intact; proof policy unchanged.
  // Reviewed 12-07 (flake-wssp-1207): notifies in-process bootstrap reminder listeners after committed admin activation/creation purges tokens; proof policy unchanged.
  // Reviewed 12-26 (reset-link-insert-lock): serializes reset-password:* verification inserts under the owner row lock (never password-write); mailbox proof unchanged.
  "packages/auth/src/password-reset-adapter.ts":
    "3a4885cf4628d3443ca8c269c211feb960ba4a799089e6acf6c3f5863b7b847f",
  "packages/auth/src/mailbox-proof-policy.ts":
    "b0f9738a039840e2abe1b026b768df4cc4d1d54dbaa3df7dd4d55875e9402c25",
  // Admin issuance, rotation and revocation write only Verification records.
  // The user list's emailVerified reference is a metadata projection.
  // Reviewed 12-13 (b5mcp-wssp-1212): account removal passes the admin authority-hold collector; mailbox proof unchanged.
  "packages/api/src/routers/users.ts":
    "76b3fdc34a39536dc0f9261793e4ee1ba9a9d0ddb2a254fb3b8ce00545911fbf",
  // Invite acceptance verifies a new account only by spending the current,
  // unexpired invite bearer in the same transaction as credential creation.
  "packages/auth/src/admin-invite-verification.ts":
    "219467c80bbea881de81ba949249776eea74a0de70230f8f2088be72bfb48b13",
  // App shell: reads the session's emailVerified to show admins their 2FA deadline (read only).
  // Reviewed 11-26 (wssp-fix): pending/error frames added; the emailVerified read is unchanged.
  // Reviewed 11-26 (wssp-fix phase B): pendingFrame staticData and the route content skeleton; the emailVerified read is unchanged, read only.
  // Reviewed 11-26 (home-nav): the gate writes the public session hint; the emailVerified read is unchanged, read only.
  // Reviewed 11-26 (identity-cache): the gate probes through resolveProtectedRouteSession; the emailVerified read is unchanged, read only.
  "apps/web/src/routes/$lang/_app/_auth.tsx":
    "1e1610631d0f0fafef95705f5a297437d46029576cb7eaee9b721d3a7001c5a0",
  // Webhooks: isAdminAccountAuthorized reads the gate snapshot's emailVerified (read only).
  // Reviewed 12-12 (authz-wssp-1212): session and 2FA policy re-read inside the effect transaction on the DB clock; the emailVerified read is unchanged, read only.
  "packages/api/src/lib/sensitive-session-two-factor-gate.ts":
    "2525771a11bc84064f2790678604acc52c646d06b2501fda6188a676e47b7077",
  // Webhook disable notice: selects emailVerified to skip unverified addresses (read only).
  "apps/worker/src/handlers/deliver-webhook.ts":
    "2aa4705a8815f360e7fe7cdbec2f67887ba88ef0cfe8a86c80507cf739fbb48e",
  "packages/api/src/lib/owner-device-session-gate.ts":
    "4bdd48a03e1b376842e83130e15f763b583eac0dc5b5e911d4c334797c4d26e4",
  // The host slug refusal adds a field issue. The emailVerified read is unchanged.
  "packages/api/src/lib/host-device-credential-access.ts":
    "8bcfe576f692d0bdb4eda0762c086f81fca4c96931681f65d82a28bb27fccea5",
  // `wssp login` mint: reads the owner's emailVerified for the credential policy (read only).
  // Reviewed 12-08 (login-wssp-1208): returns the approved expiresInDays; the emailVerified read is unchanged, read only.
  // Reviewed 12-08 (cli-wssp-1208): mints the approved template opt-in scopes; the emailVerified read is unchanged, read only.
  // Reviewed 12-09 (cliopt-wssp-1209): mints approved template-retire and credential opt-ins + live per-login allowlist (stored scope fence hidden from the mint result); the emailVerified read is unchanged, read only.
  // Stored grant validation preserves its error shape. The emailVerified read is unchanged.
  "packages/api/src/lib/user-login-credential-access.ts":
    "4be6f3e6cb6799e753a45aae56e821cfdba4b9040acaf8ed73048dc920f9788a",
  // First-admin bootstrap (`SETUP_KEY` claimFirstAdmin + boot-log `[bootstrap]`
  // claimBootstrapAdmin): the one non-Better-Auth writer. Creates the first
  // administrator with emailVerified=true on the word of the operator secret
  // (SETUP_KEY link or 256-bit boot-log token), only while no active
  // administrator exists under lockAdminGovernance, and never for an existing
  // account. Reviewed 12-06 (boot-wssp-1206).
  // Reviewed 12-07 (flake-wssp-1207): adds 5-minute unclaimed `[bootstrap]` notice reminder with SHARE lock on `"user"` and immediate scrub on claim/activation/expiry/shutdown; emailVerified write path unchanged.
  // Reviewed 12-25 (setup-email-taken): claimFirstAdmin's result splits `email_taken` out of `invalid_token` (pre-check and Prisma P2002 both map to it) so the setup page can show a distinct retryable 409; the emailVerified write path is unchanged.
  "packages/api/src/lib/admin-bootstrap.ts":
    "65312f87c4a1a2480258043b2f63cbd0171d9cb73a278a4c65d75db438443daf",
};
function unsafeProofWriters(source: string, reviewedDigest?: string) {
  if (/emailVerified|changeEmail|socialProviders/.test(source) && digest(source) !== reviewedDigest)
    return ["unreviewed mailbox proof reference or provider configuration"];
  return [];
}

const root = resolve(import.meta.dirname, "../../..");
function productionSources(directory: string): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    if (
      ["node_modules", "generated", "dist", ".turbo", "test", "testing", "test-utils"].includes(
        entry.name,
      )
    )
      return [];
    const path = join(directory, entry.name);
    if (entry.isDirectory()) return productionSources(path);
    return /\.(?:ts|tsx)$/.test(entry.name) && !/\.(?:test|spec)\.|routeTree\.gen/.test(entry.name)
      ? [path]
      : [];
  });
}

describe("verified mailbox writer inventory", () => {
  it("production mailbox proof is limited to the reviewed writers", () => {
    const failures = ["apps", "packages", "scripts"]
      .flatMap((dir) => productionSources(join(root, dir)))
      .flatMap((path) =>
        unsafeProofWriters(readFileSync(path, "utf8"), reviewed[relative(root, path)]).map(
          (finding) => `${relative(root, path)}: ${finding}`,
        ),
      );
    expect(failures).toEqual([]);
  });
  it.each([
    "adapter.updateUser(id, { emailVerified: true })",
    "prisma.user.update({ data: { emailVerified: true } })",
    "prisma.user.create({ data: { emailVerified: claims.verified } })",
    "user.emailVerified = true",
    'user["emailVerified"] = true',
    "const config = { socialProviders: { google: {} } }",
    "const config = { user: { changeEmail: { enabled: true } } }",
  ])("rejects injected unsafe writer/provider: %s", (source) =>
    expect(unsafeProofWriters(source)).not.toEqual([]),
  );
  it("distinguishes projections, filters and copies from proof", () => {
    const source =
      "const USER_SELECT = { emailVerified: true }; const recipientWhere = { emailVerified: true }; const view = { emailVerified: user.emailVerified };";
    expect(unsafeProofWriters(source, digest(source))).toEqual([]);
    expect(
      unsafeProofWriters(
        `${source} adapter.updateUser(id, { emailVerified: true })`,
        digest(source),
      ),
    ).not.toEqual([]);
  });
  it("keeps mailbox verification required and has no caller/admin proof input", () => {
    const config = readFileSync(join(root, "packages/auth/src/index.ts"), "utf8");
    expect(config).toMatch(/requireEmailVerification:\s*true/);
    expect(config).not.toMatch(/sendVerificationEmail:\s*false/);
  });
});
// Real HTTP/direct mailbox-proof and scoped-invite adapter coverage: signup-policy.pg.test.ts.
