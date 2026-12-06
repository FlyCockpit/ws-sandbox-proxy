/**
 * How a visitor gets an account on this server, read from the public
 * `appConfig` (packages/api/src/routers/index.ts) and from whether this tab
 * holds a pool invitation (lib/pool-invite.ts). The landing page, the header,
 * sign-in and `/signup` all branch on this one value so they always tell the
 * same story.
 *
 * - `invite`: the visitor opened a pool invitation link, whose secret is held
 *   in memory. Sign-up is open to the invited address whatever the server's
 *   sign-up setting, and the person must reopen the link after verifying.
 * - `open`: anyone can create an account (effective `signupEnabled`).
 * - `bootstrap`: sign-up is closed except for the addresses in `ADMIN_EMAILS`,
 *   which become administrators via email-verified `/signup` (SMTP enabled),
 *   and no active administrator exists yet.
 * - `setup`: no active administrator exists yet and the server is ready for
 *   the browser `/$lang/setup` flow using the one-time `[bootstrap]` log token
 *   (no SMTP or CLI required).
 * - `closed`: invite-only; an administrator creates accounts or sends a pool
 *   invitation. `/signup` shows a closed card instead of a form.
 */
type BootstrapSetupState = "available" | "expired" | null;
export type SignupMode = "invite" | "open" | "bootstrap" | "setup" | "closed";

type SignupConfig = {
  signupEnabled?: boolean;
  adminBootstrapSignupEnabled?: boolean;
  bootstrapSetupState?: BootstrapSetupState;
  emailEnabled?: boolean;
};

export function signupMode(config: SignupConfig, hasPoolInvite = false): SignupMode {
  if (hasPoolInvite) return "invite";
  const hasBootSetup =
    config.bootstrapSetupState === "available" || config.bootstrapSetupState === "expired";
  const smtpSignupAvailable =
    config.emailEnabled === true &&
    (config.signupEnabled === true || config.adminBootstrapSignupEnabled === true);
  if (hasBootSetup && !smtpSignupAvailable) {
    return "setup";
  }
  if (config.signupEnabled === true) return "open";
  if (config.adminBootstrapSignupEnabled === true) return "bootstrap";
  return "closed";
}

/** Whether this mode has a sign-up form to send the visitor to. */
export function signupOffered(mode: SignupMode): boolean {
  return mode !== "closed";
}
