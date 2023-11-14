/**
 * Background dispatch for auth emails (password reset, address verification).
 *
 * Better-Auth calls `sendResetPassword` / `sendVerificationEmail` synchronously
 * in the HTTP handler. SMTP latency then lands on the response, and an
 * attacker measuring response times can tell whether an address has an
 * account: unknown addresses skip the mail entirely, known ones pay a
 * database locale lookup plus a network send. Dispatching the composed task
 * in the background keeps every response on the same (no-email) code path,
 * so timing no longer reveals account existence.
 *
 * Nothing here observes the recipient: task failures are logged with the
 * error's NAME only — never the email address, the URL (reset/verification
 * URLs carry single-use tokens) or any other task value.
 */

interface DispatchedEmailTask {
  readonly label: string;
  run: () => Promise<void>;
}

const pending = new Set<Promise<void>>();

/** How long `drainAuthEmails` waits for in-flight tasks before giving up. */
const DRAIN_TIMEOUT_MS = 10_000;

function logFailure(label: string, error: unknown): void {
  // `error.name` is a closed set (TypeError, AbortError, ...). The message is
  // NOT included: SMTP errors embed the recipient address.
  const name = error instanceof Error ? error.name : typeof error;
  console.error(`[auth] ${label} email dispatch failed (${name}); mail not sent.`);
}

/**
 * Hand an already-composed email task to the background dispatcher. Returns
 * immediately — the caller's HTTP response no longer waits on SMTP — while
 * the task's promise is tracked for `drainAuthEmails`. A rejection is logged
 * by error name and never propagates to the caller or as an unhandled
 * rejection.
 */
export function dispatchAuthEmail(task: DispatchedEmailTask): void {
  const running = task
    .run()
    .catch((error: unknown) => logFailure(task.label, error))
    .finally(() => {
      pending.delete(running);
    });
  pending.add(running);
}

/**
 * Resolve once every task dispatched so far has settled (or been logged), or
 * after `timeoutMs`, whichever comes first. Never rejects: a hung SMTP send
 * must not turn graceful shutdown into a crash. Used by graceful shutdown and
 * by tests that assert on delivered mail.
 */
export async function drainAuthEmails(timeoutMs = DRAIN_TIMEOUT_MS): Promise<void> {
  if (pending.size === 0) return;
  await Promise.race([
    Promise.allSettled([...pending]),
    new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, timeoutMs);
      // Graceful shutdown may not hold the 25s watchdog open for a hung send.
      timer.unref?.();
    }),
  ]);
}

/** Test hook: number of tasks not yet settled. */
export function pendingAuthEmailCount(): number {
  return pending.size;
}
