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
 * Concurrency and queued backlog are both bounded so a slow/unreachable SMTP
 * server cannot pile up unbounded sockets or closures in memory.
 *
 * Nothing here observes the recipient: task failures and drops are logged with
 * the fixed task label and error NAME only — never the email address, the URL
 * (reset/verification URLs carry single-use tokens) or any other task value.
 */

interface DispatchedEmailTask {
  readonly label: string;
  run: () => Promise<void>;
}

/** Maximum number of background auth-email tasks running concurrently. */
export const DEFAULT_MAX_CONCURRENT = 8;

/** Maximum number of tasks waiting behind the concurrency cap before shedding load. */
export const DEFAULT_MAX_QUEUED = 256;

const active = new Set<Promise<void>>();
const queue: DispatchedEmailTask[] = [];

/** How long `drainAuthEmails` waits for in-flight and queued tasks before giving up. */
const DRAIN_TIMEOUT_MS = 10_000;

function logFailure(label: string, error: unknown): void {
  // `error.name` is a closed set (TypeError, AbortError, ...). The message is
  // NOT included: SMTP errors embed the recipient address.
  const name = error instanceof Error ? error.name : typeof error;
  console.error(`[auth] ${label} email dispatch failed (${name}); mail not sent.`);
}

function logQueueOverflow(label: string): void {
  console.warn(
    `[auth] ${label} email dispatch dropped (pending queue full at ${DEFAULT_MAX_QUEUED}); mail not sent.`,
  );
}

function pumpQueue(): void {
  while (active.size < DEFAULT_MAX_CONCURRENT && queue.length > 0) {
    const next = queue.shift();
    if (!next) break;
    startTask(next);
  }
}

function startTask(task: DispatchedEmailTask): void {
  let promise: Promise<void>;
  try {
    promise = task.run();
  } catch (error) {
    promise = Promise.reject(error);
  }
  const running = promise
    .catch((error: unknown) => logFailure(task.label, error))
    .finally(() => {
      active.delete(running);
      pumpQueue();
    });
  active.add(running);
}

/**
 * Hand an already-composed email task to the background dispatcher. Returns
 * immediately — the caller's HTTP response no longer waits on SMTP — while
 * concurrency and pending backlog stay bounded and tracked for
 * `drainAuthEmails`. Excess tasks beyond `DEFAULT_MAX_QUEUED` are dropped with
 * a sanitized warning without rejecting the caller; task rejections are logged
 * by error name and never propagate as unhandled rejections.
 */
export function dispatchAuthEmail(task: DispatchedEmailTask): void {
  if (active.size < DEFAULT_MAX_CONCURRENT) {
    startTask(task);
    return;
  }
  if (queue.length >= DEFAULT_MAX_QUEUED) {
    logQueueOverflow(task.label);
    return;
  }
  queue.push(task);
}

/**
 * Resolve once every active and queued task (including queued waves and tasks
 * enqueued while draining) has settled, or after `timeoutMs` overall,
 * whichever comes first. Never rejects: a hung SMTP send must not turn
 * graceful shutdown into a crash. Used by graceful shutdown and by tests that
 * assert on delivered mail.
 */
export async function drainAuthEmails(timeoutMs = DRAIN_TIMEOUT_MS): Promise<void> {
  pumpQueue();
  if (active.size === 0 && queue.length === 0) return;
  if (timeoutMs <= 0) return;

  let timedOut = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<void>((resolve) => {
    timer = setTimeout(() => {
      timedOut = true;
      resolve();
    }, timeoutMs);
    // Graceful shutdown may not hold the 25s watchdog open for a hung send.
    timer.unref?.();
  });

  try {
    while (!timedOut && (active.size > 0 || queue.length > 0)) {
      pumpQueue();
      if (active.size === 0) break;
      await Promise.race([Promise.allSettled([...active]), deadline]);
    }
  } finally {
    clearTimeout(timer);
  }
}

/** Test hook: number of active + queued tasks not yet settled. */
export function pendingAuthEmailCount(): number {
  return active.size + queue.length;
}
