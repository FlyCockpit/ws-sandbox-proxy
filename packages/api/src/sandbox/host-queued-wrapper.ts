const quote = (value: string) => `'${value.replaceAll("'", "'\\''")}'`;
// Returned text for the person to review and type; never executed by this service.
const WRAPPER_SCRIPT =
  'if command -v sudo >/dev/null 2>&1; then sudo -k >/dev/null 2>&1; fi; /bin/sh -c "$1"; s=$?; if command -v sudo >/dev/null 2>&1; then sudo -k >/dev/null 2>&1; fi; exit $s';
/** Everything before the quoted command: one line, its quotes balanced, no comment. */
const WRAPPER_PREFIX = `env -u SUDO_ASKPASS -u BASH_ENV -u ENV /bin/sh -c ${quote(WRAPPER_SCRIPT)} wssp-queued `;
/** One single-quoted shell word whose only `'` are the `'\''` escapes `quote` writes. */
const QUOTED_WORD = /^'(?:[^']|'\\'')*'$/;

/** A person types this into their own terminal. No trailing newline. */
export function queuedHostCommandWrapper(command: string): string {
  return `${WRAPPER_PREFIX}${quote(command)}`;
}

/**
 * Whether `text` is exactly a wrapper `queuedHostCommandWrapper` returns. The
 * browser pre-types only such text (ADR-006): every line break in it lies in
 * the final single-quoted word, so even a shell that ignored bracketed paste
 * would read the line breaks as part of that word and wait for Enter.
 */
export function isQueuedHostCommandWrapper(text: string): boolean {
  return text.startsWith(WRAPPER_PREFIX) && QUOTED_WORD.test(text.slice(WRAPPER_PREFIX.length));
}
