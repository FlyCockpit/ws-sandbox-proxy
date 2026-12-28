//! Operator warnings of the runtime (a DNS hint that is off, a stub that
//! cannot recover). The binary routes them into its log
//! ([`set_diagnostic_sink`]), whose writer redacts, escapes and frames them
//! like every other event; without a sink (tests, the dev binaries) they go
//! to stderr escaped (`char::escape_debug`), never as raw terminal text.

use std::sync::OnceLock;

static SINK: OnceLock<fn(&str)> = OnceLock::new();

/// Route runtime warnings to `sink` (once; later calls are ignored).
pub fn set_diagnostic_sink(sink: fn(&str)) {
    let _ = SINK.set(sink);
}

/// One runtime warning.
pub(crate) fn warn(message: std::fmt::Arguments<'_>) {
    let message = message.to_string();
    match SINK.get() {
        Some(sink) => sink(&message),
        #[allow(
            clippy::print_stderr,
            reason = "no log is installed: stderr, escaped, is the only sink"
        )]
        // Escaped only when the message carries a character needing it: the
        // constant limit labels stay readable on plain stderr.
        None => {
            if needs_escape(&message) {
                eprintln!("{}", message.escape_debug());
            } else {
                eprintln!("{message}");
            }
        }
    }
}

/// Whether any character would change under `escape_debug` (control
/// characters, quotes, backslashes, non-printables).
fn needs_escape(message: &str) -> bool {
    message.chars().any(|c| {
        c.is_control() || matches!(c, '"' | '\'' | '\\') || c.escape_debug().take(2).count() > 1
    })
}
