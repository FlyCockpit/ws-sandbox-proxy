//! Helpers for writing command output.
//!
//! Command results go to stdout; logs and diagnostics go to stderr. Keeping the
//! stdout writes behind tiny helpers gives new commands one obvious pattern for
//! human-readable and machine-readable output.

use std::io::{self, Write};

use anyhow::{Context, Result};
use serde::Serialize;

/// Write a line of human-readable command output to stdout.
pub fn line(text: impl std::fmt::Display) -> Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "{}", redact_product_credentials(&text.to_string())).context("writing to stdout")
}

/// Write human-readable command output to stdout without appending a newline.
pub fn text(text: impl std::fmt::Display) -> Result<()> {
    let mut out = io::stdout().lock();
    write!(out, "{}", redact_product_credentials(&text.to_string())).context("writing to stdout")
}

/// Write raw command output to stdout.
pub fn bytes(bytes: &[u8]) -> Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(bytes).context("writing to stdout")
}

/// Write raw bytes to stdout and flush them under one lock, so no other
/// thread can take the lock while bytes are buffered.
pub fn bytes_flushed(bytes: &[u8]) -> Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(bytes).context("writing to stdout")?;
    out.flush().context("flushing stdout")
}

/// Write raw bytes to stderr (a guest command's stderr stream).
pub fn stderr_bytes(bytes: &[u8]) -> Result<()> {
    let mut err = io::stderr().lock();
    err.write_all(bytes).context("writing to stderr")?;
    err.flush().context("flushing stderr")
}

/// Serialize a typed value as one JSON object to stdout.
pub fn json<T: Serialize>(value: &T) -> Result<()> {
    let json = encode(value)?;
    let mut out = io::stdout().lock();
    out.write_all(redact_product_credentials(&json).as_bytes())
        .context("writing JSON output")?;
    writeln!(out).context("writing to stdout")
}

/// One JSON object as a stdout line [`json`] would write (for a writer of
/// its own, such as `sandbox forward`'s line writer).
pub fn json_line<T: Serialize>(value: &T) -> Result<String> {
    Ok(redact_product_credentials(&encode(value)?))
}

/// The one JSON encoder of command output (stdout documents, stderr error lines).
fn encode<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).context("serializing JSON output")
}

/// Flush stdout before exiting the process explicitly.
pub fn flush_stdout() -> Result<()> {
    io::stdout().lock().flush().context("flushing stdout")
}

/// Write a diagnostic line to stderr.
pub fn diagnostic(text: impl std::fmt::Display) -> Result<()> {
    let mut err = io::stderr().lock();
    writeln!(err, "{}", redact_product_credentials(&text.to_string())).context("writing to stderr")
}

/// Write a non-fatal warning to stderr.
pub fn warning(text: impl std::fmt::Display) -> Result<()> {
    diagnostic(format!("warning: {text}"))
}

/// Untrusted server text is bounded, stripped of terminal controls, and redacted.
pub fn remote_message(text: &str) -> String {
    redact_product_credentials(text)
        .chars()
        .filter(|c| !c.is_control())
        .take(512)
        .collect()
}

/// The longest message or detail line [`usage_error_message`] keeps.
const USAGE_LINE_MAX: usize = 512;

/// The longest argv token a usage error echoes ([`bounded_token`]).
const USAGE_VALUE_MAX: usize = 64;

/// `text` cut to [`USAGE_LINE_MAX`] characters, marked with `…` when cut.
fn bounded(text: &str) -> String {
    let mut out: String = text.chars().take(USAGE_LINE_MAX).collect();
    if out.len() < text.len() {
        out.push('…');
    }
    out
}

/// One argv token as a usage error may echo it: escaped (a newline, a quote
/// or a control character becomes its escape, so it cannot end a line or a
/// quoted value) and cut to [`USAGE_VALUE_MAX`] characters, marked with `…`.
pub fn bounded_token(token: &str) -> String {
    let escaped: String = token.chars().flat_map(char::escape_debug).collect();
    let mut out: String = escaped.chars().take(USAGE_VALUE_MAX).collect();
    if out.len() < escaped.len() {
        out.push('…');
    }
    out
}

/// A free-text line (a validator's reason) for a one-line message: on one
/// line and cut to [`USAGE_LINE_MAX`] characters.
pub fn bounded_token_line(text: &str) -> String {
    bounded(&text.replace(['\n', '\r'], " "))
}

/// Local text for one terminal or JSON line: product credentials redacted and
/// control characters dropped, without [`remote_message`]'s length bound
/// (the caller bounds what it built).
pub fn local_message(text: &str) -> String {
    redact_product_credentials(text)
        .chars()
        .filter(|c| !c.is_control())
        .collect()
}

/// A rendered clap usage error as one line: the message with every detail
/// line clap prints under it (the missing arguments, a tip) and the usage
/// line, without the `error: ` prefix and the `--help` pointer. A JSON
/// error carries one line, so nothing clap explains may be cut off.
pub fn usage_error_message(rendered: &str) -> String {
    let mut lines = rendered.lines();
    let first = lines.next().unwrap_or_default().trim();
    let first = first.strip_prefix("error: ").unwrap_or(first);
    // Each line is bounded as a last resort; the echoed argv tokens are
    // already short (`bounded_token`).
    let mut message = bounded(first);
    let mut details = Vec::new();
    let mut usage: Option<String> = None;
    for line in lines {
        let line = line.trim();
        if line.is_empty() {
            if usage.is_some() {
                break;
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("Usage:") {
            usage = Some(rest.trim().to_owned());
        } else if let Some(usage) = usage.as_mut() {
            // A usage line wrapped by the terminal width.
            usage.push(' ');
            usage.push_str(line);
        } else if !line.starts_with("For more information") {
            details.push(bounded(line));
        }
    }
    let (tips, items): (Vec<_>, Vec<_>) = details.iter().partition(|line| line.starts_with("tip:"));
    if !items.is_empty() {
        let items: Vec<&str> = items.iter().map(|item| item.as_str()).collect();
        message.push_str(if message.ends_with(':') { " " } else { ": " });
        message.push_str(&items.join(", "));
    }
    for tip in tips {
        message.push_str("; ");
        message.push_str(tip);
    }
    if let Some(usage) = usage {
        message.push_str("; usage: ");
        message.push_str(&usage);
    }
    message
}

static JSON_ERRORS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A user command with `--json` reports its failure as one JSON line on
/// stderr instead of `error: …` (stdout stays command output only).
pub fn set_json_errors(enabled: bool) {
    JSON_ERRORS.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

pub fn json_errors() -> bool {
    JSON_ERRORS.load(std::sync::atomic::Ordering::Relaxed)
}

#[derive(Serialize)]
struct ErrorLine<'a> {
    error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    status: Option<u16>,
    message: &'a str,
    data: Option<&'a serde_json::Value>,
}

/// Write `{"error":{"code","status","message","data"}}` to stderr.
pub fn json_error(
    code: &str,
    status: Option<u16>,
    message: &str,
    data: Option<&serde_json::Value>,
) -> Result<()> {
    diagnostic(json_error_line(code, status, message, data)?)
}

/// The `{"error":{"code","status","message","data"}}` line [`json_error`]
/// writes.
pub fn json_error_line(
    code: &str,
    status: Option<u16>,
    message: &str,
    data: Option<&serde_json::Value>,
) -> Result<String> {
    encode(&ErrorLine {
        error: ErrorBody {
            code,
            status,
            message,
            data,
        },
    })
}

fn product_credential_secret_len(rest: &str) -> usize {
    rest.chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .map(|c| c.len_utf8())
        .sum()
}

/// Redact product credential patterns from formatted log output.
pub fn redact_product_credentials(message: &str) -> String {
    const PREFIXES: [(&str, &str); 4] = [
        ("wssp_host_", "wssp_host_[REDACTED]"),
        ("wssp_device_", "wssp_device_[REDACTED]"),
        ("wssp_sdk_", "wssp_sdk_[REDACTED]"),
        ("wssp_agent_", "wssp_agent_[REDACTED]"),
    ];

    let mut out = String::with_capacity(message.len());
    let mut index = 0;
    while index < message.len() {
        let slice = &message[index..];
        let mut matched = false;
        for (prefix, replacement) in PREFIXES {
            if let Some(rest) = slice.strip_prefix(prefix) {
                let secret_len = product_credential_secret_len(rest);
                if secret_len > 0 {
                    out.push_str(replacement);
                    index += prefix.len() + secret_len;
                    matched = true;
                    break;
                }
            }
        }
        if matched {
            continue;
        }
        let ch = slice.chars().next().expect("char");
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod redaction_tests {
    #[test]
    fn redact_product_credentials_masks_all_purposes() {
        let token = "wssp_host_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijk";
        let line = format!("Authorization: Bearer {token}");
        let redacted = super::redact_product_credentials(&line);
        assert!(!redacted.contains(token));
        assert!(redacted.contains("wssp_host_[REDACTED]"));
        assert!(redacted.contains("Authorization: Bearer"));
    }

    #[test]
    fn agent_credentials_are_scrubbed() {
        assert_eq!(
            super::redact_product_credentials("prefix wssp_agent_fixture-token suffix"),
            "prefix wssp_agent_[REDACTED] suffix"
        );
    }
}

#[cfg(test)]
mod usage_error_tests {
    use super::usage_error_message;

    #[test]
    fn missing_arguments_are_listed_with_the_usage() {
        let rendered = "error: the following required arguments were not provided:\n  --pool <POOL>\n  <TEMPLATE>\n\nUsage: wssp sandbox create --pool <POOL> <TEMPLATE>\n\nFor more information, try '--help'.\n";
        assert_eq!(
            usage_error_message(rendered),
            "the following required arguments were not provided: --pool <POOL>, <TEMPLATE>; usage: wssp sandbox create --pool <POOL> <TEMPLATE>"
        );
    }

    #[test]
    fn tips_and_wrapped_usage_are_kept() {
        let rendered = "error: unexpected argument '--jsn' found\n\n  tip: a similar argument exists: '--json'\n\nUsage: wssp sandbox list [OPTIONS]\n       --more\n\nFor more information, try '--help'.\n";
        assert_eq!(
            usage_error_message(rendered),
            "unexpected argument '--jsn' found; tip: a similar argument exists: '--json'; usage: wssp sandbox list [OPTIONS] --more"
        );
    }

    #[test]
    fn tokens_are_escaped_and_bounded() {
        assert_eq!(super::bounded_token("30m"), "30m");
        assert_eq!(super::bounded_token("a'b\nc"), "a\\'b\\nc");
        let long = super::bounded_token(&"x".repeat(5000));
        assert_eq!(long, format!("{}…", "x".repeat(64)));
        // A line is bounded as a last resort.
        let line = usage_error_message(&format!("error: {}\n", "y".repeat(5000)));
        assert_eq!(line.chars().count(), 513);
    }

    #[test]
    fn a_one_line_error_stays_as_it_is() {
        let rendered = "error: invalid value '0' for '--limit <N>': 0 is not in 1..=100\n\nFor more information, try '--help'.\n";
        assert_eq!(
            usage_error_message(rendered),
            "invalid value '0' for '--limit <N>': 0 is not in 1..=100"
        );
    }
}
