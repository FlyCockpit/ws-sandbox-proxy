//! Helpers for writing command output.
//!
//! Command results go to stdout; logs and diagnostics go to stderr. Keeping the
//! stdout writes behind tiny helpers gives new commands one obvious pattern for
//! human-readable and machine-readable output.

use std::io::{self, Write};

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::ser::{CompactFormatter, Formatter};

/// Write one line of human-readable command output to stdout: everything
/// in `text` stays on that line ([`one_line`]).
pub fn line(text: impl std::fmt::Display) -> Result<()> {
    let mut out = io::stdout().lock();
    write!(out, "{}", one_line(&text.to_string())).context("writing to stdout")
}

/// Write a human-readable document to stdout as it is laid out (newlines and
/// tabs kept, no newline appended): help, the TOML or ssh_config a command
/// shows. Only for text this program lays out itself; anything else is a
/// [`line`].
pub fn text(text: impl std::fmt::Display) -> Result<()> {
    let mut out = io::stdout().lock();
    write!(out, "{}", document(&text.to_string())).context("writing to stdout")
}

/// [`text`] on stderr (a clap error, a panic backtrace).
pub fn document_err(text: impl std::fmt::Display) -> Result<()> {
    let mut err = io::stderr().lock();
    write!(err, "{}", document(&text.to_string())).context("writing to stderr")
}

/// A document as [`text`] prints it: redacted, [`terminal_safe`] with its
/// layout kept.
fn document(text: &str) -> String {
    terminal_safe(&redact_product_credentials(text), Keep::Layout)
}

/// Invariant: a one-line writer ([`line`], [`diagnostic`], [`warning`])
/// prints exactly one line whoever built the text: product credentials
/// redacted, every unsafe character escaped including `\n`, `\t` and `\r`
/// ([`Keep::Nothing`]), then the line end. A text that ends with `\r` (a
/// notice for a raw-mode terminal) ends `\r\n`; a lone `\r` anywhere else
/// is escaped.
pub fn one_line(text: &str) -> String {
    let (body, end) = match text.strip_suffix('\r') {
        Some(body) => (body, "\r\n"),
        None => (text, "\n"),
    };
    let mut line = terminal_safe(&redact_product_credentials(body), Keep::Nothing);
    line.push_str(end);
    line
}

/// What [`terminal_safe`] lets through besides printable text.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Keep {
    /// Nothing: one field on one line (a name, a remote message).
    Nothing,
    /// `\n`, `\t` and a `\r` right before `\n`: a multi-line document this
    /// program laid out ([`text`], [`document_err`]). A lone `\r` (which
    /// would let later text overwrite the line) is escaped.
    Layout,
    /// Nothing but plain SGR colour sequences (`ESC [ digits/; m`): a text
    /// log event on a terminal, whose field values the log's field
    /// formatter already escaped, so every `ESC` left is the formatter's own.
    Colour,
}

/// Invariant: no text the CLI prints for a person reaches the terminal with
/// a character that is not printable as itself: C0 and C1 controls, DEL,
/// every Unicode format character (Cf: bidi embeddings, overrides and
/// isolates, marks, zero-width characters, BOM, tags, ...) and the line and
/// paragraph separators U+2028/U+2029. Each becomes a visible JSON-style
/// `\uXXXX` escape (UTF-16, a surrogate pair above U+FFFF), so an escape
/// sequence cannot reach the terminal (its `ESC` is escaped) and bidi
/// controls cannot reorder what the reader sees (trojan-source).
///
/// Every stdout/stderr text writer here applies it ([`line`], [`text`],
/// [`diagnostic`], [`warning`], [`prompt`], the log writer); JSON output is
/// escaped the same way inside its strings by the encoder ([`json`],
/// [`json_line`], [`json_error_line`]), so it stays valid and decodes to the
/// same data, and passing a JSON line through a text writer changes nothing.
/// Raw byte streams ([`bytes`], [`bytes_flushed`], [`stderr_bytes`]: a guest
/// program's own output, a downloaded file) are data, not text, and stay
/// untouched. `clippy::print_stdout`/`print_stderr` and
/// `direct_std_streams_are_only_the_audited_ones` keep other writers out.
pub fn terminal_safe(text: &str, keep: Keep) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        if keep == Keep::Colour
            && c == '\x1b'
            && let Some(len) = sgr_len(&text[at..])
        {
            out.push_str(&text[at..at + len]);
            // The rest of the sequence is ASCII, one char per byte.
            for _ in 1..len {
                chars.next();
            }
            continue;
        }
        let layout = match c {
            '\n' | '\t' => true,
            '\r' => chars.peek().is_some_and(|(_, next)| *next == '\n'),
            _ => false,
        };
        if !is_terminal_unsafe(c) || (keep == Keep::Layout && layout) {
            out.push(c);
            continue;
        }
        let mut units = [0u16; 2];
        for unit in c.encode_utf16(&mut units) {
            out.push_str(&format!("\\u{unit:04x}"));
        }
    }
    out
}

/// The byte length of the plain SGR sequence `ESC [ (digit | ;)* m` that
/// `text` starts with, if it starts with one.
fn sgr_len(text: &str) -> Option<usize> {
    let rest = text.strip_prefix("\x1b[")?;
    let params = rest
        .bytes()
        .take_while(|b| b.is_ascii_digit() || *b == b';')
        .count();
    (params <= 32 && rest.as_bytes().get(params) == Some(&b'm')).then_some(2 + params + 1)
}

/// A character [`terminal_safe`] escapes (before the [`Keep`] exceptions).
///
/// ZWNJ (U+200C) and ZWJ (U+200D) are the two Cf characters kept: emoji
/// sequences and Persian and Indic text need them, and they reorder nothing.
pub fn is_terminal_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{2028}' | '\u{2029}')
        || (is_format_char(c) && !matches!(c, '\u{200C}' | '\u{200D}'))
}

/// Unicode general category Cf (format characters), Unicode 16.0.
const FORMAT_CHARS: &[(u32, u32)] = &[
    (0x00AD, 0x00AD),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
];

fn is_format_char(c: char) -> bool {
    let c = u32::from(c);
    FORMAT_CHARS
        .binary_search_by(|&(lo, hi)| {
            if hi < c {
                std::cmp::Ordering::Less
            } else if lo > c {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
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
    let json = json_line(value)?;
    let mut out = io::stdout().lock();
    writeln!(out, "{json}").context("writing JSON output")
}

/// One JSON object as a stdout line [`json`] would write (for a writer of
/// its own, such as `sandbox forward`'s line writer).
pub fn json_line<T: Serialize>(value: &T) -> Result<String> {
    Ok(redact_product_credentials(&encode(value)?))
}

/// The one JSON encoder of command output (stdout documents, stderr error
/// lines): compact, with every [`is_terminal_unsafe`] character inside a
/// string written as its JSON `\uXXXX` escape ([`TerminalSafeJson`]), so the
/// text is terminal safe and decodes to exactly the serialized value.
fn encode<T: Serialize>(value: &T) -> Result<String> {
    let mut out = Vec::new();
    let mut serializer =
        serde_json::Serializer::with_formatter(&mut out, TerminalSafeJson(CompactFormatter));
    value
        .serialize(&mut serializer)
        .context("serializing JSON output")?;
    String::from_utf8(out).context("serializing JSON output")
}

/// serde_json's compact formatter, escaping [`is_terminal_unsafe`]
/// characters in string contents (serde_json itself escapes only C0, `"` and
/// `\\`). Escaping here, inside strings only, keeps the document valid
/// whatever its layout.
struct TerminalSafeJson(CompactFormatter);

impl Formatter for TerminalSafeJson {
    fn write_string_fragment<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        fragment: &str,
    ) -> io::Result<()> {
        let mut start = 0;
        for (index, c) in fragment.char_indices() {
            if !is_terminal_unsafe(c) {
                continue;
            }
            writer.write_all(&fragment.as_bytes()[start..index])?;
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                write!(writer, "\\u{unit:04x}")?;
            }
            start = index + c.len_utf8();
        }
        writer.write_all(&fragment.as_bytes()[start..])
    }

    /// A `RawValue` (none reaches command output today) is JSON text whose
    /// unsafe characters can sit only inside its strings or be whitespace.
    fn write_raw_fragment<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        fragment: &str,
    ) -> io::Result<()> {
        writer.write_all(terminal_safe(fragment, Keep::Layout).as_bytes())
    }
}

/// Flush stdout before exiting the process explicitly.
pub fn flush_stdout() -> Result<()> {
    io::stdout().lock().flush().context("flushing stdout")
}

/// Write one diagnostic line to stderr ([`one_line`]).
pub fn diagnostic(text: impl std::fmt::Display) -> Result<()> {
    let mut err = io::stderr().lock();
    write!(err, "{}", one_line(&text.to_string())).context("writing to stderr")
}

/// Write an interactive one-line question to stderr without a newline and
/// flush it (the answer is read on the same line): nothing in it can start
/// another line.
pub fn prompt(text: impl std::fmt::Display) -> Result<()> {
    let mut err = io::stderr().lock();
    let text = terminal_safe(
        &redact_product_credentials(&text.to_string()),
        Keep::Nothing,
    );
    write!(err, "{text}").context("writing to stderr")?;
    err.flush().context("flushing stderr")
}

/// Print panics like Rust's default hook, but through [`diagnostic`]: a
/// panic message may carry remote text. Install first thing in `main`
/// (`sandbox shell`'s raw-mode hook wraps whatever is installed).
pub fn install_panic_hook() {
    use std::backtrace::{Backtrace, BacktraceStatus};
    std::panic::set_hook(Box::new(|info| {
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("<unnamed>");
        let location = info
            .location()
            .map_or_else(String::new, |at| format!(" at {at}"));
        let _ = diagnostic(format_args!("thread '{name}' panicked{location}:"));
        let payload = info
            .payload()
            .downcast_ref::<&str>()
            .map(|text| (*text).to_owned())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "Box<dyn Any>".to_owned());
        // The message is one escaped line; only the backtrace keeps its layout.
        let _ = diagnostic(payload);
        let backtrace = Backtrace::capture();
        let _ = if backtrace.status() == BacktraceStatus::Captured {
            document_err(format_args!("stack backtrace:\n{backtrace}\n"))
        } else {
            diagnostic(
                "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace",
            )
        };
    }));
}

/// An error that lists things (the matches of an ambiguous name): its head
/// joins the `error:` line, each item and the tail get a line of their own
/// (`commands::failure_lines`). Its Display (the JSON `message`) is the same
/// text joined with newlines. Items are raw data: the one-line writer escapes
/// each line, so an item cannot add a line.
#[derive(Debug)]
pub struct Listing {
    pub head: String,
    pub items: Vec<String>,
    pub tail: Option<String>,
}

impl std::fmt::Display for Listing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.head)?;
        for item in &self.items {
            write!(f, "\n  {item}")?;
        }
        if let Some(tail) = &self.tail {
            write!(f, "\n{tail}")?;
        }
        Ok(())
    }
}

impl std::error::Error for Listing {}

/// A [`Listing`] as a warning: `warning: <head>`, then each item (indented)
/// and the tail on lines of their own, every line through [`diagnostic`].
pub fn warning_listing(listing: &Listing) -> Result<()> {
    warning(&listing.head)?;
    for item in &listing.items {
        diagnostic(format!("  {item}"))?;
    }
    listing.tail.iter().try_for_each(diagnostic)
}

/// Write a non-fatal warning to stderr.
pub fn warning(text: impl std::fmt::Display) -> Result<()> {
    diagnostic(format!("warning: {text}"))
}

/// Untrusted server text as the CLI keeps it: redacted and bounded to 512
/// characters, never escaped. Invariant: text is data until a writer prints
/// it; the writers ([`line`], [`diagnostic`], [`warning`], [`prompt`], the
/// JSON encoder, the log writer) are the only places that escape, so the
/// same value is raw in `--json` output and escaped on a terminal.
pub fn remote_text(text: &str) -> String {
    redact_product_credentials(text).chars().take(512).collect()
}

/// [`remote_text`] escaped as one field ([`Keep::Nothing`]), for text written
/// past the writers: only the `wssp ssh --stdio` channel diagnostics
/// (`ssh/mapping.rs`), which are raw SSH channel bytes.
pub fn remote_message(text: &str) -> String {
    terminal_safe(&remote_text(text), Keep::Nothing)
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
    Ok(redact_product_credentials(&encode(&ErrorLine {
        error: ErrorBody {
            code,
            status,
            message,
            data,
        },
    })?))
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

#[cfg(test)]
mod terminal_safe_tests {
    use super::{Keep, is_terminal_unsafe, one_line, remote_message, terminal_safe};

    /// Every bidi control (embeddings, overrides, isolates, marks, ALM).
    const BIDI: [char; 12] = [
        '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
        '\u{2068}', '\u{2069}', '\u{200E}', '\u{200F}', '\u{061C}',
    ];

    #[test]
    fn bidi_controls_become_visible_escapes() {
        for c in BIDI {
            let safe = terminal_safe(&format!("sbx{c}gpj.exe"), Keep::Layout);
            assert_eq!(safe, format!("sbx\\u{:04x}gpj.exe", u32::from(c)));
        }
        // The trojan-source name reads in source order.
        assert_eq!(
            terminal_safe("admin\u{202E}\u{2066}// x\u{2069}\u{2066}", Keep::Nothing),
            "admin\\u202e\\u2066// x\\u2069\\u2066"
        );
    }

    #[test]
    fn escape_sequences_and_controls_cannot_reach_the_terminal() {
        let hostile = "ok\x1b[2J\x1b]0;title\x07\r\x08\x7f\u{9b}31m\u{85}end";
        let safe = terminal_safe(hostile, Keep::Layout);
        assert!(safe.chars().all(|c| !is_terminal_unsafe(c)), "{safe:?}");
        assert_eq!(
            safe,
            "ok\\u001b[2J\\u001b]0;title\\u0007\\u000d\\u0008\\u007f\\u009b31m\\u0085end"
        );
    }

    #[test]
    fn other_format_characters_and_separators_are_escaped() {
        for c in [
            '\u{00AD}',
            '\u{200B}',
            '\u{2060}',
            '\u{FEFF}',
            '\u{FFF9}',
            '\u{2028}',
            '\u{2029}',
            '\u{E0001}',
            '\u{E007F}',
            '\u{1D173}',
        ] {
            assert!(is_terminal_unsafe(c), "{c:?}");
            assert!(!terminal_safe(&c.to_string(), Keep::Layout).contains(c));
        }
        // Above U+FFFF the escape is a UTF-16 surrogate pair, as in JSON.
        assert_eq!(terminal_safe("\u{E0041}", Keep::Layout), "\\udb40\\udc41");
        // Printable text of every script stays as it is, ZWNJ and ZWJ too
        // (Persian and Indic text, emoji sequences).
        let text = "name ñ 名前 اسم שם 🙂 می\u{200C}خواهم 👩\u{200D}💻 \\u{202e}";
        assert_eq!(terminal_safe(text, Keep::Nothing), text);
    }

    #[test]
    fn layout_is_kept_only_where_the_format_intends_it() {
        assert_eq!(terminal_safe("a\nb\tc", Keep::Layout), "a\nb\tc");
        assert_eq!(terminal_safe("a\nb\tc", Keep::Nothing), "a\\u000ab\\u0009c");
        assert_eq!(remote_message("line\nnext\r"), "line\\u000anext\\u000d");
        // The one-line writers: nothing starts a second line; a final `\r`
        // (a raw-terminal notice) ends the line `\r\n`.
        assert_eq!(one_line("a\nb\tc"), "a\\u000ab\\u0009c\n");
        assert_eq!(one_line("notice\r"), "notice\r\n");
        assert_eq!(one_line("x\ry\r\n"), "x\\u000dy\\u000d\\u000a\n");
        assert_eq!(one_line("x\u{202E}y"), "x\\u202ey\n");
    }

    #[test]
    fn a_carriage_return_is_kept_only_as_a_line_end() {
        assert_eq!(terminal_safe("a\r\nb", Keep::Layout), "a\r\nb");
        assert_eq!(terminal_safe("evil\rgood", Keep::Layout), "evil\\u000dgood");
        assert_eq!(terminal_safe("end\r", Keep::Layout), "end\\u000d");
        assert_eq!(terminal_safe("a\r\nb", Keep::Nothing), "a\\u000d\\u000ab");
    }

    #[test]
    fn escaping_is_idempotent() {
        let hostile = "a\u{202E}\x1b[31m\u{E0041}\nb";
        for keep in [Keep::Nothing, Keep::Layout] {
            let once = terminal_safe(hostile, keep);
            assert_eq!(terminal_safe(&once, keep), once);
        }
    }

    #[test]
    fn json_stays_valid_and_decodes_to_the_same_data() {
        let value = serde_json::json!({
            "name": "sbx\u{202E}gpj.exe",
            "message": "ok\x1b[2J\u{7f}\u{85}\u{2028}\u{E0041}\\u202e",
            "nested": ["\u{2066}x\u{2069}", "\\"],
        });
        let raw = serde_json::to_string(&value).unwrap();
        let safe = terminal_safe(&raw, Keep::Layout);
        assert!(safe.chars().all(|c| !is_terminal_unsafe(c)), "{safe}");
        let decoded: serde_json::Value = serde_json::from_str(&safe).unwrap();
        assert_eq!(decoded, value);
        // The encoder escapes inside strings itself: what `json_line` hands
        // a writer (and `json` prints) is terminal safe and the same data.
        let line = super::json_line(&value).unwrap();
        assert!(line.chars().all(|c| !is_terminal_unsafe(c)), "{line}");
        assert_eq!(terminal_safe(&line, Keep::Nothing), line);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&line).unwrap(),
            value
        );
    }

    #[test]
    fn remote_message_bounds_before_escaping() {
        let long = "\u{202E}".repeat(600);
        let safe = remote_message(&long);
        assert_eq!(safe, "\\u202e".repeat(512));
    }

    #[test]
    fn format_table_is_sorted_and_disjoint() {
        for pair in super::FORMAT_CHARS.windows(2) {
            assert!(pair[0].0 <= pair[0].1 && pair[0].1 < pair[1].0, "{pair:?}");
        }
        assert!(!is_terminal_unsafe('a') && !is_terminal_unsafe(' '));
        assert!(!is_terminal_unsafe('\u{200A}') && !is_terminal_unsafe('\u{2070}'));
        assert!(!is_terminal_unsafe('\u{200C}') && !is_terminal_unsafe('\u{200D}'));
        assert!(is_terminal_unsafe('\u{200B}') && is_terminal_unsafe('\u{200E}'));
    }
}

#[cfg(test)]
mod direct_stream_tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    /// The only non-test code that takes stdout/stderr itself instead of the
    /// writers above, with why each is not terminal text:
    /// - output.rs, logging.rs: the chokepoints themselves;
    /// - enroll.rs: the constant open-egress question;
    /// - sandbox/files.rs: a downloaded file's bytes (data);
    /// - sandbox/shell/mod.rs: the final stdout flush (no text);
    /// - sandbox/shell/tty.rs: terminal size queries on the stdout fd (no writes);
    /// - sandbox/ssh/server.rs: the `--stdio` SSH transport (binary);
    /// - sandbox/sync/stream.rs: the progress line (static label, numbers).
    const AUDITED: [(&str, usize); 8] = [
        ("output.rs", 10),
        ("logging.rs", 1),
        ("commands/enroll.rs", 1),
        ("commands/sandbox/files.rs", 1),
        ("commands/sandbox/shell/mod.rs", 1),
        ("commands/sandbox/shell/tty.rs", 2),
        ("commands/sandbox/ssh/server.rs", 1),
        ("commands/sandbox/sync/stream.rs", 2),
    ];

    fn scan(dir: &Path, root: &Path, found: &mut BTreeMap<String, usize>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                scan(&path, root, found);
                continue;
            }
            let name = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if path.extension().is_none_or(|ext| ext != "rs")
                || name.ends_with("_tests.rs")
                || name.ends_with("/tests.rs")
                || name.contains("/tests/")
            {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let count = direct_stream_calls(&text);
            if count > 0 {
                found.insert(name, count);
            }
        }
    }

    /// Calls that take a standard stream (`io::stdout()`, a bare `stderr()`
    /// after `use`, `tokio::io::stdout()`) in production code: everything
    /// before the top-level test module; inline `#[cfg(test)]` items stay
    /// counted (a false alarm is safer than a blind spot). A method of
    /// another value (`child.stdout()`) and `.is_terminal()` probes are not
    /// writers.
    fn direct_stream_calls(text: &str) -> usize {
        let code = text
            .find("\n#[cfg(test)]\nmod ")
            .map_or(text, |at| &text[..at]);
        ["stdout()", "stderr()"]
            .iter()
            .flat_map(|call| code.match_indices(call))
            .filter(|(at, call)| {
                // The whole token (not `flush_stdout()`), not a method.
                !code[..*at].ends_with(|c: char| c == '.' || c == '_' || c.is_alphanumeric())
                    && !code[at + call.len()..].starts_with(".is_terminal()")
            })
            .count()
    }

    #[test]
    fn the_scan_sees_past_inline_test_items_and_imports() {
        let text = "#[cfg(test)]\nconst X: u8 = 1;\nuse std::io::stdout;\nfn f() { stdout().lock(); }\n\
            fn g() { let _ = child.stdout(); let _ = std::io::stderr().is_terminal(); flush_stdout(); }\n\
            #[cfg(test)]\nmod tests { fn t() { std::io::stderr(); } }\n";
        assert_eq!(direct_stream_calls(text), 1);
    }

    /// Text the CLI prints goes through `line`/`text`/`diagnostic`/`warning`/
    /// `prompt`/`json` (terminal safe); a new direct stdout/stderr writer
    /// must be audited and listed here.
    #[test]
    fn direct_std_streams_are_only_the_audited_ones() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = BTreeMap::new();
        scan(&root, &root, &mut found);
        let audited: BTreeMap<String, usize> = AUDITED
            .iter()
            .map(|(name, count)| ((*name).to_owned(), *count))
            .collect();
        assert_eq!(found, audited);
    }
}
