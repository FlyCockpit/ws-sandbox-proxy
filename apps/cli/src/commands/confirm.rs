//! One confirmation rule for the user commands that delete or archive a
//! server resource (`template archive|retire|delete`,
//! `credentials definitions archive`): `--yes` skips the question; otherwise
//! an interactive terminal is asked `[y/N]`; `--json` or a non-terminal
//! stdin/stderr refuses with exit 2 before anything is sent. `wssp logout`
//! keeps its own wording under the same rule (`user_logout.rs`).
//!
//! `sandbox destroy` is on its way to the same rule ([`ask_or_deprecate`]):
//! until 1.6 it still acts without a terminal and only warns.

use std::io::{BufRead, IsTerminal, Write};

use anyhow::{Context, Result};

use crate::exit::{CodedError, ExitCode};

/// Ask before a destructive action whose prompt needs nothing from the
/// server: [`preflight`] then [`Pending::confirm`].
pub(crate) fn destructive(yes: bool, json_mode: bool, prompt: &str, flag_hint: &str) -> Result<()> {
    preflight(yes, json_mode, flag_hint)?.confirm(prompt)
}

/// The decision that needs no server: call it before the command sends any
/// request (discovery included), so a script without `--yes` gets exit 2 and
/// nothing is sent. `flag_hint` completes "pass `--yes` to …". Also selects
/// the JSON error envelope for `--json`, since the refusal may come before
/// the command's client exists.
pub(crate) fn preflight(yes: bool, json_mode: bool, flag_hint: &str) -> Result<Pending> {
    crate::output::set_json_errors(json_mode);
    if yes {
        return Ok(Pending { ask: false });
    }
    if json_mode || !interactive() {
        return Err(anyhow::anyhow!("pass `--yes` to {flag_hint}"))
            .context(CodedError::new(ExitCode::Usage));
    }
    Ok(Pending { ask: true })
}

/// A confirmation decided by [`preflight`]; at a terminal it still has to ask.
#[must_use = "a pending confirmation must be confirmed before the action"]
pub(crate) struct Pending {
    ask: bool,
}

impl Pending {
    /// Ask `prompt` (with the resolved names) at the terminal; `--yes`
    /// already answered it.
    pub(crate) fn confirm(self, prompt: &str) -> Result<()> {
        if !self.ask {
            return Ok(());
        }
        let mut stderr = std::io::stderr().lock();
        write!(stderr, "{prompt} [y/N] ")?;
        stderr.flush()?;
        drop(stderr);
        if read_yes(std::io::stdin().lock(), ANSWER_LIMIT)? {
            Ok(())
        } else {
            Err(anyhow::anyhow!("cancelled; nothing was changed"))
                .context(CodedError::new(ExitCode::Usage))
        }
    }
}

/// What `sandbox destroy` without `--yes` prints when it acts without asking
/// (one stderr line; under `--json` the `message` of a `warning` line).
pub(crate) const DESTROY_WITHOUT_YES: &str = "destroy ran without confirmation (no terminal, or `--json`); from wssp 1.6, `wssp sandbox destroy` refuses there (exit 2) unless `--yes` is given: add `--yes` to scripts";

/// The 1.5 deprecation path of a command that used to act without asking:
/// `--yes` skips the question; a terminal (stdin and stderr, no `--json`) is
/// asked `[y/N]` like [`destructive`]; otherwise the command still proceeds
/// and `Ok(true)` tells the caller to [`warn_deprecated`] once it is done.
pub(crate) fn ask_or_deprecate(yes: bool, json_mode: bool, prompt: &str) -> Result<bool> {
    crate::output::set_json_errors(json_mode);
    if yes {
        return Ok(false);
    }
    if json_mode || !interactive() {
        return Ok(true);
    }
    Pending { ask: true }.confirm(prompt)?;
    Ok(false)
}

/// Print `message` as the one deprecation line on stderr, after the command
/// succeeded (so a `--json` failure stays exactly one error line): plain
/// `warning: …` text, or `{"warning":{"code":"deprecated","message":…}}`
/// under `--json`. Never stdout, and a stderr write failure never changes the
/// exit code of the action that already happened.
pub(crate) fn warn_deprecated(json_mode: bool, message: &str) {
    let _ = write_deprecation(json_mode, message);
}

fn write_deprecation(json_mode: bool, message: &str) -> Result<()> {
    if json_mode {
        crate::output::diagnostic(crate::output::json_line(&serde_json::json!({
            "warning": { "code": "deprecated", "message": message }
        }))?)
    } else {
        crate::output::warning(message)
    }
}

/// The longest `[y/N]` answer line read from a terminal.
pub(crate) const ANSWER_LIMIT: u64 = 64;

/// Read one `[y/N]` answer of at most `limit` bytes: `true` only for a whole
/// `y`/`yes` line. Every bounded terminal question reads its answer here: the
/// bytes are framed first, then decoded, so a line longer than `limit` (its
/// prefix `y` and spaces, then `no`, or a character cut at the limit) and a
/// line that is not UTF-8 are a plain no, never judged by a prefix or turned
/// into an I/O error; an endless paste cannot grow the buffer.
pub(crate) fn read_yes(reader: impl BufRead, limit: u64) -> std::io::Result<bool> {
    let mut line = Vec::new();
    let read = reader.take(limit).read_until(b'\n', &mut line)?;
    let complete = line.ends_with(b"\n") || (read as u64) < limit;
    Ok(complete && std::str::from_utf8(&line).is_ok_and(is_yes))
}

fn interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

fn is_yes(answer: &str) -> bool {
    let answer = answer.trim();
    answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_y_or_yes_confirms() {
        for answer in ["y\n", "Y", " yes ", "YES\r\n"] {
            assert!(is_yes(answer), "{answer:?}");
        }
        for answer in ["", "\n", "n", "no", "yess", "sure"] {
            assert!(!is_yes(answer), "{answer:?}");
        }
    }

    #[test]
    fn yes_skips_the_question_and_json_refuses_with_usage() {
        assert!(destructive(true, true, "destroy?", "destroy it").is_ok());
        let error = destructive(false, true, "destroy?", "destroy it").unwrap_err();
        assert_eq!(crate::exit::code_for(&error), ExitCode::Usage);
        assert!(crate::exit::message_for(&error).contains("pass `--yes` to destroy it"));
    }

    #[test]
    fn a_too_long_answer_is_a_no_whatever_its_prefix() {
        use std::io::Cursor;
        let read = |input: &str| read_yes(Cursor::new(input.as_bytes()), ANSWER_LIMIT).unwrap();
        assert!(read("y\n"));
        assert!(read("yes"));
        assert!(read(&format!("y{}\n", " ".repeat(62))));
        // 64 bytes without the newline: the rest of the line is unread.
        assert!(!read(&format!("y{}no\n", " ".repeat(63))));
        assert!(!read(&format!("y{}", " ".repeat(63))));
        assert!(!read("n\n"));
        // Framing: CRLF, exactly `limit` bytes with the newline last,
        // `limit - 1` bytes at EOF.
        assert!(read("yes\r\n"));
        assert!(read(&format!("y{}\n", " ".repeat(62))));
        assert!(read(&format!("y{}", " ".repeat(62))));
        // A character cut at the limit, or bytes that are not UTF-8: a no,
        // not an I/O error.
        assert!(!read(&format!("n{}é\n", " ".repeat(62))));
        assert!(!read(&format!("y{}é\n", " ".repeat(62))));
        let bytes = |input: &[u8]| read_yes(Cursor::new(input), ANSWER_LIMIT).unwrap();
        assert!(!bytes(b"y\xff\n"));
        assert!(!bytes(b"\xff\xfe\n"));
    }

    #[test]
    fn the_deprecation_path_never_refuses_without_a_terminal() {
        // `--yes`: no question, no warning; `--json` (never asks): proceed
        // and warn. (Test stdin is not a terminal; the pty cases are in
        // `tests/user_commands.rs`.)
        assert!(!ask_or_deprecate(true, true, "destroy?").unwrap());
        assert!(!ask_or_deprecate(true, false, "destroy?").unwrap());
        assert!(ask_or_deprecate(false, true, "destroy?").unwrap());
        assert!(!DESTROY_WITHOUT_YES.contains('\n'));
        assert!(DESTROY_WITHOUT_YES.contains("1.6") && DESTROY_WITHOUT_YES.contains("--yes"));
    }
}
