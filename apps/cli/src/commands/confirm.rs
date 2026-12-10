//! One confirmation rule for the user commands that delete or archive a
//! server resource (`template archive|retire|delete`,
//! `credentials definitions archive`): `--yes` skips the question; otherwise
//! an interactive terminal is asked `[y/N]`; `--json` or a non-terminal
//! stdin/stderr refuses with exit 2 before anything is sent. `wssp logout`
//! keeps its own wording under the same rule (`user_logout.rs`).

use std::io::{BufRead, IsTerminal, Read, Write};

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
    let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    if json_mode || !interactive {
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
        let mut line = String::new();
        std::io::stdin().lock().take(64).read_line(&mut line)?;
        if is_yes(&line) {
            Ok(())
        } else {
            Err(anyhow::anyhow!("cancelled; nothing was changed"))
                .context(CodedError::new(ExitCode::Usage))
        }
    }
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
}
