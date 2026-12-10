//! `wssp logout`: revoke this machine's user login (`DELETE /v1/key`) and
//! remove the saved `login.json`. Acts on the saved login only; a
//! `WSSP_API_KEY` in the environment is never revoked or changed.
//!
//! Logging out names the server, the login and where it is saved before it
//! acts, and needs `--yes` unless a person confirms at a terminal: a script
//! that meant a throwaway `WSSP_USER_DIR` must never revoke a real login by
//! accident. With nothing logged in it is a no-op that says so.

use std::io::IsTerminal;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;

use crate::api::{Client, Method, api_error_of};
use crate::exit::{CodedError, ExitCode};
use crate::output;
use crate::user_state::{CredentialSource, UserCredential, UserLogin, UserStore};

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Only remove the saved login; do not revoke its key on the server.
    #[arg(long)]
    pub local: bool,

    /// Log out without asking; required with `--json` or when stdin is not a terminal.
    #[arg(long, short = 'y')]
    pub yes: bool,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LoggedOut<'a> {
    key_id: Option<&'a str>,
    server: Option<&'a str>,
    /// `revoked`, `already_invalid` (the server answered 401), `skipped`
    /// (`--local`) or `not_logged_in` (nothing was saved; nothing changed).
    server_revocation: &'static str,
    removed: bool,
}

/// How a logout without `--yes` is confirmed.
#[derive(Debug, PartialEq, Eq)]
enum Confirmation {
    Given,
    Ask,
    Refused,
}

fn confirmation(yes: bool, interactive: bool) -> Confirmation {
    match (yes, interactive) {
        (true, _) => Confirmation::Given,
        (false, true) => Confirmation::Ask,
        (false, false) => Confirmation::Refused,
    }
}

/// `revoke login `laptop` (key `key-1`) on https://… (saved in `…`)`.
fn describe(login: &UserLogin, local: bool, dir: &Path) -> String {
    format!(
        "{} login `{}` (key `{}`) on {} (saved in `{}`)",
        if local { "remove the saved" } else { "revoke" },
        output::remote_text(&login.name),
        output::remote_text(&login.key_id),
        output::remote_text(&login.origin),
        dir.display()
    )
}

fn confirm(args: &Args, what: &str) -> Result<()> {
    // `--json` never asks: its stderr carries only the one JSON error line.
    let interactive =
        !args.json && std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    match confirmation(args.yes, interactive) {
        Confirmation::Given => {
            if !args.json {
                output::diagnostic(format!("logout: {what}"))?;
            }
            Ok(())
        }
        Confirmation::Refused => Err(anyhow::anyhow!(
            "`wssp logout` would {what}; {}, so pass `--yes` to confirm",
            if args.json {
                "`--json` never asks"
            } else {
                "stdin is not a terminal"
            }
        ))
        .context(CodedError::new(ExitCode::Usage)),
        Confirmation::Ask => {
            output::prompt(format_args!("{what}? [y/N] "))?;
            let mut answer = String::new();
            std::io::stdin()
                .read_line(&mut answer)
                .context("reading the answer")?;
            let answer = answer.trim();
            anyhow::ensure!(
                answer.eq_ignore_ascii_case("y") || answer.eq_ignore_ascii_case("yes"),
                "logout cancelled; nothing was changed"
            );
            Ok(())
        }
    }
}

/// Nothing saved: say so (and where we looked), change nothing, succeed.
fn not_logged_in(args: &Args, dir: &Path) -> Result<()> {
    if args.json {
        return output::json(&LoggedOut {
            key_id: None,
            server: None,
            server_revocation: "not_logged_in",
            removed: false,
        });
    }
    output::line(format!(
        "not logged in (no saved login in `{}`); nothing to do",
        dir.display()
    ))?;
    if std::env::var_os(crate::user_state::API_KEY_ENV).is_some() {
        output::line(
            "`WSSP_API_KEY` in the environment is not a saved login; logout never changes it",
        )?;
    }
    Ok(())
}

pub fn run(args: &Args) -> Result<()> {
    output::set_json_errors(args.json);
    let dir = crate::user_state::user_dir()?;
    if std::fs::symlink_metadata(dir.join(crate::user_state::LOGIN_FILE))
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    {
        return not_logged_in(args, &dir);
    }
    // The lock is held only to read and to remove, never across the network
    // call (or the question): other user commands keep working meanwhile.
    let store = UserStore::open()?;
    let read = store.read()?;
    drop(store);
    let Some(login) = read else {
        return not_logged_in(args, &dir);
    };
    confirm(args, &describe(&login, args.local, &dir))?;
    let revocation = if args.local {
        "skipped"
    } else {
        let client = Client::new(&UserCredential {
            origin: login.origin.clone(),
            secret: login.secret.clone(),
            source: CredentialSource::File,
            ca_file: login.ca_file.clone(),
            login: None,
        })?;
        match client.send::<serde_json::Value, serde_json::Value>(Method::Delete, "/v1/key", None) {
            Ok(_) => "revoked",
            Err(error) if api_error_of(&error).is_some_and(|e| e.status == 401) => {
                "already_invalid"
            }
            Err(error) => {
                return Err(error.context(
                    "revoking the login failed; nothing was removed (`wssp logout --local` removes it here only)",
                ));
            }
        }
    };
    // Remove only the login that was revoked: a `wssp login` that finished
    // meanwhile saved a different key, which stays.
    let store = UserStore::open()?;
    let current = store.read()?;
    let replaced = current
        .as_ref()
        .is_some_and(|current| current.key_id != login.key_id);
    let removed = !replaced && store.remove()?;
    drop(store);
    if replaced {
        output::warning("another `wssp login` saved a new login meanwhile; it was kept")?;
    }
    if args.json {
        output::json(&LoggedOut {
            key_id: Some(&login.key_id),
            server: Some(&login.origin),
            server_revocation: revocation,
            removed,
        })
    } else {
        match revocation {
            "revoked" => output::line(format!(
                "revoked login `{}` on {}",
                output::remote_text(&login.name),
                output::remote_text(&login.origin)
            ))?,
            "already_invalid" => output::line("the server no longer accepted this login")?,
            _ => output::warning(format!(
                "the key `{}` stays valid on the server until it expires or you revoke it on the dashboard",
                output::remote_text(&login.key_id)
            ))?,
        }
        output::line("logged out")
    }
}

#[cfg(test)]
mod tests {
    use super::{Confirmation, confirmation};

    #[test]
    fn logout_description_escapes_saved_remote_fields() {
        let hostile = "name\u{200c}\x1b\n\tforged";
        let login = crate::user_state::UserLogin {
            origin: hostile.into(),
            key_id: hostile.into(),
            name: hostile.into(),
            secret: String::new(),
            scopes: vec![],
            pool_mode: String::new(),
            pool_ids: vec![],
            credential_mode: None,
            credential_ids: vec![],
            own_sandboxes_only: false,
            expires_at: None,
            max_live_sandboxes: None,
            user_email: String::new(),
            created_at: String::new(),
            ca_file: None,
        };
        for local in [false, true] {
            // Raw in the description (data for the `--json` refusal); escaped
            // by the writer that prints it.
            let text = super::describe(&login, local, std::path::Path::new("/local"));
            assert!(text.contains(hostile));
            let text = crate::output::one_line(&text);
            assert!(
                !text
                    .trim_end()
                    .chars()
                    .any(crate::output::is_terminal_unsafe)
            );
            assert!(text.contains("name\u{200c}\\u001b"), "{text:?}");
        }
        assert_eq!(login.name, hostile);
    }

    #[test]
    fn only_a_terminal_may_confirm_without_yes() {
        assert_eq!(confirmation(true, false), Confirmation::Given);
        assert_eq!(confirmation(true, true), Confirmation::Given);
        assert_eq!(confirmation(false, true), Confirmation::Ask);
        assert_eq!(confirmation(false, false), Confirmation::Refused);
    }
}
