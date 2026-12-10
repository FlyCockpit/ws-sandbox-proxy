//! Subcommand implementations.
//!
//! One module per subcommand. Each module exposes:
//!   - an `Args` struct (clap-derived) describing its flags/positionals, and
//!   - a `run(args: &Args) -> anyhow::Result<()>` function with the logic.
//!
//! `src/cli.rs` wires the `Args` into the top-level `Command` enum; `main.rs`
//! calls `run`. To add a command, copy an existing command module, then
//! register it in both places.

pub mod completions;
#[cfg(target_os = "linux")]
pub mod config;
pub(crate) mod confirm;
pub mod credentials;
#[cfg(target_os = "linux")]
pub mod daemon;
#[cfg(target_os = "linux")]
pub mod drain;
#[cfg(target_os = "linux")]
pub mod enroll;
#[cfg(target_os = "linux")]
pub mod guard;
pub mod host;
#[cfg(target_os = "linux")]
pub mod images;
pub mod login;
#[cfg(target_os = "linux")]
pub mod logout;
pub mod pool;
pub(crate) mod remote_host;
pub(crate) mod resolve;
#[cfg(target_os = "linux")]
pub mod run;
pub mod sandbox;
#[cfg(target_os = "linux")]
pub mod service;
pub mod template;
pub(crate) mod template_builds;
pub(crate) mod template_tags;
#[cfg(target_os = "linux")]
pub mod tunnel;
pub mod user_logout;
pub mod whoami;

/// Print a command failure to stderr (one JSON line with `--json`, else
/// `error: …`) and return its exit code.
pub fn report_failure(err: &anyhow::Error) -> crate::exit::ExitCode {
    for line in failure_lines(err) {
        let _ = crate::output::diagnostic(line);
    }
    crate::exit::code_for(err)
}

/// The stderr lines [`report_failure`] prints for a failure, each for a
/// one-line writer (which escapes everything in it, a newline too): one JSON
/// line with `--json`, else `error: …`, followed by the item lines of an
/// [`output::Listing`](crate::output::Listing) in the chain. Empty when the
/// JSON cannot be encoded.
pub fn failure_lines(err: &anyhow::Error) -> Vec<String> {
    let code = crate::exit::code_for(err);
    if !crate::output::json_errors() {
        // Identifiers in error messages are wrapped in `backticks`, never
        // 'single quotes' — see AGENTS.md.
        let mut lines = human_failure(err);
        if let Some(first) = lines.first_mut() {
            first.insert_str(0, "error: ");
        }
        return lines;
    }
    let message = crate::exit::message_for(err);
    let line = match crate::api::api_error_of(err) {
        Some(api) => {
            crate::output::json_error_line(&api.code, Some(api.status), &message, api.data.as_ref())
        }
        None => match crate::api::operation_error_of(err) {
            Some(operation) => {
                let mut data = serde_json::json!({
                    "operationId": operation.operation_id,
                    "outcome": operation.outcome,
                    "state": operation.state,
                });
                if let Some(reason) = operation.reason {
                    data["reason"] = reason.into();
                }
                crate::output::json_error_line(&operation.code(), None, &message, Some(&data))
            }
            None => match crate::connect_client::session_ended_of(err) {
                // `connect.<intent>` (or `connect.lost`) of a shell session.
                Some(ended) => {
                    let data = session_data(ended);
                    crate::output::json_error_line(&ended.code(), None, &message, Some(&data))
                }
                None => crate::output::json_error_line(code.name(), None, &message, None),
            },
        },
    };
    line.into_iter().collect()
}

/// The human text of a failure as lines: the chain joined by `: ` as
/// [`crate::exit::message_for`] joins it, except that a
/// [`Listing`](crate::output::Listing)'s items and tail start lines of their
/// own. The only line breaks are these; a newline inside any message stays
/// in its line (the one-line writer escapes it).
fn human_failure(err: &anyhow::Error) -> Vec<String> {
    fn append(lines: &mut [String], text: &str) {
        if let Some(last) = lines.last_mut()
            && !text.is_empty()
        {
            if !last.is_empty() {
                last.push_str(": ");
            }
            last.push_str(text);
        }
    }
    let mut lines = vec![String::new()];
    for cause in err
        .chain()
        .filter(|cause| cause.downcast_ref::<crate::exit::CodedError>().is_none())
    {
        match cause.downcast_ref::<crate::output::Listing>() {
            Some(listing) => {
                append(&mut lines, &listing.head);
                lines.extend(listing.items.iter().map(|item| format!("  {item}")));
                lines.extend(listing.tail.iter().cloned());
            }
            None => append(&mut lines, &cause.to_string()),
        }
    }
    lines
}

// A session error is JSON data here; its Display owns human escaping.
fn session_data(ended: &crate::connect_client::SessionEnded) -> serde_json::Value {
    serde_json::json!({
        "intent": ended.intent.map(crate::connect_client::wire::Intent::name),
        "error": ended.error.as_ref().map(|error| serde_json::json!({
            "code": crate::output::remote_text(&error.code),
            "message": crate::output::remote_text(&error.message),
        })),
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn session_error_data_stays_raw_while_display_is_one_line() {
        let hostile = "value\u{202e}\x1b\n\tforged";
        let ended = crate::connect_client::SessionEnded {
            intent: None,
            error: Some(crate::connect_client::wire::WireError {
                code: hostile.into(),
                message: hostile.into(),
            }),
            detail: None,
        };
        let data = super::session_data(&ended);
        assert_eq!(data["error"]["code"], hostile);
        assert_eq!(data["error"]["message"], hostile);
        let decoded: serde_json::Value =
            serde_json::from_str(&crate::output::json_line(&data).unwrap()).unwrap();
        assert_eq!(decoded, data);
        let line = crate::output::one_line(&ended.to_string());
        assert_eq!(line.matches('\n').count(), 1, "{line:?}");
        assert!(
            !line
                .trim_end()
                .chars()
                .any(crate::output::is_terminal_unsafe)
        );
        let ended = crate::connect_client::SessionEnded {
            error: None,
            ..ended
        };
        assert!(super::session_data(&ended)["error"].is_null());
    }
}

#[cfg(target_os = "linux")]
pub mod host_update;
