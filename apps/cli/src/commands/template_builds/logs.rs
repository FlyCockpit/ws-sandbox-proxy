//! Cursor-paged output of an executed build step.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;

use crate::commands::resolve::field;
use crate::commands::sandbox::exec::{OutputPage, OutputRange, output_ranges};
use crate::commands::sandbox::{client, segment};
use crate::output;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Build id.
    pub id: String,
    /// Executed step number, 0–255; omit to list steps.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u16).range(0..=255))]
    pub step: Option<u16>,
    /// Long-poll until the step finishes, draining its output.
    #[arg(long, requires = "step")]
    pub follow: bool,
    /// Emit each API log page as a JSON line (or the steps when --step is omitted).
    #[arg(long)]
    pub json: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Steps<'a> {
    build_id: &'a str,
    steps: &'a Value,
}

pub(super) fn run(args: &Args) -> Result<()> {
    run_inner(args).map_err(crate::commands::sandbox::output_closed)
}

fn run_inner(args: &Args) -> Result<()> {
    let client = client(args.json)?;
    let id = segment(&args.id)?;
    let build_path = format!("/v1/template-builds/{id}");
    let Some(step) = args.step else {
        let build: Value = client
            .get(&build_path, &[])
            .map_err(crate::commands::template::write_error)?;
        if args.json {
            output::json(&Steps {
                build_id: id,
                steps: &build["steps"],
            })?;
        } else {
            output::line("steps: n  kind  state  exitCode")?;
            if let Some(steps) = build["steps"].as_array() {
                for step in steps {
                    output::line(format!(
                        "  {}  {}  {}  {}",
                        field(step, "n"),
                        field(step, "kind"),
                        field(step, "state"),
                        field(step, "exitCode")
                    ))?;
                }
            }
        }
        return output::diagnostic("pass --step <n> to read a step's logs");
    };
    let path = format!("{build_path}/logs");
    let mut cursor: Option<String> = None;
    let mut seen_cursors = HashSet::new();
    let mut hints = HashSet::new();
    let mut attempt = None;
    let mut delivered = 0;
    let mut terminal_build = None;
    loop {
        let started = Instant::now();
        let mut query = vec![("step", step.to_string())];
        if let Some(cursor) = &cursor {
            query.push(("cursor", cursor.clone()));
        }
        let read_page = || {
            client.get_held(
                &path,
                &query,
                if args.follow && terminal_build.is_none() {
                    crate::api::WAIT_MAX_MS
                } else {
                    0
                },
            )
        };
        let page: Value = if args.follow {
            crate::api::retry_poll(Instant::now() + Duration::from_secs(120), read_page)
        } else {
            read_page()
        }
        .map_err(crate::commands::template::write_error)?;
        anyhow::ensure!(
            page["buildId"].as_str() == Some(id),
            "the log page belongs to a different build"
        );
        anyhow::ensure!(
            page["step"]["n"].as_u64() == Some(u64::from(step)),
            "the log page belongs to a different step"
        );
        if args.json {
            output::json(&page)?;
        } else if let Some(items) = page["hints"].as_array() {
            for hint in items {
                if hints.insert(hint.to_string()) {
                    output::diagnostic(format!("# hint: {}", field(hint, "message")))?;
                }
            }
        }
        let mut has_more = false;
        if !page["output"].is_null() {
            let output: OutputPage = serde_json::from_value(page["output"].clone())
                .context("parsing the step output")?;
            if attempt.is_some_and(|previous| previous != output.attempt) {
                delivered = 0;
                seen_cursors.clear();
                if !args.json {
                    output::diagnostic("# hint: command restarted; output begins again")?;
                }
            }
            attempt = Some(output.attempt);
            if !args.json {
                for range in output_ranges(&output, &mut delivered)? {
                    match range {
                        OutputRange::Bytes { bytes, .. } => output::bytes_flushed(&bytes)?,
                        OutputRange::Gap { start, end } => output::diagnostic(format!(
                            "# hint: output bytes {start}–{end} were not retained"
                        ))?,
                    }
                }
            }
            has_more = output.has_more;
            if has_more {
                anyhow::ensure!(
                    cursor.as_ref() != Some(&output.next_cursor)
                        && seen_cursors.insert(output.next_cursor.clone()),
                    "the log page made no progress"
                );
            } else {
                seen_cursors.clear();
            }
            cursor = Some(output.next_cursor);
        }
        if has_more {
            continue;
        }
        let state = page["step"]["state"].as_str().unwrap_or("pending");
        // Drain pages already available before ending a finished step. A
        // failed step may never get a command output completion watermark.
        if !args.follow || matches!(state, "succeeded" | "failed") {
            return Ok(());
        }
        if let Some(state) = &terminal_build {
            return output::diagnostic(format!("# build {state}; step {step} did not finish"));
        }
        // A cancelled build or an earlier failure can leave this step pending
        // or running. Check once per idle cycle, then drain again without a hold
        // to catch output that arrived before the build became terminal.
        let build: Value =
            crate::api::retry_poll(Instant::now() + Duration::from_secs(120), || {
                client.get(&build_path, &[])
            })
            .map_err(crate::commands::template::write_error)?;
        if let Some(state @ ("SUCCEEDED" | "FAILED" | "CANCELLED")) = build["state"].as_str() {
            terminal_build = Some(state.to_owned());
        }
        if started.elapsed() < Duration::from_millis(500) {
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}
