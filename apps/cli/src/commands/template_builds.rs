//! Read and follow template builds through the saved user login.

use std::time::Duration;

use anyhow::Result;
use serde_json::Value;

use crate::commands::resolve::{self, Resource, field};
use crate::commands::sandbox::{client, print_next_cursor, segment, shell_quote};
use crate::output;

const STATES: [&str; 10] = [
    "AWAITING_CONTEXT",
    "QUEUED",
    "PLACING",
    "RUNNING",
    "STOPPING",
    "CAPTURING",
    "CANCELLING",
    "SUCCEEDED",
    "FAILED",
    "CANCELLED",
];

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: Option<BuildCommand>,
    #[command(flatten)]
    pub list: BuildListArgs,
}

#[derive(Debug, clap::Subcommand)]
pub enum BuildCommand {
    /// Show one build, optionally following it until it finishes.
    Get(GetArgs),
}

#[derive(Debug, clap::Args)]
pub struct BuildListArgs {
    /// Template id, slug or name.
    #[arg(long, value_name = "T")]
    pub template: Option<String>,
    /// Only builds in this state (case-insensitive).
    #[arg(long, value_parser = parse_state, value_name = "STATE")]
    pub state: Option<String>,
    #[command(flatten)]
    pub page: crate::commands::template::ListArgs,
}

#[derive(Debug, clap::Args)]
pub struct GetArgs {
    /// Build id.
    pub id: String,
    /// Emit the API JSON (with --wait, only the final build).
    #[arg(long)]
    pub json: bool,
    /// Follow state/phase changes until SUCCEEDED, FAILED or CANCELLED.
    #[arg(long)]
    pub wait: bool,
}

fn parse_state(value: &str) -> Result<String, String> {
    let upper = value.to_ascii_uppercase();
    if STATES.contains(&upper.as_str()) {
        Ok(upper)
    } else {
        Err(format!("expected one of {}", STATES.join(", ")))
    }
}

pub(crate) fn run(args: &Args) -> Result<()> {
    match &args.command {
        Some(BuildCommand::Get(args)) => get(args),
        None => list(&args.list),
    }
}

fn list(args: &BuildListArgs) -> Result<()> {
    let client = client(args.page.json)?;
    let template = args
        .template
        .as_deref()
        .map(|value| resolve::resolve(&client, Resource::Template, value))
        .transpose()?
        .flatten();
    let mut query = crate::commands::pool::page_query(&args.page);
    if let Some(value) = &args.template {
        query.push((
            "templateId",
            resolve::id_or_value(template.as_ref(), value)?.to_owned(),
        ));
    }
    if let Some(state) = &args.state {
        query.push(("state", state.clone()));
    }
    let page: Value = client.get("/v1/template-builds", &query)?;
    if args.page.json {
        return output::json(&page);
    }
    // Slug enrichment is optional: builds may be readable without templates:read.
    // A filter already attempted discovery; do not repeat a forbidden scan.
    let templates = match template {
        Some(template) => vec![template],
        None if args.template.is_none() => {
            resolve::all(&client, Resource::Template).unwrap_or_default()
        }
        None => Vec::new(),
    };
    output::line(format!(
        "{:<26} {:<26} {:<18} {:<24} {:<24} RESULT",
        "ID", "TEMPLATE", "STATE", "PHASE", "CREATED"
    ))?;
    if let Some(items) = page.get("items").and_then(Value::as_array) {
        for item in items {
            let template = templates
                .iter()
                .find(|template| template.get("id") == item.get("templateId"))
                .map_or_else(
                    || field(item, "templateId"),
                    |template| field(template, "slug"),
                );
            output::line(format!(
                "{:<26} {:<26} {:<18} {:<24} {:<24} {}",
                field(item, "id"),
                template,
                field(item, "state"),
                field(item, "phase"),
                field(item, "createdAt"),
                result(item)
            ))?;
        }
    }
    let mut command = String::from("wssp template builds");
    if let Some(template) = &args.template {
        command.push_str(&format!(
            " --template {}",
            shell_quote(&output::remote_message(template))
        ));
    }
    if let Some(state) = &args.state {
        command.push_str(&format!(" --state {state}"));
    }
    if let Some(limit) = args.page.limit {
        command.push_str(&format!(" --limit {limit}"));
    }
    print_next_cursor(&page, &command)
}

fn present(value: &Value, key: &str) -> bool {
    value.get(key).is_some_and(|value| !value.is_null())
}

fn result(build: &Value) -> String {
    for key in ["revisionId", "cacheHitRevisionId"] {
        if present(build, key) {
            return field(build, key);
        }
    }
    if present(build, "errorCode") {
        let mut result = field(build, "errorCode");
        if present(build, "errorDetail") {
            result.push_str(&format!(":{}", field(build, "errorDetail")));
        }
        return result;
    }
    "-".to_owned()
}

fn print_build(build: &Value) -> Result<()> {
    output::line(format!("id: {}", field(build, "id")))?;
    output::line(format!("template: {}", field(build, "templateId")))?;
    for key in ["tag", "state", "phase"] {
        output::line(format!("{key}: {}", field(build, key)))?;
    }
    let target = if present(build, "poolId") {
        format!("pool {}", field(build, "poolId"))
    } else if present(build, "hostId") {
        format!("host {}", field(build, "hostId"))
    } else {
        "-".to_owned()
    };
    output::line(format!("target: {target}"))?;
    output::line("steps: n  kind  state  exitCode")?;
    if let Some(steps) = build.get("steps").and_then(Value::as_array) {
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
    for key in [
        "revisionId",
        "cacheHitRevisionId",
        "errorCode",
        "errorDetail",
        "failureStepIndex",
        "failureExitCode",
        "egressModeReason",
        "createdAt",
        "completedAt",
    ] {
        output::line(format!("{key}: {}", field(build, key)))?;
    }
    if build.get("state").and_then(Value::as_str) == Some("FAILED") {
        if build.get("errorDetail").and_then(Value::as_str) == Some("guest_network_unavailable") {
            let host = if present(build, "hostId") {
                field(build, "hostId")
            } else {
                "<host>".to_owned()
            };
            output::line(format!(
                "hint: the host's egress guard could not give the build VM a network; see `wssp host get {host}` GUARD"
            ))?;
        }
        let detail = if present(build, "errorDetail") {
            format!(" ({})", field(build, "errorDetail"))
        } else {
            String::new()
        };
        output::line(format!("failed: {}{detail}", field(build, "errorCode")))?;
    }
    Ok(())
}

fn get(args: &GetArgs) -> Result<()> {
    let client = client(args.json)?;
    let path = format!("/v1/template-builds/{}", segment(&args.id)?);
    let mut previous = None;
    let mut wait_ms = 30_000;
    let build = loop {
        let build: Value = if args.wait {
            // Builds request a 30 s hold. Older servers share the operation
            // schema's 25 s ceiling; retry that read once with the older limit.
            // Do not change the hold used by sandbox operations or log reads.
            match client.request(
                crate::api::Method::Get,
                &path,
                &[("waitMs", wait_ms.to_string())],
                crate::api::Body::None,
                None,
                Duration::from_secs(30) + Duration::from_millis(wait_ms),
            ) {
                Ok(build) => build,
                Err(error)
                    if wait_ms == 30_000
                        && crate::api::api_error_of(&error)
                            .is_some_and(|api| api.status == 400 && api.code == "BAD_REQUEST") =>
                {
                    wait_ms = crate::api::WAIT_MAX_MS;
                    continue;
                }
                Err(error) => return Err(error),
            }
        } else {
            client.get(&path, &[])?
        };
        let state = build.get("state").and_then(Value::as_str).unwrap_or("-");
        let progress = (field(&build, "state"), field(&build, "phase"));
        if args.wait && !args.json && previous.as_ref() != Some(&progress) {
            output::diagnostic(format!("{} {}", progress.0, progress.1))?;
        }
        let terminal = matches!(state, "SUCCEEDED" | "FAILED" | "CANCELLED");
        if !args.wait || terminal {
            break build;
        }
        previous = Some(progress);
    };
    if args.json {
        output::json(&build)?;
    } else {
        print_build(&build)?;
    }
    if args.wait {
        let state = build.get("state").and_then(Value::as_str).unwrap_or("-");
        if matches!(state, "FAILED" | "CANCELLED") {
            let mut failure = build.clone();
            failure["outcome"] = Value::String(state.to_ascii_lowercase());
            return Err(crate::commands::sandbox::operation_failure(
                &args.id, &failure,
            ));
        }
    }
    Ok(())
}
