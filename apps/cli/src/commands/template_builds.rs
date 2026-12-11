//! Read and follow template builds through the saved user login.

use std::time::{Duration, Instant};

use anyhow::{Context, Result};

mod logs;
use serde_json::Value;

use crate::commands::resolve::{self, Resource, field};
use crate::commands::sandbox::{client, print_next_cursor, segment, shell_quote};
use crate::output;

const WAIT_RETRY_WINDOW: Duration = Duration::from_secs(120);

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
    /// Start a Dockerfile or JSON recipe build (COPY contexts need the SDK or dashboard).
    Start(StartArgs),
    /// Request cancellation of a build.
    Cancel(CancelArgs),
    /// Read step output, or list the available steps.
    Logs(logs::Args),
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
        Some(BuildCommand::Start(args)) => start(args),
        Some(BuildCommand::Cancel(args)) => cancel(args),
        Some(BuildCommand::Logs(args)) => logs::run(args),
        None => list(&args.list),
    }
}

fn list(args: &BuildListArgs) -> Result<()> {
    let client = client(args.page.json)?;
    let template = args
        .template
        .as_deref()
        // A read filter: an archived template's builds are listed by its
        // slug as by its id.
        .map(|value| resolve::template(&client, value, resolve::Archived::Fallback))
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
            shell_quote(&output::remote_text(template))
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
        "minDiskGiB",
        "defaultDiskGiB",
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
    let client = client(args.json)?.with_status_details();
    get_with_client(&client, args)
}

pub(crate) fn get_with_client(client: &crate::api::Client, args: &GetArgs) -> Result<()> {
    let path = format!("/v1/template-builds/{}", segment(&args.id)?);
    let mut previous = None;
    let mut wait_ms = 30_000;
    let build = loop {
        let build: Value = if args.wait {
            // Builds request a 30 s hold. Older servers share the operation
            // schema's 25 s ceiling; retry that read once with the older limit.
            // Do not change the hold used by sandbox operations or log reads.
            let query = [("waitMs", wait_ms.to_string())];
            let timeout = Duration::from_secs(30) + Duration::from_millis(wait_ms);
            let deadline = Instant::now() + WAIT_RETRY_WINDOW;
            match crate::api::retry_transient(deadline, true, || {
                let left = deadline.saturating_duration_since(Instant::now());
                client.request(
                    crate::api::Method::Get,
                    &path,
                    &query,
                    crate::api::Body::None,
                    None,
                    left.min(timeout),
                )
            }) {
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

#[derive(Debug, clap::Args)]
pub struct StartArgs {
    /// Existing template id, slug or name; a missing valid slug creates a template.
    #[arg(long, value_name = "T")]
    pub template: String,
    /// Dockerfile subset, at most 65536 bytes.
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with = "recipe",
        required_unless_present = "recipe"
    )]
    pub dockerfile: Option<std::path::PathBuf>,
    /// JSON recipe object, at most 65536 bytes.
    #[arg(long, value_name = "FILE")]
    pub recipe: Option<std::path::PathBuf>,
    #[command(flatten)]
    pub target: crate::commands::template::TargetArgs,
    /// Build argument KEY=VALUE (repeatable).
    #[arg(long, value_name = "K=V", value_parser = crate::commands::sandbox::parse_key_value)]
    pub build_arg: Vec<(String, String)>,
    /// Build VM vCPUs.
    #[arg(long, value_name = "N")]
    pub cpu: Option<u32>,
    /// Build VM memory in MiB.
    #[arg(long, value_name = "MiB")]
    pub memory: Option<u32>,
    /// Build VM disk in GiB.
    #[arg(long, value_name = "GiB")]
    pub disk: Option<u32>,
    /// Require nested KVM for sandboxes from the resulting revision; the build VM stays masked.
    #[arg(
        long,
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true
    )]
    pub nested_virt: Option<bool>,

    /// Explicitly disable nested virtualization.
    #[arg(long, conflicts_with = "nested_virt")]
    pub no_nested_virt: bool,

    /// Revision default disk in GiB.
    #[arg(long, value_name = "GiB")]
    pub default_disk: Option<u32>,
    /// Step time budget, 1–1440 minutes.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u16).range(1..=1440))]
    pub timeout_minutes: Option<u16>,
    /// Do not reuse or join an identical build.
    #[arg(long)]
    pub no_cache: bool,
    /// Follow the build until it finishes.
    #[arg(long)]
    pub wait: bool,
    /// Emit JSON instead of human-readable text (with --wait, the final build).
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct CancelArgs {
    /// Build id.
    pub id: String,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

pub(crate) fn cancel_build(client: &crate::api::Client, id: &str) -> Result<Value> {
    client
        .send(
            crate::api::Method::Post,
            &format!("/v1/template-builds/{}/cancel", segment(id)?),
            Some(&serde_json::json!({})),
        )
        .map_err(crate::commands::template::write_error)
}

fn cancel(args: &CancelArgs) -> Result<()> {
    let client = client(args.json)?;
    let build = cancel_build(&client, &args.id)?;
    if args.json {
        output::json(&build)
    } else {
        print_build(&build)
    }
}

fn read_source(path: &std::path::Path) -> Result<String> {
    use std::io::Read;
    const MAX_BYTES: u64 = 65536;
    let file = std::fs::File::open(path).context("opening the build source")?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .context("reading the build source")?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_BYTES,
        "build source exceeds 65536 bytes"
    );
    String::from_utf8(bytes).context("build source must be UTF-8")
}

const COPY_HINT: &str = "COPY builds need the SDK or dashboard for now";

fn start(args: &StartArgs) -> Result<()> {
    let client = client(args.json)?.with_status_details();
    let mut body = serde_json::json!({});
    if let Some(path) = &args.dockerfile {
        let source = read_source(path)?;
        anyhow::ensure!(!source.is_empty(), "the Dockerfile is empty");
        body["dockerfile"] = source.into();
    }
    if let Some(path) = &args.recipe {
        let recipe: Value =
            serde_json::from_str(&read_source(path)?).context("parsing the JSON recipe")?;
        anyhow::ensure!(recipe.is_object(), "the JSON recipe must be an object");
        body["recipe"] = recipe;
    }
    body["template"] = match resolve::resolve(&client, Resource::Template, &args.template) {
        Ok(template) => {
            serde_json::json!({"id": resolve::id_or_value(template.as_ref(), &args.template)?})
        }
        Err(error)
            if crate::api::api_error_of(&error).is_none()
                && crate::exit::code_for(&error) == crate::exit::ExitCode::NotFound
                && crate::commands::template::parse_slug(&args.template).is_ok() =>
        {
            serde_json::json!({"slug": args.template})
        }
        Err(error) => return Err(error),
    };
    args.target.apply(&client, &mut body)?;
    if let Some(nested) = args.nested_virt.or(args.no_nested_virt.then_some(false)) {
        body["nestedVirt"] = nested.into();
    }
    for (key, value) in [
        ("cpuCount", args.cpu),
        ("memoryMiB", args.memory),
        ("diskGiB", args.disk),
        ("defaultDiskGiB", args.default_disk),
        ("timeoutMinutes", args.timeout_minutes.map(u32::from)),
    ] {
        if let Some(value) = value {
            body[key] = value.into();
        }
    }
    if !args.build_arg.is_empty() {
        // A later `--build-arg` of the same name wins, as with Docker.
        let mut build_args = serde_json::Map::new();
        for (name, value) in &args.build_arg {
            build_args.insert(name.clone(), Value::from(value.clone()));
        }
        body["buildArgs"] = Value::Object(build_args);
    }
    if args.no_cache {
        body["noCache"] = true.into();
    }
    let created: Value = client
        .mutate(crate::api::Method::Post, "/v1/template-builds", &body)
        .map_err(|error| {
            if crate::api::api_error_of(&error).is_some_and(|api| {
                api.code.contains("build_context")
                    || api
                        .data
                        .as_ref()
                        .is_some_and(|data| data.to_string().contains("build_context"))
            }) {
                error.context(COPY_HINT)
            } else {
                crate::commands::template::write_error(error)
            }
        })?;
    let build = &created["build"];
    let id = resolve::id(build)?;
    if present(&created, "contextUpload")
        || build.get("state").and_then(Value::as_str) == Some("AWAITING_CONTEXT")
        || build.get("phase").and_then(Value::as_str) == Some("build_context")
    {
        // A joined build belongs to its original submitter. Never cancel it.
        if created.get("joined").and_then(Value::as_bool) != Some(true) {
            cancel_build(&client, id).with_context(|| {
                format!(
                    "{COPY_HINT}; cancelling accepted build `{}`",
                    output::remote_text(id)
                )
            })?;
        }
        anyhow::bail!("{COPY_HINT}");
    }
    if !args.json {
        output::line(format!("joined: {}", field(&created, "joined")))?;
        output::line(format!("cacheHit: {}", field(&created, "cacheHit")))?;
    }
    if args.wait {
        if !args.json {
            output::diagnostic(format!("accepted build `{id}`"))?;
        }
        get_with_client(
            &client,
            &GetArgs {
                id: id.to_owned(),
                wait: true,
                json: args.json,
            },
        )
        .with_context(|| {
            format!("inspect build `{id}` with `wssp template builds get {id} --wait`")
        })
    } else if args.json {
        output::json(&created)
    } else {
        print_build(build)
    }
}
