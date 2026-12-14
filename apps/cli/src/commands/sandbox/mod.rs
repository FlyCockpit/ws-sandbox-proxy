//! `wssp sandbox …`: the `/v1` sandbox routes (packages/sandbox-contracts/src/routes.ts)
//! with the user login (`src/user_state.rs`).
//!
//! Mutations send one idempotency key and are re-sent unchanged only while the
//! answer is transient (`Client::mutate`). Accepted operations are followed
//! with held reads (`waitMs`) of `GET /v1/operations/{id}`.

mod capture;
mod credentials;
pub(crate) mod exec;
mod files;
mod forward;
mod ports;
mod shell;
#[cfg(feature = "ssh")]
pub mod ssh;
pub mod sync;

use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::{Value, json};

use crate::api::{Client, Method, MutationReceipt, OperationError, WAIT_MS};
use crate::commands::resolve::sandbox_action;
use crate::exit::{CodedError, ExitCode};
use crate::output;

/// How long a `--wait` (or a file or process call) follows its operation.
const OPERATION_DEADLINE: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: SandboxCommand,
}

#[derive(Debug, clap::Subcommand)]
pub enum SandboxCommand {
    /// Create a sandbox from a template on a pool or one of your hosts.
    Create(CreateArgs),
    /// Capture a sandbox into an existing or new private template.
    Capture(capture::Args),
    /// List sandboxes (all non-deleted states by default, newest first).
    #[command(
        after_help = "Sandbox states: REQUESTED, SCHEDULED, PROVISIONING, READY, STOPPING, STOPPED, RECLAIMING, DELETED, UNREACHABLE, RECOVERED, HOST_LOST, ERROR, WAITING_FOR_CAPACITY, OFFLOADED.\nQUEUED is an operation state; a destroyed sandbox is DELETED."
    )]
    List(ListArgs),
    /// Show one sandbox.
    Get(GetArgs),
    /// Inspect an accepted sandbox operation by its operation ID.
    ///
    /// Commands show the host-confirmed runningSince time. With that time set,
    /// DISPATCHED and ACCEPTED commands display as RUNNING. --json preserves the recorded state.
    /// The time stays available after the command ends.
    Operation(OperationArgs),
    /// Run a command in a sandbox and stream its output; exits with the command's exit code.
    #[command(
        long_about = "Waits for the command to finish, streams its output, and exits with its exit code. WSSP failures have their own exit codes.

With --detach, prints the command operation ID and returns. The command runs until it exits, is stopped, hits an explicit --timeout, or the sandbox stops (including lease expiry) or is destroyed. A host reload or update drains running commands up to its quiesce limit, then stops the rest. An outage also ends the command if it lasts longer than the host’s max_carry.

The day-long example requires an eligible sandbox lease long enough to cover the job.

Examples

    wssp sandbox exec my-sandbox -- echo ready
    wssp sandbox exec --detach my-sandbox -- sleep 86400
    wssp sandbox logs --follow OPERATION_ID
    wssp sandbox ps --all my-sandbox
    wssp sandbox stop-command OPERATION_ID"
    )]
    Exec(exec::ExecArgs),
    /// Open a shell in a sandbox, or run a command there interactively; exits with the remote status.
    Shell(shell::ShellArgs),
    /// Forward local ports (or a local Unix socket) to ports on a sandbox's loopback.
    Forward(forward::ForwardArgs),
    /// List running commands or page through command history with --all.
    ///
    /// History includes literal command arguments. Anyone with commands:read
    /// on the sandbox can see them. STARTED shows the host-confirmed start time.
    /// With a start time, DISPATCHED and ACCEPTED commands display as RUNNING.
    /// ENDED shows when the outcome was first recorded. --json uses runningSince
    /// for the start time and preserves the recorded state.
    Ps(exec::PsArgs),
    /// Print a command's retained output by operation id.
    ///
    /// Use --follow to keep reading until completion. If the output has expired,
    /// the command exits with an error. Inspect the operation for its status.
    Logs(exec::LogsArgs),
    /// Request cancellation of a sandbox command by operation ID.
    ///
    /// Returns when the request is accepted. Use logs --follow to observe
    /// completion and read retained output. A finished command is a successful no-op.
    StopCommand(exec::StopCommandArgs),
    /// Stop a sandbox (its disk is kept).
    Stop(LifecycleArgs),
    /// Start a stopped sandbox again (cold reconnect).
    Start(StartArgs),
    /// Resize a sandbox's vCPU or memory (stops if running, then cold-starts).
    Resize(ResizeArgs),
    /// Destroy a sandbox and its disk.
    Destroy(DestroyArgs),
    /// Guest files: list, stat, read, write, mkdir, move and remove.
    Files(files::Args),
    /// Push a local working tree (or git checkout) into a sandbox.
    Push(sync::PushArgs),
    /// Pull a guest file or directory back as a verified tar stream.
    Pull(sync::PullArgs),
    /// Preview tunnel ports: show, expose, change, close and link.
    Ports(ports::Args),
    /// Attach or free saved tool sign-ins on a sandbox.
    #[command(visible_alias = "credential")]
    Credentials(credentials::Args),
}

#[derive(Debug, clap::Args)]
pub struct CreateArgs {
    /// Template id, slug or name, `slug:tag`, `template/<id>` or `revision/<id>`.
    #[arg(long, value_name = "SEL")]
    pub template: String,

    /// Pool id, slug or name; place the sandbox through this pool.
    #[arg(
        long,
        value_name = "ID",
        conflicts_with = "host",
        required_unless_present = "host"
    )]
    pub pool: Option<String>,

    /// Host id, slug or name; place the sandbox on this host (one of yours).
    #[arg(long, value_name = "ID")]
    pub host: Option<String>,

    /// Sandbox name (default: a generated adjective-noun name).
    #[arg(long, value_name = "N")]
    pub name: Option<String>,

    /// Lease, e.g. `30m`, `2h`, `1d` (`0`: no lease timer where policy allows it; default 5m).
    #[arg(long, value_name = "DUR", value_parser = parse_duration_ms)]
    pub timeout: Option<u64>,

    /// vCPUs (default: the template revision's).
    #[arg(long, value_name = "N")]
    pub cpu: Option<u32>,

    /// Guest memory in MiB (default: the template revision's).
    #[arg(long, value_name = "MiB")]
    pub memory: Option<u32>,

    /// Root disk in GiB (default: the template revision's).
    #[arg(long, value_name = "GiB")]
    pub disk: Option<u32>,

    /// Declare a preview-tunnel port at create (repeatable, up to 8).
    #[arg(long = "port", value_name = "N", value_parser = clap::value_parser!(u16).range(1..))]
    pub ports: Vec<u16>,

    /// Expose nested KVM (requires an opted-in host); omitted uses the API default.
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

    /// Metadata label `key=value` (repeatable).
    #[arg(long, value_name = "K=V", value_parser = parse_key_value)]
    pub metadata: Vec<(String, String)>,

    /// Saved tool sign-in id or name to attach on create (repeatable, up to 8; requires `credentials:use`).
    #[arg(long = "credential", value_name = "LOGIN")]
    pub credentials: Vec<String>,

    /// Wait until the sandbox is READY (or fails).
    #[arg(long)]
    pub wait: bool,

    /// Emit JSON with the sandbox id in both modes; --wait includes the full sandbox.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct ListArgs {
    /// Only sandboxes in this state (repeatable), e.g. `--state STOPPED` or `--state DELETED`.
    #[arg(long = "state", value_name = "S")]
    pub states: Vec<String>,

    /// Page size, 1–100 (default 20).
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u16).range(1..=100))]
    pub limit: Option<u16>,

    /// Continue after a previous page (`nextCursor`).
    #[arg(long, value_name = "C")]
    pub cursor: Option<String>,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct GetArgs {
    /// Sandbox id or exact name.
    pub id: String,

    /// Wait until the sandbox is READY (or will not become READY), e.g. to
    /// resume an interrupted `sandbox create --wait`.
    #[arg(long)]
    pub wait: bool,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct OperationArgs {
    pub id: String,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct LifecycleArgs {
    /// Sandbox id or exact name.
    pub id: String,

    /// Wait until the operation finishes (and, for `start`, the sandbox is READY).
    #[arg(long)]
    pub wait: bool,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct DestroyArgs {
    #[command(flatten)]
    pub lifecycle: LifecycleArgs,

    /// Destroy without asking. Required with `--json` or without a terminal (else exit 2, nothing sent); a terminal is asked first
    #[arg(short, long)]
    pub yes: bool,
}

#[derive(Debug, clap::Args)]
pub struct StartArgs {
    #[command(flatten)]
    pub lifecycle: LifecycleArgs,

    /// New lease, counted from when the start is accepted: `30m`, `2h`, `1d` (`0`: no lease timer where policy
    /// allows it). Later starts reuse it. Default: the sandbox's remembered lease (the latest one its create, a
    /// start or a renewal set).
    #[arg(long, value_name = "DUR", value_parser = parse_duration_ms)]
    pub timeout: Option<u64>,
}

#[derive(Debug, clap::Args)]
pub struct ResizeArgs {
    /// Sandbox id or exact name.
    pub id: String,

    /// Target vCPU count (1–32).
    #[arg(long, value_name = "N", required_unless_present = "memory")]
    pub cpu: Option<u32>,

    /// Target memory in MiB (512–65536 in 256 MiB steps).
    #[arg(long, value_name = "MiB", required_unless_present = "cpu")]
    pub memory: Option<u32>,

    /// New lease, counted from when the resize start is accepted: `30m`, `2h`, `1d` (`0`: no lease timer where policy allows it).
    #[arg(long, value_name = "DUR", value_parser = parse_duration_ms)]
    pub timeout: Option<u64>,

    /// Offload and restore onto any eligible host if the current host lacks capacity.
    #[arg(long)]
    pub use_any_host: bool,

    /// Wait until the operation finishes and the sandbox is READY again.
    #[arg(long)]
    pub wait: bool,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &Args, quiet: bool) -> Result<()> {
    match &args.command {
        SandboxCommand::Create(args) => create(args),
        SandboxCommand::Capture(args) => capture::run(args),
        SandboxCommand::List(args) => list(args),
        SandboxCommand::Get(args) => get(args),
        SandboxCommand::Operation(args) => operation(args),
        SandboxCommand::Exec(args) => exec::exec(args),
        SandboxCommand::Shell(args) => shell::shell(args),
        SandboxCommand::Forward(args) => forward::forward(args),
        SandboxCommand::Ps(args) => exec::ps(args),
        SandboxCommand::Logs(args) => exec::logs(args),
        SandboxCommand::StopCommand(args) => exec::stop_command(args),
        SandboxCommand::Stop(args) => lifecycle(args, Lifecycle::Stop),
        SandboxCommand::Start(args) => lifecycle(&args.lifecycle, Lifecycle::Start(args.timeout)),
        SandboxCommand::Resize(args) => resize(args),
        SandboxCommand::Destroy(args) => destroy(args),
        SandboxCommand::Files(args) => files::run(args),
        SandboxCommand::Push(args) => sync::push(args, quiet),
        SandboxCommand::Pull(args) => sync::pull(args, quiet),
        SandboxCommand::Ports(args) => ports::run(args),
        SandboxCommand::Credentials(args) => credentials::run(args),
    }
}

/// The logged-in client; exit 7 before any network call without a login.
pub(crate) fn client(json: bool) -> Result<Client> {
    output::set_json_errors(json);
    Client::new(&crate::user_state::require_credential()?)
}

/// A path segment from user input: `/v1` ids are `[A-Za-z0-9_-]{1,64}`.
pub(crate) fn segment(id: &str) -> Result<&str> {
    let valid = !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if valid {
        Ok(id)
    } else {
        Err(anyhow::anyhow!("invalid id `{}`", output::remote_text(id)))
            .context(CodedError::new(ExitCode::Usage))
    }
}

/// A write to a closed stdout or stderr (`| head`) becomes exit 141; any
/// other error is returned unchanged.
pub(crate) fn output_closed(error: anyhow::Error) -> anyhow::Error {
    if crate::exit::is_broken_pipe(&error) {
        closed_output_error("the output was closed (broken pipe)".to_owned())
    } else {
        error
    }
}

/// The exit-141 error, without the I/O cause that `main` treats as success.
pub(crate) fn closed_output_error(message: String) -> anyhow::Error {
    anyhow::Error::msg(message).context(CodedError::new(ExitCode::OutputClosed))
}

/// Parse `90s`, `30m`, `2h`, `1d`, `500ms` or `0` into milliseconds.
pub fn parse_duration_ms(text: &str) -> Result<u64, String> {
    let text = text.trim();
    if text == "0" {
        return Ok(0);
    }
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| DURATION_UNIT.to_owned())?;
    let (number, unit) = text.split_at(split);
    let number: u64 = number
        .parse()
        .map_err(|_| "is not a duration: a whole number and a unit, e.g. `30m`".to_owned())?;
    let factor = match unit {
        "ms" => 1,
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => return Err(DURATION_UNIT.to_owned()),
    };
    number
        .checked_mul(factor)
        .ok_or_else(|| "is too long a duration".to_owned())
}

/// Validator reasons never repeat the value: clap already quotes it (and the
/// JSON usage error bounds it), so a reason stays readable whatever was typed.
const DURATION_UNIT: &str = "needs a unit: ms, s, m, h or d";

/// Parse `KEY=VALUE`.
pub fn parse_key_value(text: &str) -> Result<(String, String), String> {
    match text.split_once('=') {
        Some((key, value)) if !key.is_empty() => Ok((key.to_owned(), value.to_owned())),
        _ => Err("expected `KEY=VALUE`".to_owned()),
    }
}

fn str_field<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("-")
}

/// Follow an accepted operation until it leaves `pending`; fail unless it
/// succeeded. Returns the operation.
pub(crate) fn await_operation(
    client: &Client,
    operation_id: &str,
    reattach: bool,
) -> Result<Value> {
    let deadline = Instant::now() + OPERATION_DEADLINE;
    let path = format!("/v1/operations/{}", segment(operation_id)?);
    loop {
        let operation: Value =
            crate::api::retry_poll(deadline, || client.get_held(&path, &[], WAIT_MS))
                .with_context(|| operation_recovery(operation_id, reattach))?;
        let outcome = str_field(&operation, "outcome");
        if outcome != "pending" {
            return if outcome == "succeeded" {
                Ok(operation)
            } else {
                Err(operation_failure(operation_id, &operation))
            };
        }
        if Instant::now() >= deadline {
            anyhow::bail!(
                "operation `{operation_id}` is still {}; inspect it with `wssp sandbox operation -- {operation_id}`",
                output::remote_text(str_field(&operation, "state")),
            );
        }
    }
}

pub(crate) fn operation_failure(operation_id: &str, operation: &Value) -> anyhow::Error {
    let readiness_reason = operation
        .get("readinessReason")
        .and_then(|reason| {
            serde_json::from_value::<sandbox_protocol::ReadinessFailureReason>(reason.clone()).ok()
        })
        .filter(|reason| {
            let code = operation.get("errorCode").and_then(Value::as_str);
            code == Some("guest_unavailable")
                || code == Some("restore_boot_failed")
                || (matches!(
                    reason,
                    sandbox_protocol::ReadinessFailureReason::GuestSudoUnavailable
                        | sandbox_protocol::ReadinessFailureReason::GuestRootGranted
                        | sandbox_protocol::ReadinessFailureReason::RootDiskNotGrown
                        | sandbox_protocol::ReadinessFailureReason::SshIdentityIncomplete
                ) && code == Some(reason.as_str()))
        });
    let readiness_check = operation
        .get("readinessCheck")
        .and_then(|check| {
            serde_json::from_value::<sandbox_protocol::ReadinessCheck>(check.clone()).ok()
        })
        .filter(|check| readiness_reason.is_some_and(|reason| check.fits(reason)));
    let error = OperationError {
        guest_tooling_hint: readiness_check.is_none()
            && matches!(
                operation.get("kind").and_then(Value::as_str),
                Some(
                    "RUN_COMMAND"
                        | "GET_FILE"
                        | "PUT_FILE"
                        | "STAT_PATH"
                        | "LIST_DIR"
                        | "MKDIR"
                        | "REMOVE_PATH"
                        | "MOVE_PATH"
                )
            ),
        readiness_reason,
        readiness_check,
        operation_id: operation_id.to_owned(),
        outcome: str_field(operation, "outcome").to_owned(),
        state: str_field(operation, "state").to_owned(),
        error_code: operation
            .get("errorCode")
            .and_then(Value::as_str)
            .map(output::remote_text),
        reason: (operation["errorCode"] == "unsupported_capability"
            && operation["reason"] == "nested_virt")
            .then_some("nested_virt"),
    };
    let code = error.exit_code();
    anyhow::Error::new(error).context(CodedError::new(code))
}

/// Submit a typed-result operation (file metadata, process list), follow it
/// and read its result (`GET /v1/operations/{id}/result`).
pub(crate) fn result_operation<B: Serialize>(
    client: &Client,
    selector: &str,
    suffix: &str,
    body: &B,
) -> Result<Value> {
    let receipt = sandbox_action(client, selector, crate::api::SANDBOX_NOT_FOUND, |id| {
        client.mutate(Method::Post, &format!("/v1/sandboxes/{id}{suffix}"), body)
    })?;
    read_operation_result(client, &receipt)
}

fn read_operation_result(client: &Client, receipt: &MutationReceipt) -> Result<Value> {
    await_operation(client, &receipt.operation_id, false)?;
    let result_path = format!("/v1/operations/{}/result", segment(&receipt.operation_id)?);
    let deadline = Instant::now() + Duration::from_secs(120);
    let result: Value =
        crate::api::retry_poll(deadline, || client.get_held(&result_path, &[], WAIT_MS))
            .with_context(|| operation_recovery(&receipt.operation_id, false))?;
    result
        .get("result")
        .filter(|r| !r.is_null())
        .cloned()
        .context("the operation succeeded without a result")
}

/// What a wait for READY does on one observed state.
#[derive(Debug, PartialEq, Eq)]
enum ReadyWait {
    Ready,
    /// The sandbox can still reach READY on its own: keep following.
    Follow,
    /// It cannot reach READY any more (teardown or failure).
    Never,
    /// Only a start makes it READY.
    NeedsStart,
}

/// The one READY-wait policy, by the server's transition table. With
/// `only_reading` (`sandbox get --wait`, which starts nothing) a stopping,
/// stopped or offloaded sandbox needs a start; after an accepted create or
/// start those states are followed, as the operation still moves it. A state
/// this CLI does not know yet is followed until the deadline.
fn ready_wait(state: &str, only_reading: bool) -> ReadyWait {
    match state {
        "READY" => ReadyWait::Ready,
        // RECLAIMING and HOST_LOST lead only to DELETED/ERROR/RECLAIMING;
        // ERROR (and DELETED) is final for a wait.
        "ERROR" | "DELETED" | "HOST_LOST" | "RECLAIMING" => ReadyWait::Never,
        "STOPPING" | "STOPPED" | "OFFLOADED" if only_reading => ReadyWait::NeedsStart,
        _ => ReadyWait::Follow,
    }
}

/// Wait for a sandbox to be READY, by [`ready_wait`].
fn wait_ready(client: &Client, sandbox_id: &str, only_reading: bool) -> Result<Value> {
    wait_ready_for_generation(client, sandbox_id, None, only_reading)
}

fn wait_ready_for_generation(
    client: &Client,
    sandbox_id: &str,
    expected_generation: Option<u64>,
    only_reading: bool,
) -> Result<Value> {
    let deadline = Instant::now() + OPERATION_DEADLINE;
    let path = format!("/v1/sandboxes/{}", segment(sandbox_id)?);
    loop {
        let sandbox: Value = crate::api::retry_poll(deadline, || client.get(&path, &[]))?;
        let state = str_field(&sandbox, "state");
        let readiness = ready_wait(state, only_reading);
        let display_state = output::remote_text(state);
        let display_id = output::remote_text(sandbox_id);
        if let Some(expected) = expected_generation
            && let Some(actual) = sandbox.get("generation").and_then(Value::as_u64)
        {
            if actual > expected {
                anyhow::bail!(
                    "sandbox `{display_id}` boot generation {expected} was superseded by generation {actual}"
                );
            }
            if actual < expected && matches!(readiness, ReadyWait::Ready) {
                if Instant::now() >= deadline {
                    anyhow::bail!(
                        "sandbox `{display_id}` is still on generation {actual} waiting for generation {expected}"
                    );
                }
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
        }
        match readiness {
            ReadyWait::Ready => return Ok(sandbox),
            ReadyWait::Never => {
                anyhow::bail!("sandbox `{display_id}` is {display_state} and will not become READY")
            }
            ReadyWait::NeedsStart => {
                anyhow::bail!(
                    "sandbox `{display_id}` is {display_state} and will not become READY by itself; start it with `wssp sandbox start {} --wait`",
                    shell_quote(&display_id)
                )
            }
            ReadyWait::Follow => {
                if Instant::now() >= deadline {
                    anyhow::bail!("sandbox `{display_id}` is still {display_state}");
                }
                tracing::debug!(state, "waiting for the sandbox to be READY");
                std::thread::sleep(Duration::from_secs(2));
            }
        }
    }
}

fn print_sandbox(sandbox: &Value) -> Result<()> {
    for key in [
        "id",
        "name",
        "state",
        "relayStatus",
        "templateId",
        "templateRevisionId",
        "hostId",
        "originPoolId",
        "endAt",
        "createdAt",
    ] {
        let value = match sandbox.get(key) {
            Some(Value::String(text)) => output::remote_text(text),
            Some(Value::Null) | None => "-".to_owned(),
            Some(other) => output::remote_text(&other.to_string()),
        };
        output::line(format!("{key}: {value}"))?;
    }
    let lease = &sandbox["lease"];
    let effective = &lease["effective"];
    let deadline = match effective["expiresAt"].as_str() {
        Some("9999-12-31T23:59:59.999Z") => "unlimited".to_owned(),
        Some(at) => output::remote_text(at),
        None => "no host-confirmed deadline".to_owned(),
    };
    let remaining = match lease["remainingMs"].as_u64() {
        Some(0) => " (deadline elapsed)".to_owned(),
        Some(ms) => format!(" ({}s remaining)", ms.div_ceil(1000)),
        None => String::new(),
    };
    let action = effective["onExpire"]
        .as_str()
        .map(|action| format!("; on expiry: {}", output::remote_text(action)))
        .unwrap_or_default();
    output::line(format!("effective lease: {deadline}{remaining}{action}"))?;
    if lease["renewalPending"].as_bool() == Some(true) {
        output::line("renewal pending — host has not confirmed")?;
    }
    output::line(format!(
        "size: {} vCPU, {} MiB, {} GiB",
        output::remote_text(&sandbox.get("cpuCount").unwrap_or(&Value::Null).to_string()),
        output::remote_text(&sandbox.get("memoryMiB").unwrap_or(&Value::Null).to_string()),
        output::remote_text(&sandbox.get("diskGiB").unwrap_or(&Value::Null).to_string())
    ))?;
    if let Some(Value::Object(metadata)) = sandbox.get("metadata") {
        for (key, value) in metadata {
            output::line(format!(
                "metadata: {}={}",
                output::remote_text(key),
                output::remote_text(value.as_str().unwrap_or_default())
            ))?;
        }
    }
    Ok(())
}

/// `POST /v1/sandboxes` (`createSandboxBodySchema`).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateBody<'a> {
    template: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    nested_virt: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pool_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sandbox_host_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cpu_count: Option<u32>,
    #[serde(rename = "memoryMiB", skip_serializing_if = "Option::is_none")]
    memory_mi_b: Option<u32>,
    #[serde(rename = "diskGiB", skip_serializing_if = "Option::is_none")]
    disk_gi_b: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    metadata: Option<std::collections::BTreeMap<&'a str, &'a str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credentials: Option<Vec<CreateCredential<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network: Option<CreateNetwork<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateNetwork<'a> {
    tunnel_ports: &'a [u16],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateCredential<'a> {
    credential_id: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Accepted<'a> {
    /// `null` only when the create was accepted but its operation could not
    /// be read (then `operationId` is what is known).
    id: Option<&'a str>,
    operation_id: &'a str,
    sandbox_id: Option<&'a str>,
    state: &'a str,
}

fn create(args: &CreateArgs) -> Result<()> {
    let mut ports = args.ports.clone();
    ports.sort_unstable();
    if !sandbox_protocol::valid_declared_tunnel_ports(&ports) {
        return Err(anyhow::anyhow!("pass at most 8 distinct `--port` values"))
            .context(CodedError::new(ExitCode::Usage));
    }
    let client = client(args.json)?.with_status_details();
    use crate::commands::resolve::{self, Resource};
    let pool = args
        .pool
        .as_deref()
        .map(|value| resolve::resolve(&client, Resource::Pool, value))
        .transpose()?
        .flatten();
    let host = args
        .host
        .as_deref()
        .map(|value| resolve::resolve(&client, Resource::Host, value))
        .transpose()?
        .flatten();
    let template = if args.template.contains(':')
        || args.template.starts_with("template/")
        || args.template.starts_with("revision/")
    {
        args.template.clone()
    } else {
        match resolve::resolve(&client, Resource::Template, &args.template)? {
            Some(found) => format!("template/{}", resolve::id(&found)?),
            None => args.template.clone(),
        }
    };
    let mut credential_ids = Vec::with_capacity(args.credentials.len());
    if args.credentials.len() > 8 {
        return Err(anyhow::anyhow!(
            "at most 8 `--credential` flags may be passed"
        ))
        .context(CodedError::new(ExitCode::Usage));
    }
    let mut seen_credentials = std::collections::HashSet::new();
    let mut unresolved_credential = false;
    for login in &args.credentials {
        let (id, unresolved) = crate::commands::credentials::resolve_credential(&client, login)?;
        unresolved_credential |= unresolved;
        if !seen_credentials.insert(id.clone()) {
            return Err(anyhow::anyhow!(
                "duplicate tool sign-in `{}` in `--credential`",
                output::remote_text(&id)
            ))
            .context(CodedError::new(ExitCode::Usage));
        }
        credential_ids.push(id);
    }
    let body = CreateBody {
        template: &template,
        nested_virt: args.nested_virt.or(args.no_nested_virt.then_some(false)),
        pool_id: args
            .pool
            .as_deref()
            .map(|value| resolve::id_or_value(pool.as_ref(), value))
            .transpose()?,
        sandbox_host_id: args
            .host
            .as_deref()
            .map(|value| resolve::id_or_value(host.as_ref(), value))
            .transpose()?,
        name: args.name.as_deref(),
        timeout_ms: args.timeout,
        cpu_count: args.cpu,
        memory_mi_b: args.memory,
        disk_gi_b: args.disk,
        network: (!ports.is_empty()).then_some(CreateNetwork {
            tunnel_ports: &ports,
        }),
        metadata: (!args.metadata.is_empty()).then(|| {
            args.metadata
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect()
        }),
        credentials: (!credential_ids.is_empty()).then(|| {
            credential_ids
                .iter()
                .map(|id| CreateCredential {
                    credential_id: id.as_str(),
                })
                .collect()
        }),
    };
    anyhow::ensure!(
        body.pool_id.is_some() || body.sandbox_host_id.is_some(),
        "pass `--pool` or `--host`"
    );
    let receipt: MutationReceipt = client
        .mutate(Method::Post, "/v1/sandboxes", &body)
        .map_err(|error| {
            if !credential_ids.is_empty() {
                crate::commands::credentials::credential_use_error(error, unresolved_credential)
            } else {
                error
            }
        })?;
    // From here on the sandbox exists: every failure prints what is known
    // on stdout and names what to look at, so a lost answer never leaves a
    // sandbox nobody knows about.
    let operation_id = output::remote_text(&receipt.operation_id);
    let read = accepted_operation(&client, &receipt.operation_id, false).and_then(|operation| {
        let sandbox_id = operation
            .get("sandboxId")
            .and_then(Value::as_str)
            .map(output::remote_text)
            .context("the create operation carries no sandbox id")?;
        Ok((operation, sandbox_id))
    });
    let (operation, sandbox_id) = match read {
        Ok(read) => read,
        Err(error) => {
            let state = output::remote_text(&receipt.state);
            print_accepted(
                &Accepted {
                    id: None,
                    operation_id: &operation_id,
                    sandbox_id: None,
                    state: &state,
                },
                args.json,
            )?;
            return Err(error.context(format!(
                "the create was accepted as operation `{operation_id}`, but its sandbox id could not be read; look for it among the newest sandboxes in `wssp sandbox list` (by its name and template)"
            )));
        }
    };
    let state = output::remote_text(str_field(&operation, "state"));
    let accepted = Accepted {
        id: Some(&sandbox_id),
        operation_id: &operation_id,
        sandbox_id: Some(&sandbox_id),
        state: &state,
    };
    if !args.wait {
        return print_accepted(&accepted, args.json);
    }
    if !args.json {
        output::diagnostic(format!(
            "accepted sandbox `{sandbox_id}` (operation `{operation_id}`); waiting until it is READY"
        ))?;
    }
    let waited = await_operation(&client, &receipt.operation_id, false).and_then(|_| {
        wait_ready(&client, &sandbox_id, false)
            .with_context(|| operation_recovery(&receipt.operation_id, false))
    });
    match waited {
        Ok(sandbox) if args.json => output::json(&sandbox),
        Ok(sandbox) => print_sandbox(&sandbox),
        Err(error) => {
            // stdout still names the sandbox (the same answer as without
            // `--wait`); the error says how to go on.
            print_accepted(&accepted, args.json)?;
            Err(error.context(wait_failed_hint(&sandbox_id)))
        }
    }
}

/// The created operation, read with [`crate::api::retry_poll`] (the create
/// is accepted, so a resolver blip is not a reason to lose its id).
fn accepted_operation(client: &Client, operation_id: &str, reattach: bool) -> Result<Value> {
    let path = format!("/v1/operations/{}", segment(operation_id)?);
    crate::api::retry_poll(Instant::now() + Duration::from_secs(120), || {
        client.get(&path, &[])
    })
    .with_context(|| operation_recovery(operation_id, reattach))
}

fn operation_recovery(operation_id: &str, reattach: bool) -> String {
    let id = shell_quote(operation_id);
    let mut hint = format!(
        "could not follow operation `{operation_id}`; inspect it with `wssp sandbox operation -- {id}`"
    );
    if reattach {
        hint.push_str(&format!(
            ", or reattach with `wssp sandbox logs --follow -- {id}`"
        ));
    }
    output::remote_text(&hint)
}

fn command_display_state(operation: &Value) -> &str {
    let state = str_field(operation, "state");
    if operation["runningSince"].is_string()
        && matches!(state, "DISPATCHED" | "ACCEPTED" | "RUNNING")
    {
        "RUNNING"
    } else {
        state
    }
}

fn operation(args: &OperationArgs) -> Result<()> {
    let client = client(args.json)?.with_status_details();
    let path = format!("/v1/operations/{}", segment(&args.id)?);
    let operation: Value = client.get(&path, &[])?;
    if args.json {
        return output::json(&operation);
    }
    let command = operation["kind"] == "RUN_COMMAND";
    for key in ["id", "sandboxId", "kind", "state", "outcome", "errorCode"] {
        let value = if command && key == "state" {
            output::remote_text(command_display_state(&operation))
        } else {
            crate::commands::resolve::field(&operation, key)
        };
        output::line(format!("{key}: {value}"))?;
    }
    if command {
        output::line(format!(
            "runningSince: {}",
            crate::commands::resolve::field(&operation, "runningSince")
        ))?;
    }
    if let Some(blocker) = operation.get("dispatchBlocker").and_then(Value::as_str) {
        output::line(format!("dispatchBlocker: {}", output::remote_text(blocker)))?;
    }
    Ok(())
}

fn print_accepted(accepted: &Accepted<'_>, json: bool) -> Result<()> {
    if json {
        return output::json(accepted);
    }
    output::line(accepted_line(accepted))
}

// Accepted values are shared with JSON: escape each field only at human rendering.
fn accepted_line(accepted: &Accepted<'_>) -> String {
    let operation_id = output::remote_text(accepted.operation_id);
    let state = output::remote_text(accepted.state);
    match accepted.sandbox_id {
        Some(sandbox_id) => format!(
            "sandbox {} accepted (operation {operation_id}, {state})",
            output::remote_text(sandbox_id)
        ),
        None => format!(
            "create accepted (operation {operation_id}, {state}); its sandbox id could not be read"
        ),
    }
}

/// What to do after `sandbox create --wait` lost track of an accepted sandbox.
fn wait_failed_hint(sandbox_id: &str) -> String {
    let sandbox_id = output::remote_text(sandbox_id);
    let id = shell_quote(&sandbox_id);
    format!(
        "sandbox `{sandbox_id}` was created, but waiting for it failed; inspect it with `wssp sandbox get {id}`, wait again with `wssp sandbox get {id} --wait`, or remove it with `wssp sandbox destroy {id} --yes`"
    )
}

fn list(args: &ListArgs) -> Result<()> {
    let client = client(args.json)?.with_status_details();
    let mut query = Vec::new();
    if !args.states.is_empty() {
        let states: Vec<String> = args.states.iter().map(|s| s.to_ascii_uppercase()).collect();
        query.push(("states", states.join(",")));
    }
    if let Some(limit) = args.limit {
        query.push(("limit", limit.to_string()));
    }
    if let Some(cursor) = &args.cursor {
        query.push(("cursor", cursor.clone()));
    }
    let page: Value = client.get("/v1/sandboxes", &query)?;
    if args.json {
        return output::json(&page);
    }
    let items = page
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if items.is_empty() {
        output::line("no sandboxes")?;
    } else {
        output::line(format!(
            "{:<36} {:<28} {:<22} {:<12} {:<26} CREATED",
            "ID", "NAME", "STATE", "RELAY", "HOST"
        ))?;
    }
    for item in &items {
        output::line(sandbox_list_row(item))?;
    }
    print_next_cursor(&page, &list_next_command(args))
}

fn sandbox_list_row(item: &Value) -> String {
    format!(
        "{:<36} {:<28} {:<22} {:<12} {:<26} {}",
        output::remote_text(str_field(item, "id")),
        output::remote_text(str_field(item, "name")),
        output::remote_text(str_field(item, "state")),
        crate::commands::resolve::field(item, "relayStatus"),
        output::remote_text(str_field(item, "hostId")),
        output::remote_text(str_field(item, "createdAt"))
    )
}

/// `wssp sandbox list` with every option the cursor binds (all but it).
fn list_next_command(args: &ListArgs) -> String {
    let mut command = String::from("wssp sandbox list");
    for state in &args.states {
        command.push_str(" --state ");
        command.push_str(&shell_quote(&state.to_ascii_uppercase()));
    }
    if let Some(limit) = args.limit {
        command.push_str(&format!(" --limit {limit}"));
    }
    command
}

/// The next-page hint of a bounded list. `command` repeats every option the
/// cursor binds, already shell-quoted.
pub(crate) fn print_next_cursor(page: &Value, command: &str) -> Result<()> {
    if let Some(cursor) = page.get("nextCursor").and_then(Value::as_str) {
        output::line(format!(
            "next page: {command} --cursor {}",
            shell_quote(&output::remote_text(cursor))
        ))?;
    }
    Ok(())
}

/// `text` as one POSIX shell word: unchanged when only safe characters,
/// else single-quoted (`'` written as `'\''`).
pub(crate) fn shell_quote(text: &str) -> String {
    let safe = !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-./:=@%+,".contains(c));
    if safe {
        text.to_owned()
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

fn get(args: &GetArgs) -> Result<()> {
    let client = client(args.json)?.with_status_details();
    let mut sandbox: Value =
        sandbox_action(&client, &args.id, crate::api::SANDBOX_NOT_FOUND, |id| {
            client.get(&format!("/v1/sandboxes/{id}"), &[])
        })?;
    if args.wait {
        let id = crate::commands::resolve::id(&sandbox)?.to_owned();
        sandbox = wait_ready(&client, &id, true)?;
    }
    if args.json {
        output::json(&sandbox)
    } else {
        print_sandbox(&sandbox)
    }
}

#[derive(Clone, Copy)]
enum Lifecycle {
    Stop,
    /// The lease in milliseconds; `None` reuses the sandbox's remembered lease.
    Start(Option<u64>),
    Destroy,
}

/// Destroy follows the rule of every destructive command
/// (`confirm::destructive`): `--yes`, or a `[y/N]` at a terminal; with
/// `--json` or without a terminal it refuses with exit 2 before any request.
fn destroy(args: &DestroyArgs) -> Result<()> {
    let shown = output::remote_text(&args.lifecycle.id);
    crate::commands::confirm::destructive(
        args.yes,
        args.lifecycle.json,
        &format!("destroy sandbox `{shown}` and its disk?"),
        &format!("destroy sandbox `{shown}`"),
    )?;
    lifecycle(&args.lifecycle, Lifecycle::Destroy)
}

fn lifecycle(args: &LifecycleArgs, action: Lifecycle) -> Result<()> {
    let client = client(args.json)?.with_status_details();
    let (method, suffix, body, verb) = match action {
        Lifecycle::Stop => (Method::Post, "/stop", json!({}), "stop"),
        Lifecycle::Start(timeout_ms) => (
            Method::Post,
            "/reconnect",
            match timeout_ms {
                Some(ms) => json!({ "mode": "cold", "timeoutMs": ms }),
                None => json!({ "mode": "cold" }),
            },
            "start",
        ),
        Lifecycle::Destroy => (Method::Delete, "", json!({}), "destroy"),
    };
    let (id, receipt) = sandbox_action(&client, &args.id, crate::api::SANDBOX_NOT_FOUND, |id| {
        let receipt: MutationReceipt =
            client.mutate(method, &format!("/v1/sandboxes/{id}{suffix}"), &body)?;
        Ok((id.to_owned(), receipt))
    })?;
    if !args.wait {
        return if args.json {
            output::json(&receipt)
        } else {
            output::line(format!(
                "{verb} accepted (operation {}, {})",
                output::remote_text(&receipt.operation_id),
                output::remote_text(&receipt.state)
            ))
        };
    }
    let operation = await_operation(&client, &receipt.operation_id, false)?;
    if matches!(action, Lifecycle::Start(_)) {
        let sandbox = wait_ready(&client, &id, false)
            .with_context(|| operation_recovery(&receipt.operation_id, false))?;
        return if args.json {
            output::json(&sandbox)
        } else {
            print_sandbox(&sandbox)
        };
    }
    if args.json {
        output::json(&operation)
    } else {
        output::line(format!(
            "{verb} succeeded (operation {})",
            output::remote_text(&receipt.operation_id)
        ))
    }
}

fn poll_sandbox_until<F>(
    client: &Client,
    sandbox_id: &str,
    deadline: Instant,
    mut done: F,
    timeout_msg: &str,
) -> Result<Value>
where
    F: FnMut(&Value) -> Result<bool>,
{
    let path = format!("/v1/sandboxes/{}", segment(sandbox_id)?);
    loop {
        let sandbox: Value = crate::api::retry_poll(deadline, || client.get(&path, &[]))?;
        if done(&sandbox)? {
            return Ok(sandbox);
        }
        let state = str_field(&sandbox, "state");
        if matches!(state, "ERROR" | "DELETED" | "HOST_LOST") {
            anyhow::bail!(
                "sandbox `{}` reached {}",
                output::remote_text(sandbox_id),
                output::remote_text(state)
            );
        }
        if Instant::now() >= deadline {
            anyhow::bail!("{timeout_msg}");
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

fn validate_resize_flags(cpu: Option<u32>, memory: Option<u32>) -> Result<()> {
    if cpu.is_none() && memory.is_none() {
        return Err(anyhow::anyhow!("specify `--cpu` or `--memory`"))
            .context(CodedError::new(ExitCode::Usage));
    }
    let limits = sandbox_protocol::vm_size_limits()?;
    if let Some(cpu) = cpu
        && (cpu < limits.cpu_count_min || cpu > limits.cpu_count_max)
    {
        return Err(anyhow::anyhow!(
            "`--cpu` must be between {} and {}",
            limits.cpu_count_min,
            limits.cpu_count_max
        ))
        .context(CodedError::new(ExitCode::Usage));
    }
    if let Some(memory) = memory
        && (memory < limits.memory_mi_b_min
            || memory > limits.memory_mi_b_max
            || memory % limits.memory_mi_b_step != 0)
    {
        return Err(anyhow::anyhow!(
            "`--memory` must be between {} and {} MiB in {} MiB steps",
            limits.memory_mi_b_min,
            limits.memory_mi_b_max,
            limits.memory_mi_b_step
        ))
        .context(CodedError::new(ExitCode::Usage));
    }
    Ok(())
}

fn is_resize_capacity_refusal(error: &anyhow::Error) -> bool {
    crate::api::api_error_of(error).is_some_and(|e| {
        matches!(
            e.code.as_str(),
            "sandbox.host_capacity" | "sandbox.vm_size_unsupported"
        )
    }) || crate::api::operation_error_of(error)
        .is_some_and(|e| matches!(e.code().as_str(), "host_capacity" | "vm_size_unsupported"))
}

fn resize(args: &ResizeArgs) -> Result<()> {
    validate_resize_flags(args.cpu, args.memory)?;
    let client = client(args.json)?.with_status_details();
    let deadline = Instant::now() + OPERATION_DEADLINE;
    let initial: Value = sandbox_action(&client, &args.id, crate::api::SANDBOX_NOT_FOUND, |id| {
        client.get(&format!("/v1/sandboxes/{id}"), &[])
    })?;
    let id = crate::commands::resolve::id(&initial)?.to_owned();
    let path = format!("/v1/sandboxes/{}", segment(&id)?);
    if str_field(&initial, "state") == "READY" {
        let stop_receipt: MutationReceipt =
            client.mutate(Method::Post, &format!("{path}/stop"), &json!({}))?;
        await_operation(&client, &stop_receipt.operation_id, false)?;
        poll_sandbox_until(
            &client,
            &id,
            deadline,
            |sandbox| {
                Ok(matches!(
                    str_field(sandbox, "state"),
                    "STOPPED" | "OFFLOADED"
                ))
            },
            "timed out waiting for sandbox to stop before resize",
        )?;
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct ResizeBody {
        #[serde(skip_serializing_if = "Option::is_none")]
        cpu_count: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        memory_mi_b: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        use_any_host: Option<bool>,
    }
    let mut body = ResizeBody {
        cpu_count: args.cpu,
        memory_mi_b: args.memory,
        timeout_ms: args.timeout,
        use_any_host: None,
    };
    let in_place: Result<(MutationReceipt, Option<Value>)> =
        match client.mutate::<MutationReceipt, _>(Method::Post, &format!("{path}/resize"), &body) {
            Ok(receipt) if args.use_any_host || args.wait => {
                await_operation(&client, &receipt.operation_id, false)
                    .map(|operation| (receipt, Some(operation)))
            }
            Ok(receipt) => Ok((receipt, None)),
            Err(error) => Err(error),
        };
    let (receipt, awaited_operation) = match in_place {
        Ok(pair) => pair,
        Err(error) if args.use_any_host && is_resize_capacity_refusal(&error) => {
            let current: Value = client.get(&path, &[])?;
            let eligibility = current["disk"]["eligibility"].as_str().unwrap_or("");
            let offload_state = current["disk"]["offloadState"].as_str().unwrap_or("");
            anyhow::ensure!(
                eligibility != "never" && offload_state != "failed",
                "cross-host resize requires disk offload, which is unavailable or failed for this sandbox"
            );
            if str_field(&current, "state") != "OFFLOADED"
                && !matches!(offload_state, "stored" | "evicting")
            {
                if current["disk"]["offloadPolicy"]["mode"].as_str() != Some("on_stop") {
                    let _: Value = client.mutate(
                        Method::Put,
                        &path,
                        &json!({ "offload": { "mode": "on_stop" } }),
                    )?;
                }
                poll_sandbox_until(
                    &client,
                    &id,
                    deadline,
                    |sandbox| {
                        let s = sandbox["disk"]["offloadState"].as_str().unwrap_or("");
                        if s == "failed" || sandbox["disk"]["eligibility"].as_str() == Some("never")
                        {
                            anyhow::bail!(
                                "disk offload failed before cross-host resize could restore"
                            );
                        }
                        Ok(str_field(sandbox, "state") == "OFFLOADED"
                            || matches!(s, "stored" | "evicting"))
                    },
                    "timed out waiting for disk offload before cross-host resize",
                )?;
            }
            body.use_any_host = Some(true);
            let receipt = loop {
                match client.mutate(Method::Post, &format!("{path}/resize"), &body) {
                    Ok(receipt) => break receipt,
                    Err(err)
                        if crate::api::api_error_of(&err)
                            .is_some_and(|e| e.code == "sandbox.disk_evicting")
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_secs(2));
                    }
                    Err(err) => return Err(err),
                }
            };
            (receipt, None)
        }
        Err(error) => return Err(error),
    };
    if !args.wait {
        return if args.json {
            output::json(&receipt)
        } else {
            output::line(format!(
                "resize accepted (operation {}, {})",
                output::remote_text(&receipt.operation_id),
                output::remote_text(&receipt.state)
            ))
        };
    }
    let operation = match awaited_operation {
        Some(operation) => operation,
        None => await_operation(&client, &receipt.operation_id, false)?,
    };
    let sandbox = wait_ready_for_generation(&client, &id, operation["generation"].as_u64(), false)
        .with_context(|| operation_recovery(&receipt.operation_id, false))?;
    if args.json {
        output::json(&sandbox)
    } else {
        print_sandbox(&sandbox)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted_and_list_fields_are_one_line_but_json_keeps_data() {
        let hostile = "value\u{202e}\x1b\n\tforged";
        let row = json!({"id":hostile,"name":hostile,"state":hostile,"hostId":hostile,"createdAt":hostile});
        let accepted = Accepted {
            id: Some(hostile),
            operation_id: hostile,
            sandbox_id: Some(hostile),
            state: hostile,
        };
        assert_eq!(
            serde_json::to_value(&accepted).unwrap()["operationId"],
            hostile
        );
        for text in [
            sandbox_list_row(&row),
            accepted_line(&accepted),
            accepted_line(&Accepted {
                sandbox_id: None,
                ..accepted
            }),
            wait_failed_hint(hostile),
        ] {
            let text = crate::output::one_line(&text);
            assert!(
                !text.trim_end().chars().any(output::is_terminal_unsafe),
                "{text:?}"
            );
            assert!(text.contains("\\u202e"));
        }
        assert_eq!(
            accepted_line(&Accepted {
                id: None,
                operation_id: "op",
                sandbox_id: None,
                state: "PENDING",
            }),
            "create accepted (operation op, PENDING); its sandbox id could not be read"
        );
        let operation = json!({"outcome":"failed","errorCode":hostile});
        let error = operation_failure(hostile, &operation);
        assert_eq!(
            crate::api::operation_error_of(&error).unwrap().code(),
            hostile
        );
        // The chain message is raw data; its printed line is escaped.
        let message = crate::exit::message_for(&error);
        assert!(message.contains(hostile), "{message:?}");
        let line = crate::output::one_line(&message);
        assert!(!line.trim_end().chars().any(output::is_terminal_unsafe));
    }

    #[test]
    fn operation_failure_names_python3_for_commands_and_all_file_operations() {
        for kind in [
            "RUN_COMMAND",
            "GET_FILE",
            "PUT_FILE",
            "STAT_PATH",
            "LIST_DIR",
            "MKDIR",
            "REMOVE_PATH",
            "MOVE_PATH",
        ] {
            let operation = json!({"kind":kind,"outcome":"failed","state":"FAILED","errorCode":"guest_unavailable","readinessReason":"guest_tooling","readinessCheck":"python3_missing"});
            let text = format!("{:#}", operation_failure("op", &operation));
            assert!(
                text.contains("guest_python3_missing: the guest has no python3 on PATH"),
                "{kind}: {text}"
            );
            assert!(!text.contains("unknown outcome"));
        }
        let legacy = json!({"kind":"RUN_COMMAND","outcome":"failed","state":"FAILED","errorCode":"guest_unavailable","readinessReason":"guest_tooling"});
        assert!(
            format!("{:#}", operation_failure("op", &legacy))
                .contains("a required guest tool (python3) is missing")
        );
    }

    #[test]
    fn operation_failure_formats_only_fitting_readiness_checks_including_promoted_codes() {
        for code in [
            "guest_unavailable",
            "ssh_identity_incomplete",
            "restore_boot_failed",
        ] {
            let error = operation_failure(
                "op",
                &json!({
                    "outcome":"failed", "state":"FAILED", "errorCode":code,
                    "readinessReason":"ssh_identity_incomplete", "readinessCheck":"sshd_inactive"
                }),
            );
            let text = format!("{error:#}");
            assert!(
                text.contains("readiness: ssh_identity_incomplete; check: sshd_inactive"),
                "{text}"
            );
        }
        for operation in [
            json!({"outcome":"failed", "state":"FAILED", "errorCode":"guest_unavailable", "readinessReason":"guest_home", "readinessCheck":"sshd_inactive"}),
            json!({"outcome":"failed", "state":"FAILED", "errorCode":"internal", "readinessReason":"ssh_identity_incomplete", "readinessCheck":"sshd_inactive"}),
            json!({"outcome":"failed", "state":"FAILED", "errorCode":"guest_unavailable", "readinessCheck":"sshd_inactive"}),
        ] {
            assert!(!format!("{:#}", operation_failure("op", &operation)).contains("check:"));
        }
    }

    #[test]
    fn parses_durations() {
        assert_eq!(parse_duration_ms("0"), Ok(0));
        assert_eq!(parse_duration_ms("500ms"), Ok(500));
        assert_eq!(parse_duration_ms("90s"), Ok(90_000));
        assert_eq!(parse_duration_ms("30m"), Ok(1_800_000));
        assert_eq!(parse_duration_ms("2h"), Ok(7_200_000));
        assert_eq!(parse_duration_ms("1d"), Ok(86_400_000));
        for bad in ["", "5", "m", "5x", "-1s", "1.5h"] {
            assert!(parse_duration_ms(bad).is_err(), "{bad}");
        }
    }

    /// Every sandbox state the server declares (`SANDBOX_TRANSITIONS` in
    /// `packages/api/src/sandbox/state-transitions.ts`, the `sandbox list` help).
    const SANDBOX_STATES: [&str; 14] = [
        "REQUESTED",
        "SCHEDULED",
        "PROVISIONING",
        "READY",
        "STOPPING",
        "STOPPED",
        "RECLAIMING",
        "DELETED",
        "UNREACHABLE",
        "RECOVERED",
        "HOST_LOST",
        "ERROR",
        "WAITING_FOR_CAPACITY",
        "OFFLOADED",
    ];

    /// Every declared state has a deliberate verdict in both modes.
    #[test]
    fn the_ready_wait_covers_every_state() {
        use ReadyWait::{Follow, NeedsStart, Never, Ready};
        let expected = |state: &str| match state {
            "READY" => (Ready, Ready),
            "REQUESTED"
            | "SCHEDULED"
            | "PROVISIONING"
            | "WAITING_FOR_CAPACITY"
            | "UNREACHABLE"
            | "RECOVERED" => (Follow, Follow),
            "STOPPING" | "STOPPED" | "OFFLOADED" => (Follow, NeedsStart),
            "RECLAIMING" | "DELETED" | "HOST_LOST" | "ERROR" => (Never, Never),
            other => panic!("no verdict for `{other}`"),
        };
        for state in SANDBOX_STATES {
            let (following, reading) = expected(state);
            assert_eq!(ready_wait(state, false), following, "{state}");
            assert_eq!(ready_wait(state, true), reading, "{state}");
        }
        assert_eq!(ready_wait("SOMETHING_NEW", true), Follow);
        // The list is the one `sandbox list --help` documents.
        let help = <crate::cli::Cli as clap::CommandFactory>::command()
            .find_subcommand_mut("sandbox")
            .and_then(|sandbox| sandbox.find_subcommand_mut("list"))
            .and_then(|list| list.get_after_help().map(ToString::to_string))
            .unwrap();
        let documented: Vec<&str> = help
            .trim_start_matches("Sandbox states: ")
            .split('.')
            .next()
            .unwrap()
            .split(", ")
            .collect();
        assert_eq!(documented, SANDBOX_STATES);
    }

    #[test]
    fn ids_are_path_safe() {
        assert!(segment("sbx_1-a").is_ok());
        for bad in ["", "../x", "a/b", "a?b", &"a".repeat(65)] {
            assert!(segment(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn resize_cli_requires_cpu_or_memory_and_accepts_flags() {
        use clap::Parser;
        assert!(
            crate::cli::Cli::try_parse_from(["wssp", "sandbox", "resize", "sbx_1"]).is_err(),
            "resize without --cpu or --memory must fail CLI parsing"
        );
        let parsed = crate::cli::Cli::try_parse_from([
            "wssp",
            "sandbox",
            "resize",
            "sbx_1",
            "--cpu",
            "4",
            "--memory",
            "4096",
            "--use-any-host",
            "--wait",
            "--json",
        ])
        .unwrap();
        let crate::cli::Command::Sandbox(args) = parsed.command else {
            panic!("expected sandbox command");
        };
        let SandboxCommand::Resize(resize) = args.command else {
            panic!("expected resize command");
        };
        assert_eq!(resize.id, "sbx_1");
        assert_eq!(resize.cpu, Some(4));
        assert_eq!(resize.memory, Some(4096));
        assert!(resize.use_any_host);
        assert!(resize.wait);
        assert!(resize.json);
    }

    #[test]
    fn validate_resize_flags_rejects_invalid_and_detects_capacity_refusals() {
        assert!(validate_resize_flags(None, None).is_err());
        assert!(validate_resize_flags(Some(0), None).is_err());
        assert!(validate_resize_flags(None, Some(600)).is_err());
        assert!(validate_resize_flags(Some(4), Some(4096)).is_ok());

        for code in ["sandbox.host_capacity", "sandbox.vm_size_unsupported"] {
            let api_err = anyhow::Error::new(crate::api::ApiError {
                status: 409,
                code: code.to_owned(),
                message: "no room".to_owned(),
                data: None,
                retry_after_seconds: None,
            });
            assert!(is_resize_capacity_refusal(&api_err), "{code}");
        }
        for code in ["host_capacity", "vm_size_unsupported"] {
            let op_err = operation_failure(
                "op_1",
                &json!({"outcome": "failed", "state": "FAILED", "errorCode": code}),
            );
            assert!(is_resize_capacity_refusal(&op_err), "{code}");
        }
        let other = operation_failure(
            "op_2",
            &json!({"outcome": "failed", "state": "FAILED", "errorCode": "guest_unavailable"}),
        );
        assert!(!is_resize_capacity_refusal(&other));
    }
}
