//! `wssp host …`: everything that makes this machine a wssp host — enrollment,
//! the node daemon (`host run`) and the node-local settings and tools.
//!
//! Server reads (`list`/`get`) work everywhere through the user login.
//! Commands acting on this machine require Linux.

use anyhow::Result;
#[cfg(not(target_os = "linux"))]
use std::ffi::OsString;

/// `about` for `wssp host` on a machine that is not enrolled.
pub const ABOUT_NOT_ENROLLED: &str = "Run this machine as a wssp host — not enrolled here";

/// After-help shown under `wssp host --help` on a machine that is not enrolled.
pub const NOT_ENROLLED_AFTER_HELP: &str = "This machine is not an enrolled host, so `list`, `get` (server hosts through your user login) and `enroll` are listed (`wssp host --help --all` shows every host command). Hosts guide: https://github.com/FlyCockpit/ws-sandbox-proxy/blob/main/docs/guide/hosts.md";

/// Error for a `wssp host` command that needs an enrollment (exit 6).
pub const NOT_ENROLLED_HOST_MESSAGE: &str = "this device is not an enrolled host; run `wssp host enroll --slug <slug>` or `wssp host enroll --token-env <ENV>` (or pass `--host-token-env`)";

#[derive(Debug, clap::Args)]
#[cfg_attr(not(target_os = "linux"), command(after_help = UNSUPPORTED_PLATFORM_AFTER_HELP))]
pub struct Args {
    /// With `--help`: list every host subcommand, also on a machine that is not enrolled.
    #[arg(long)]
    pub all: bool,

    #[cfg(target_os = "linux")]
    #[command(subcommand)]
    pub command: HostCommand,
    #[cfg(not(target_os = "linux"))]
    #[command(subcommand)]
    pub command: Option<HostCommand>,
}

#[derive(Debug, clap::Subcommand)]
pub enum HostCommand {
    /// List your hosts on the server through your user login (no local enrollment needed).
    List(crate::commands::template::ListArgs),
    /// Show a server host through your user login by id, slug or name (no local enrollment needed).
    Get(crate::commands::remote_host::GetArgs),
    #[cfg(not(target_os = "linux"))]
    #[command(external_subcommand)]
    Unsupported(Vec<OsString>),
    /// Enroll this machine as a host: device login for a host slug, or a dashboard host token's environment variable.
    #[cfg(target_os = "linux")]
    Enroll(crate::commands::enroll::Args),

    /// Run the node daemon: connect to the sandbox host relay and execute dispatched operations.
    #[cfg(target_os = "linux")]
    Run(crate::commands::run::RunArgs),

    /// Clear the stored host device credential and, best effort, any configured host token binding.
    #[cfg(target_os = "linux")]
    Logout(crate::commands::logout::Args),

    /// Refuse new guest work on this host; running guests keep running.
    #[cfg(target_os = "linux")]
    Drain(crate::commands::drain::Args),

    /// Restore admission on this host.
    #[cfg(target_os = "linux")]
    Undrain(crate::commands::drain::Args),

    /// Inspect or prune the managed template image cache.
    #[cfg(target_os = "linux")]
    Images(crate::commands::images::Args),

    /// Inspect and change node settings, the configuration file and resolved paths.
    #[cfg(target_os = "linux")]
    Config(crate::commands::config::Args),

    /// Manage the running node daemon (graceful restart for upgrades).
    #[cfg(target_os = "linux")]
    Daemon(crate::commands::daemon::Args),

    /// Inspect dashboard-driven updates and pending owner actions.
    #[cfg(target_os = "linux")]
    Update(crate::commands::host_update::Args),
    /// Show the local update mode, Incus version and any pending owner action.
    #[cfg(target_os = "linux")]
    Status(crate::commands::host_update::StatusArgs),

    /// Root-owned egress guard: install, uninstall and status.
    #[cfg(target_os = "linux")]
    Guard(crate::commands::guard::Args),

    /// Preview tunnels: install, inspect or remove the pinned `tunnel` client.
    #[cfg(target_os = "linux")]
    Tunnel(crate::commands::tunnel::Args),

    /// The node daemon as a systemd user service: install, status and uninstall.
    #[cfg(target_os = "linux")]
    Service(crate::commands::service::Args),
}

#[cfg(target_os = "linux")]
impl HostCommand {
    /// Whether this command may run on a machine that is not an enrolled host.
    ///
    /// Only the commands that dial the control plane with the saved host
    /// credential need an enrollment: `run`, `drain` and `undrain` without an
    /// explicit `--host-token-env` (which carries its own credential selection
    /// for that one invocation, as docs/guide/hosts.md documents).
    ///
    /// Everything else is node-local and stays callable:
    /// - `enroll` creates the enrollment.
    /// - `guard` runs as root, which has no enrollment state, and is installed
    ///   before the first enrollment.
    /// - `config` saves defaults (`set-server`, `set-ca-file`, egress consent)
    ///   that docs/guide/hosts.md sets before enrolling; `tunnel` likewise
    ///   only configures this node.
    /// - `daemon` and `images` talk to a daemon already running here, which
    ///   may have been started with an explicit `--host-token-env` and no
    ///   recorded selection (the service's `ExecReload` must keep working).
    /// - `logout` is idempotent local cleanup, also of a half-finished enrollment.
    /// - `service` only manages the systemd unit; install warns when the
    ///   machine is not enrolled yet.
    pub fn allowed_without_enrollment(&self) -> bool {
        match self {
            Self::List(_) | Self::Get(_) => true,
            Self::Run(args) => args.host_token_env.is_some(),
            Self::Drain(args) | Self::Undrain(args) => args.host_token_env.is_some(),
            Self::Enroll(_)
            | Self::Config(_)
            | Self::Logout(_)
            | Self::Images(_)
            | Self::Update(_)
            | Self::Status(_) => true,
            #[cfg(target_os = "linux")]
            Self::Guard(_) | Self::Daemon(_) | Self::Tunnel(_) | Self::Service(_) => true,
        }
    }

    /// Whether this command touches the daemon user's host auth store.
    pub fn uses_auth_store(&self) -> bool {
        match self {
            Self::List(_) | Self::Get(_) => false,
            // The guard runs as root under `ProtectHome=yes`: it never touches
            // the daemon user's auth store.
            #[cfg(target_os = "linux")]
            Self::Guard(_) => false,
            // Manages only the systemd unit; it must work (status, forced
            // uninstall) even when the credential store is broken.
            #[cfg(target_os = "linux")]
            Self::Service(_) | Self::Update(_) | Self::Status(_) => false,
            _ => true,
        }
    }
}

pub fn run(args: &Args) -> Result<()> {
    #[cfg(target_os = "linux")]
    let command = &args.command;
    #[cfg(not(target_os = "linux"))]
    let command = match &args.command {
        Some(command) => command,
        None => return unsupported(),
    };
    match command {
        HostCommand::List(args) => crate::commands::remote_host::list(args),
        HostCommand::Get(args) => crate::commands::remote_host::get(args),
        #[cfg(not(target_os = "linux"))]
        HostCommand::Unsupported(_) => unsupported(),
        #[cfg(target_os = "linux")]
        HostCommand::Update(args) => crate::commands::host_update::run(args),
        #[cfg(target_os = "linux")]
        HostCommand::Status(args) => crate::commands::host_update::status(args),
        #[cfg(target_os = "linux")]
        HostCommand::Enroll(args) => crate::commands::enroll::run(args),
        #[cfg(target_os = "linux")]
        HostCommand::Run(args) => crate::commands::run::run(args),
        #[cfg(target_os = "linux")]
        HostCommand::Logout(args) => crate::commands::logout::run(args),
        #[cfg(target_os = "linux")]
        HostCommand::Drain(args) => crate::commands::drain::run(args, true),
        #[cfg(target_os = "linux")]
        HostCommand::Undrain(args) => crate::commands::drain::run(args, false),
        #[cfg(target_os = "linux")]
        HostCommand::Images(args) => crate::commands::images::run(args),
        #[cfg(target_os = "linux")]
        HostCommand::Config(args) => crate::commands::config::run(args),
        #[cfg(target_os = "linux")]
        HostCommand::Daemon(args) => crate::commands::daemon::run(args),
        #[cfg(target_os = "linux")]
        HostCommand::Guard(args) => crate::commands::guard::run(args),
        #[cfg(target_os = "linux")]
        HostCommand::Tunnel(args) => crate::commands::tunnel::run(args),
        #[cfg(target_os = "linux")]
        HostCommand::Service(args) => crate::commands::service::run(args),
    }
}

/// `about` for `wssp host` where hosts are not supported (macOS).
pub const ABOUT_UNSUPPORTED_PLATFORM: &str = "Show server hosts (list/get, user login); local host commands are Linux only in this version (Mac nodes are planned)";

/// After-help of `wssp host --help` where hosts are not supported.
pub const UNSUPPORTED_PLATFORM_AFTER_HELP: &str = "`list` and `get` show your hosts on the server through your user login on every platform. Local host commands (enroll, run, guard, service, …) need Linux in this version; Mac nodes are planned. Hosts guide: https://github.com/FlyCockpit/ws-sandbox-proxy/blob/main/docs/guide/hosts.md";

/// Error for local `wssp host …` commands where hosts are not supported
/// (exit 2, before any file, lock or network access).
pub const UNSUPPORTED_PLATFORM_MESSAGE: &str = "`wssp host` is Linux-only in this version (Mac nodes are planned); run hosts on Linux. On this machine use the user commands: `wssp login`, `wssp sandbox`, `wssp template`, `wssp ssh`";

impl HostCommand {
    /// Remote reads never inspect local host configuration or credentials.
    pub fn is_user_command(&self) -> bool {
        matches!(self, Self::List(_) | Self::Get(_))
    }
}

impl Args {
    pub fn is_user_command(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.command.is_user_command()
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.command
                .as_ref()
                .is_some_and(HostCommand::is_user_command)
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn unsupported() -> Result<()> {
    use anyhow::Context as _;
    Err(anyhow::Error::msg(UNSUPPORTED_PLATFORM_MESSAGE))
        .context(crate::exit::CodedError::new(crate::exit::ExitCode::Usage))
}
