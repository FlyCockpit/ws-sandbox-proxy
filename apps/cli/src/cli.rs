//! Command-line interface definition.
//!
//! All argument parsing lives here (clap derive). Each subcommand's *logic*
//! lives in its own file under `src/commands/` — this file only declares the
//! shape of the CLI. Keeping parsing and logic separate keeps both readable and
//! makes commands easy to test in isolation.

use clap::{Parser, Subcommand};

use crate::logging::LogFormat;

/// Top-level CLI. The `about` text is shown in `--help`.
#[derive(Debug, Parser)]
#[command(
    name = env!("CARGO_PKG_NAME"),
    version,
    about = env!("CARGO_PKG_DESCRIPTION"),
    // Let every subcommand report the same package version.
    propagate_version = true
)]
pub struct Cli {
    /// How to format log output. `text` is human-friendly; `json` is for
    /// machines (pipe into `jq`, ship to a log collector, etc.).
    #[arg(long, value_enum, default_value_t = LogFormat::Text, global = true)]
    pub log_format: LogFormat,

    /// Increase log verbosity (-v = debug, -vv = trace). Overridden by the
    /// `WSSP_LOG` / `RUST_LOG` env var if set.
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    pub verbose: u8,

    /// Silence all logs except errors.
    #[arg(short, long, global = true, conflicts_with = "verbose")]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Command,
}

/// The subcommands. Add new ones here, then implement them in `src/commands/`.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Log in to a wssp server as yourself (device flow; the browser chooses what this login may do).
    #[command(
        after_long_help = "Recommended: wssp login --server https://wssp.example.com --access write"
    )]
    Login(crate::commands::login::Args),

    /// Revoke this machine's user login on the server and remove it here.
    Logout(crate::commands::user_logout::Args),

    /// Show the user login of this machine and what its key may do.
    Whoami(crate::commands::whoami::Args),

    /// Create, inspect, run commands in and manage sandboxes through the `/v1` API.
    Sandbox(crate::commands::sandbox::Args),

    /// List templates, revisions and builds.
    Template(crate::commands::template::Args),

    /// List and inspect pools visible through your user login.
    Pool(crate::commands::pool::Args),

    /// Manage login definitions and inspect saved tool sign-ins (values stay write-only).
    #[command(visible_alias = "credential")]
    Credentials(crate::commands::credentials::Args),

    /// Open an ssh session to a sandbox with the system `ssh` (no keys); `--stdio` is the ProxyCommand endpoint.
    #[cfg(feature = "ssh")]
    Ssh(crate::commands::sandbox::ssh::SshArgs),

    /// Print or install the ssh config for `ssh <name>.wssp`, `scp` and `rsync`, and keep its local host key.
    #[cfg(feature = "ssh")]
    SshConfig(crate::commands::sandbox::ssh::SshConfigArgs),

    /// Show your server hosts (list/get, user login), or manage this Linux machine as a host.
    #[cfg_attr(
        not(target_os = "linux"),
        command(about = crate::commands::host::ABOUT_UNSUPPORTED_PLATFORM)
    )]
    Host(crate::commands::host::Args),

    /// Generate shell completion scripts.
    Completions(crate::commands::completions::Args),
}
