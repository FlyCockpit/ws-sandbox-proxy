use crate::{
    incus_version::IncusReport,
    output,
    sandbox_relay::update::{deadman, state::Store},
};
use anyhow::Result;
use std::path::PathBuf;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: Command,
}
#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Show local update state, the Incus version and any pending guard install.
    Status(StatusArgs),
    /// Check an Incus target version before upgrading the package.
    CheckIncus {
        /// Upstream Incus version to install (for example, 7.7.1).
        #[arg(value_name = "VERSION")]
        target: String,
        /// Approve a target outside this release's tested Incus series.
        #[arg(long)]
        allow_untested_incus: bool,
    },
    /// Internal persistent dead-man entry point. Restore only this unconfirmed update.
    #[command(hide = true)]
    Rollback {
        #[arg(long)]
        if_unconfirmed: String,
        #[arg(long)]
        state_dir: PathBuf,
    },
}
#[derive(Debug, clap::Args)]
pub struct StatusArgs {
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &Args) -> Result<()> {
    match &args.command {
        Command::Status(args) => status(args),
        Command::CheckIncus {
            target,
            allow_untested_incus,
        } => crate::incus_version::check_upgrade_target(target, *allow_untested_incus),
        Command::Rollback {
            if_unconfirmed,
            state_dir,
        } => {
            anyhow::ensure!(
                sandbox_protocol::valid_update_id(if_unconfirmed) && state_dir.is_absolute(),
                "rollback requires an update id and absolute state directory"
            );
            let store = Store::new(state_dir)?;
            deadman::rollback(
                &store,
                if_unconfirmed,
                &deadman::WallClock,
                &deadman::Systemd,
                &deadman::Systemd,
                false,
            )?;
            Ok(())
        }
    }
}
pub fn status(args: &StatusArgs) -> Result<()> {
    let store = Store::new(&crate::paths::data_dir()?)?;
    if store.read()?.pending_guard_version.is_some() {
        use crate::sandbox_relay::update::gate::GuardVersionProbe;
        crate::sandbox_relay::update::gate::refresh_pending(
            &store,
            crate::sandbox_relay::update::gate::InstalledGuard.version(),
        )?;
    }
    let state = store.read()?;
    let incus = IncusReport::local(sandbox_runtime::HostRuntimeKind::default_for_target());
    let nested = crate::config::Config::current_nested_virt_report(incus.version.as_deref());
    if let Some(warning) = incus.warning() {
        output::warning(warning)?;
    }
    if args.json {
        return output::json(&HostStatus {
            update: &state,
            nested,
            incus,
        });
    }
    output::line(incus.comment())?;
    output::line(format!(
        "nested virtualization: {} (other owners: {}){}",
        nested.nested_virt,
        nested.nested_virt_for_others,
        nested
            .nested_virt_reason
            .map(|reason| format!("; reason: {}", reason.as_str()))
            .unwrap_or_default(),
    ))?;
    if state.update_only {
        output::line("update-only: the server runs a newer relay protocol; update this host")?;
    }
    if let Some(record) = state.active {
        output::line(format!(
            "update {} to {}: {:?}",
            record.update_id, record.version, record.phase
        ))?;
    } else {
        output::line("no host update recorded")?;
    }
    if let Some(action) = state.pending_action {
        output::line(crate::sandbox_relay::update::gate::guard_command(
            std::path::Path::new(&action.binary),
            &action.daemon_user,
        )?)?;
    }
    if let Some(action) = state.manual_guard_action {
        output::line(format!(
            "manual guard install required: binary {}, sha256 {}, daemon account {}",
            action.binary, action.sha256, action.daemon_user
        ))?;
        if let Ok(command) = crate::sandbox_relay::update::gate::guard_command(
            std::path::Path::new(&action.binary),
            &action.daemon_user,
        ) {
            output::line(command)?;
        }
    }
    Ok(())
}

#[derive(serde::Serialize)]
struct HostStatus<'a, T> {
    #[serde(flatten)]
    update: &'a T,
    #[serde(flatten)]
    nested: crate::incus_version::NestedVirtReport,
    incus: IncusReport,
}
