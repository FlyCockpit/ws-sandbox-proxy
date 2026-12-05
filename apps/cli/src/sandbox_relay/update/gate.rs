use super::{DEFAULT_RELEASE_BASE, state::Store};
use anyhow::{Context, Result};
use sandbox_protocol::{
    HelloUpdate, RemoteUpdates, UPDATE_CHANNEL_VERSION, UpdateMethod, UpdateReason,
};
use std::cmp::Ordering;
use std::path::{Path, PathBuf};

pub fn release_base(input: &str) -> Result<String> {
    let u = url::Url::parse(input).context("parsing update release base")?;
    validate_url(&u)?;
    anyhow::ensure!(
        u.query().is_none() && u.fragment().is_none(),
        "release base cannot have query or fragment"
    );
    Ok(u.as_str().trim_end_matches('/').to_owned())
}
pub fn validate_url(u: &url::Url) -> Result<()> {
    let loopback = matches!(
        u.host_str(),
        Some("localhost" | "127.0.0.1" | "[::1]" | "::1")
    );
    anyhow::ensure!(
        u.host().is_some()
            && u.username().is_empty()
            && u.password().is_none()
            && (u.scheme() == "https" || (u.scheme() == "http" && loopback)),
        "update URL requires HTTPS (HTTP is allowed only on loopback)"
    );
    Ok(())
}
pub fn newer(offered: &str, current: &str) -> Result<(), UpdateReason> {
    match sandbox_protocol::compare_update_versions(offered, current) {
        Some(Ordering::Greater) => Ok(()),
        Some(Ordering::Equal) => Err(UpdateReason::AlreadyCurrent),
        Some(Ordering::Less) => Err(UpdateReason::Downgrade),
        None => Err(UpdateReason::VersionMismatch),
    }
}
pub trait GuardVersionProbe: Send + Sync {
    fn version(&self) -> Option<u32>;
}
pub struct InstalledGuard;
impl GuardVersionProbe for InstalledGuard {
    fn version(&self) -> Option<u32> {
        crate::commands::guard::local_snapshot()
            .0
            .map(|s| s.guard_version)
    }
}
pub fn target() -> String {
    format!(
        "{}-unknown-linux-{}",
        std::env::consts::ARCH,
        if cfg!(target_env = "musl") {
            "musl"
        } else {
            "gnu"
        }
    )
}
pub fn under_service(invocation: bool, cgroup: &str) -> bool {
    invocation
        && cgroup
            .lines()
            .any(|l| l.split('/').any(|p| p == "wssp-host.service"))
}
pub fn method(exe: &Path, safe: bool, exec_start: Option<&Path>) -> UpdateMethod {
    let text = exe.to_string_lossy();
    if text.contains("/Cellar/") || text.contains("/linuxbrew/") || text.contains("/.linuxbrew/") {
        return UpdateMethod::Homebrew;
    }
    if text.contains("/.cargo/bin/") {
        return UpdateMethod::Cargo;
    }
    if safe
        && exe.is_file()
        && exec_start.is_none_or(|p| p == exe)
        && super::install::Layout::beside(exe, "AAAAAAAAAAAAAAAAAAAAAA").is_ok()
    {
        UpdateMethod::SelfReplace
    } else {
        UpdateMethod::Unknown
    }
}
#[derive(Debug, Clone)]
pub struct Gate {
    pub config: PathBuf,
    pub live: PathBuf,
    pub method: UpdateMethod,
    pub under_service: bool,
    pub target: String,
}
impl Gate {
    pub fn local(config: PathBuf) -> Result<Self> {
        let live =
            std::fs::canonicalize(std::env::current_exe()?).context("finding running binary")?;
        let service = under_service(
            std::env::var_os("INVOCATION_ID").is_some(),
            &std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default(),
        );
        let safe = crate::commands::service::ops::check_not_replaceable(
            &live,
            rustix::process::geteuid().as_raw(),
            None,
        )
        .is_ok()
            && live
                .parent()
                .is_some_and(|p| rustix::fs::access(p, rustix::fs::Access::WRITE_OK).is_ok())
            && !["/tmp", "/var/tmp", "/dev/shm", "/run"]
                .iter()
                .any(|p| live.starts_with(p));
        let exec_start = if service {
            // This is evidence, never a dependency of daemon startup. If it is
            // determinable, a unit pointing elsewhere disables self replacement.
            (|| -> Result<PathBuf> {
                let env = ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"]
                    .into_iter()
                    .filter_map(|k| std::env::var_os(k).map(|v| (k, v)))
                    .collect::<Vec<_>>();
                let out = crate::commands::guard::tools::run_with_env(
                    "systemctl",
                    &[
                        "--user",
                        "show",
                        "wssp-host.service",
                        "--property=ExecStart",
                        "--value",
                    ],
                    &env,
                    std::time::Duration::from_secs(5),
                )?;
                anyhow::ensure!(out.success, "reading service ExecStart failed");
                let text = String::from_utf8(out.stdout)?;
                let path = text
                    .split("path=")
                    .nth(1)
                    .and_then(|s| s.split(" ;").next())
                    .context("cannot determine service ExecStart binary")?;
                Ok(std::fs::canonicalize(path.trim())?)
            })()
            .ok()
        } else {
            None
        };
        Ok(Self {
            config,
            method: method(&live, safe, exec_start.as_deref()),
            live,
            under_service: service,
            target: target(),
        })
    }
    pub fn config(&self) -> Result<crate::config::Config> {
        crate::config::Config::read(&self.config)
    }
    /// Re-read at each effect boundary. Broken/unreadable configuration fails closed.
    pub fn allowed(&self) -> Result<(), UpdateReason> {
        match self.config() {
            Ok(c) if c.remote_updates == RemoteUpdates::Allowed => Ok(()),
            _ => Err(UpdateReason::OptedOut),
        }
    }
    pub fn check(&self, version: &str) -> Result<(), UpdateReason> {
        self.allowed()?;
        if self.method != UpdateMethod::SelfReplace {
            return Err(UpdateReason::UnsupportedMethod);
        }
        if !self.under_service {
            return Err(UpdateReason::NotUnderService);
        }
        newer(version, env!("CARGO_PKG_VERSION"))
    }
    pub fn base(&self) -> Result<String> {
        release_base(
            self.config()?
                .update_release_base
                .as_deref()
                .unwrap_or(DEFAULT_RELEASE_BASE),
        )
    }
    pub fn hello(&self, store: &Store, guard: &dyn GuardVersionProbe) -> Result<HelloUpdate> {
        let guard_version = guard.version();
        let pending_action = refresh_pending(store, guard_version)?;
        Ok(HelloUpdate {
            channel: UPDATE_CHANNEL_VERSION,
            remote: self
                .config()
                .map_or(RemoteUpdates::Off, |c| c.remote_updates),
            method: self.method,
            under_service: self.under_service,
            target: self.target.clone(),
            guard_version,
            pending_action,
            disabled: None,
            disabled_reason: None,
        })
    }
}
pub fn refresh_pending(
    store: &Store,
    guard_version: Option<u32>,
) -> Result<Option<sandbox_protocol::PendingAction>> {
    store.change(|s| {
        if s.pending_guard_version
            .is_some_and(|required| guard_version.is_some_and(|v| v >= required))
        {
            if let Some(action) = s.pending_action.as_ref().or(s.manual_guard_action.as_ref()) {
                match std::fs::remove_file(&action.binary) {
                    Ok(()) => {
                        if let Some(dir) = Path::new(&action.binary).parent() {
                            super::state::sync_dir(dir)?;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
            sweep_guard(store, None)?;
            s.pending_guard_version = None;
            s.pending_action = None;
            s.manual_guard_action = None;
        }
        Ok(s.pending_action.clone())
    })
}
pub fn username() -> Result<String> {
    let user = nix::unistd::User::from_uid(nix::unistd::geteuid())?
        .context("current user has no account")?
        .name;
    Ok(user)
}
/// Compose only validated structured owner actions; never executed by the daemon.
pub fn guard_command(path: &Path, user: &str) -> Result<String> {
    let path = path.to_str().context("guard path is not UTF-8")?;
    let version = path
        .rsplit('/')
        .next()
        .and_then(|s| s.strip_prefix("wssp-"))
        .context("invalid guard binary name")?;
    anyhow::ensure!(
        Path::new(path).is_absolute()
            && !path.chars().any(char::is_control)
            && sandbox_protocol::valid_update_version(version)
            && sandbox_protocol::valid_daemon_user(user),
        "unsupported guard path or daemon username"
    );
    Ok(format!(
        "sudo {} host guard install --daemon-user {}",
        shell_word(path),
        shell_word(user)
    ))
}
fn shell_word(word: &str) -> String {
    if !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_/.@+-".contains(&b))
    {
        word.into()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}
/// Startup can fail before an Agent exists (for example, update directory permissions).
pub fn disabled_hello() -> HelloUpdate {
    HelloUpdate {
        channel: UPDATE_CHANNEL_VERSION,
        remote: RemoteUpdates::Off,
        method: UpdateMethod::Unknown,
        under_service: under_service(
            std::env::var_os("INVOCATION_ID").is_some(),
            &std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default(),
        ),
        target: target(),
        guard_version: None,
        pending_action: None,
        disabled: Some(true),
        disabled_reason: Some(
            "update state is unavailable; see the host log: wssp host update status".into(),
        ),
    }
}

pub fn sweep_guard(store: &Store, keep: Option<&Path>) -> Result<()> {
    sweep_guard_dir(&store.root.join("guard"), keep)
}
pub fn sweep_guard_dir(dir: &Path, keep: Option<&Path>) -> Result<()> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    for entry in entries {
        let entry = entry?;
        if keep != Some(entry.path().as_path()) && entry.file_type()?.is_file() {
            std::fs::remove_file(entry.path())?;
        }
    }
    super::state::sync_dir(dir)
}
