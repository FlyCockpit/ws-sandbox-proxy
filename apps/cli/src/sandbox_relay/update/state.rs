use anyhow::{Context, Result};
use sandbox_protocol::{HostUpdateProgress, PendingAction};
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Armed,
    Swapped,
    Confirmed,
    RollingBack,
    RolledBack,
    Failed,
    /// A newer writer's phase is unconfirmed: recover it just like Swapped.
    // New phases MUST be unconfirmed and rollback-eligible for older recovery binaries.
    #[default]
    #[serde(other)]
    Unknown,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    pub update_id: String,
    #[serde(default)]
    pub phase: Phase,
    #[serde(default)]
    pub version: String,
    pub live: PathBuf,
    pub from_sha256: String,
    pub to_sha256: String,
    #[serde(default)]
    pub deadline: u64,
    #[serde(default)]
    pub rollback_after_secs: u32,
    #[serde(default)]
    pub unconfirmed_starts: u32,
    #[serde(default)]
    pub reported: bool,
    #[serde(default)]
    pub restart_pending: bool,
    #[serde(default)]
    pub cleanup_pending: bool,
}
impl Record {
    pub fn transition(&mut self, to: Phase) -> Result<()> {
        anyhow::ensure!(
            matches!(
                (self.phase, to),
                (Phase::Armed, Phase::Swapped | Phase::Failed)
                    | (
                        Phase::Swapped,
                        Phase::Confirmed | Phase::RollingBack | Phase::Failed
                    )
                    | (Phase::RollingBack, Phase::RolledBack)
                    | (
                        Phase::Unknown,
                        Phase::RollingBack | Phase::Failed | Phase::Swapped
                    )
            ),
            "invalid update state transition"
        );
        self.phase = to;
        Ok(())
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct State {
    #[serde(default = "state_version")]
    pub version: u32,
    #[serde(default)]
    pub active: Option<Record>,
    #[serde(default, deserialize_with = "read_reports")]
    pub reports: Vec<HostUpdateProgress>,
    #[serde(default, deserialize_with = "read_pending")]
    pub pending_action: Option<PendingAction>,
    #[serde(default)]
    pub pending_guard_version: Option<u32>,
    /// Local fallback when the frozen advertisement cannot represent the action.
    /// Keep the verified path, digest and account available to `host update status`.
    #[serde(default)]
    pub manual_guard_action: Option<PendingAction>,
    #[serde(default)]
    pub update_only: bool,
}
fn read_pending<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<PendingAction>, D::Error> {
    let value = Option::<serde_json::Value>::deserialize(d)?;
    Ok(value
        .and_then(|v| serde_json::from_value::<PendingAction>(v).ok())
        .filter(PendingAction::is_valid))
}
// Future report vocabulary must not prevent recovery of an older executable.
fn read_reports<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<HostUpdateProgress>, D::Error> {
    let values = Vec::<serde_json::Value>::deserialize(d)?;
    Ok(values
        .into_iter()
        .filter_map(|value| serde_json::from_value::<HostUpdateProgress>(value).ok())
        .filter(HostUpdateProgress::is_valid)
        .collect())
}
fn state_version() -> u32 {
    1
}
impl Default for State {
    fn default() -> Self {
        Self {
            version: 1,
            active: None,
            reports: Vec::new(),
            pending_action: None,
            pending_guard_version: None,
            manual_guard_action: None,
            update_only: false,
        }
    }
}
impl State {
    pub fn report(&mut self, report: HostUpdateProgress) -> Result<()> {
        // The active record outlives its acknowledged report. A delayed worker
        // must not resurrect that id with a different terminal result after ack.
        if let Some(record) = self
            .active
            .as_ref()
            .filter(|r| r.update_id == report.update_id)
        {
            let terminal = match record.phase {
                Phase::Confirmed => Some(sandbox_protocol::UpdatePhase::Confirmed),
                Phase::RolledBack => Some(sandbox_protocol::UpdatePhase::RolledBack),
                Phase::Failed => Some(sandbox_protocol::UpdatePhase::Failed),
                _ => None,
            };
            if terminal.is_some_and(|phase| phase != report.phase || record.reported) {
                return Ok(());
            }
        }
        let previous = self
            .reports
            .iter()
            .find(|p| p.update_id == report.update_id);
        // A durable terminal result is immutable until acknowledged.
        if previous.is_some_and(|p| p.phase.terminal() && p.phase != report.phase) {
            return Ok(());
        }
        let existing = previous.is_some();
        anyhow::ensure!(
            existing || self.reports.len() < 128,
            "unacknowledged update report limit reached"
        );
        self.reports.retain(|p| p.update_id != report.update_id);
        self.reports.push(report);
        Ok(())
    }
}
#[derive(Debug, Clone)]
pub struct Store {
    pub root: PathBuf,
    write_failed: Arc<AtomicBool>,
    #[cfg(test)]
    fail_next_write: Arc<AtomicBool>,
}
impl Store {
    pub fn new(state_dir: &Path) -> Result<Self> {
        let root = std::path::absolute(state_dir)?.join("update");
        private_dir(&root)?;
        Ok(Self {
            root,
            write_failed: Arc::default(),
            #[cfg(test)]
            fail_next_write: Arc::default(),
        })
    }
    #[cfg(test)]
    pub fn fail_next_write(&self) {
        self.fail_next_write.store(true, Ordering::Release);
    }
    pub fn write_failed(&self) -> bool {
        self.write_failed.load(Ordering::Acquire)
    }
    pub fn state_dir(&self) -> Result<&Path> {
        self.root.parent().context("update state has no parent")
    }
    /// Lock order everywhere: update/lock before config-dir auth.lock, then
    /// data-dir auth.lock. Never acquire update/lock while holding an auth lock.
    pub(crate) fn lock(&self) -> Result<File> {
        let file = self.open_lock()?;
        file.lock().context("locking update state")?;
        Ok(file)
    }
    pub(crate) fn open_lock(&self) -> Result<File> {
        let path = self.root.join("lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&path)
            .with_context(|| {
                format!(
                    "opening update lock `{}`; restore owner read/write access",
                    path.display()
                )
            })?;
        check_private(&file, &path)?;
        Ok(file)
    }
    fn read_locked(&self) -> Result<State> {
        let path = self.root.join("state.json");
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(State::default()),
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "opening update state `{}`; restore owner read access",
                        path.display()
                    )
                });
            }
        };
        check_private(&file, &path)?;
        let mut bytes = Vec::new();
        file.take(512 * 1024 + 1).read_to_end(&mut bytes)?;
        anyhow::ensure!(bytes.len() <= 512 * 1024, "update state exceeds limit");
        let mut state: State = serde_json::from_slice(&bytes).with_context(|| format!("parsing update state `{}`; repair the JSON from a trusted copy before re-enabling updates", path.display()))?;
        state.reports.truncate(128);
        if let Some(r) = &mut state.active {
            anyhow::ensure!(
                sandbox_protocol::valid_update_id(&r.update_id)
                    && r.live.is_absolute()
                    && sandbox_protocol::valid_update_sha256(&r.from_sha256)
                    && sandbox_protocol::valid_update_sha256(&r.to_sha256),
                "invalid update record in `{}`; repair the record from a trusted copy before re-enabling updates",
                path.display()
            );
            r.rollback_after_secs = r.rollback_after_secs.clamp(60, 900);
            r.deadline = r.deadline.min(253_402_300_799);
        }
        Ok(state)
    }
    pub fn read(&self) -> Result<State> {
        let _lock = self.lock()?;
        self.read_locked()
    }
    /// Keep the flock through read/modify/fsync/rename/fsync, including rollback intents.
    pub fn change<T>(&self, change: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        let _lock = self.lock()?;
        let mut state = self.read_locked()?;
        let before = state.clone();
        let result = change(&mut state)?;
        if state != before {
            #[cfg(test)]
            if self.fail_next_write.swap(false, Ordering::AcqRel) {
                self.write_failed.store(true, Ordering::Release);
                anyhow::bail!("injected state commit failure");
            }
            if let Err(error) = atomic_json(&self.root.join("state.json"), &state) {
                self.write_failed.store(true, Ordering::Release);
                tracing::warn!(
                    "host updates disabled after state write failure; daemon continues: {error:#}"
                );
                return Err(error);
            }
        }
        Ok(result)
    }
}
fn check_private(file: &File, path: &Path) -> Result<()> {
    let m = file.metadata()?;
    anyhow::ensure!(
        m.is_file(),
        "update file `{}` must be a regular file; restore it from a trusted copy",
        path.display()
    );
    let uid = rustix::process::geteuid().as_raw();
    anyhow::ensure!(
        m.uid() == uid,
        "update file `{}` must be owned by uid {uid}; ask its owner to restore ownership",
        path.display()
    );
    anyhow::ensure!(
        m.mode() & 0o077 == 0,
        "update file `{}` must be private; run `chmod 600 {}`",
        path.display(),
        path.display()
    );
    Ok(())
}
pub fn private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let m = std::fs::symlink_metadata(dir)?;
    anyhow::ensure!(
        m.is_dir() && m.uid() == rustix::process::geteuid().as_raw(),
        "unsafe update directory"
    );
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}
pub fn sync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?
        .sync_all()
        .context("syncing update directory")
}
pub fn atomic_json(path: &Path, value: &impl Serialize) -> Result<()> {
    // Reuse the reviewed non-frame file encoder and its private atomic publisher.
    crate::state::write_json_in_prepared_dir(path, value)?;
    sync_dir(path.parent().context("state path has no parent")?)
}
