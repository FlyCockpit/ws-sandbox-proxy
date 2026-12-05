use super::{
    install::{self, Layout},
    state::{Phase, Store},
};
use anyhow::{Context, Result};
use sandbox_protocol::{HostUpdateProgress, UpdatePhase};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub trait Clock: Send + Sync {
    fn now(&self) -> Result<u64>;
}
pub struct WallClock;
impl Clock for WallClock {
    fn now(&self) -> Result<u64> {
        Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
    }
}
#[derive(Debug, Clone)]
pub struct Spec {
    pub update_id: String,
    pub program: PathBuf,
    pub state_dir: PathBuf,
    pub deadline: u64,
}
pub trait Scheduler: Send + Sync {
    fn arm(&self, spec: &Spec) -> Result<()>;
    /// The currently running recovery service may re-arm its own timer.
    fn rearm_from_deadman(&self, spec: &Spec) -> Result<()> {
        self.arm(spec)
    }
    fn disarm(&self) -> Result<()>;
}
pub trait Restarter: Send + Sync {
    fn restart(&self) -> Result<()>;
    fn wait(&self, delay: Duration) {
        std::thread::sleep(delay);
    }
}
pub struct Systemd;
const UNIT: &str = "wssp-update-deadman";
fn systemd_env() -> Vec<(&'static str, std::ffi::OsString)> {
    ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"]
        .into_iter()
        .filter_map(|k| std::env::var_os(k).map(|v| (k, v)))
        .collect()
}
fn run_systemctl(
    args: &[&str],
    timeout: Duration,
) -> Result<crate::commands::guard::tools::ToolOutput> {
    let mut all = vec!["--user"];
    all.extend_from_slice(args);
    crate::commands::guard::tools::run_with_env("systemctl", &all, &systemd_env(), timeout)
}
fn systemctl(args: &[&str]) -> Result<()> {
    let out = run_systemctl(args, Duration::from_secs(30))?;
    anyhow::ensure!(
        out.success,
        "systemd update operation failed: {}",
        out.stderr_line()
    );
    Ok(())
}
/// Missing or unloaded unit errors mean the dead-man timer is already disarmed
/// (e.g., concurrent cleanup between `wssp-update-deadman.service` and the
/// restarted `wssp-host.service`). Bus or permission failures still fail closed.
pub(crate) fn check_disarm_output(out: &crate::commands::guard::tools::ToolOutput) -> Result<()> {
    if out.success {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
    if is_unit_missing_error(&stderr) {
        return Ok(());
    }
    anyhow::bail!("systemd update operation failed: {}", out.stderr_line());
}
fn is_unit_missing_error(stderr_lower: &str) -> bool {
    if stderr_lower.contains("connect to bus") {
        return false;
    }
    (stderr_lower.contains("unit file") && stderr_lower.contains("does not exist"))
        || (stderr_lower.contains("unit ")
            && (stderr_lower.contains("does not exist")
                || stderr_lower.contains("not loaded")
                || stderr_lower.contains("not found")
                || stderr_lower.contains("could not be found")))
}
impl Restarter for Systemd {
    fn restart(&self) -> Result<()> {
        systemctl(&["restart", "wssp-host.service"])
    }
}
fn units_dir() -> Result<PathBuf> {
    Ok(dirs::config_dir()
        .context("cannot determine systemd config directory")?
        .join("systemd/user"))
}
fn write_unit(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    let dir = path.parent().context("unit has no parent")?;
    let mut f = tempfile::NamedTempFile::new_in(dir)?;
    f.write_all(text.as_bytes())?;
    f.as_file().sync_all()?;
    f.persist(path)?;
    super::state::sync_dir(dir)
}
impl Scheduler for Systemd {
    fn arm(&self, spec: &Spec) -> Result<()> {
        arm_systemd(spec, false)
    }
    fn rearm_from_deadman(&self, spec: &Spec) -> Result<()> {
        arm_systemd(spec, true)
    }
    fn disarm(&self) -> Result<()> {
        let dir = units_dir()?;
        if !dir.join(format!("{UNIT}.timer")).exists()
            && !dir.join(format!("{UNIT}.service")).exists()
        {
            return Ok(());
        }
        if dir.join(format!("{UNIT}.timer")).exists() {
            let out = run_systemctl(
                &["disable", "--now", "wssp-update-deadman.timer"],
                Duration::from_secs(30),
            )?;
            check_disarm_output(&out)?;
        }
        for ext in ["service", "timer"] {
            match std::fs::remove_file(dir.join(format!("{UNIT}.{ext}"))) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        super::state::sync_dir(&dir)?;
        systemctl(&["daemon-reload"])
    }
}
fn arm_systemd(spec: &Spec, from_deadman: bool) -> Result<()> {
    let (service, timer) = systemd_units(spec)?;
    let dir = units_dir()?;
    std::fs::create_dir_all(&dir)?;
    // Refuse a running old recovery rather than stopping it halfway through restore.
    if !from_deadman {
        let out = run_systemctl(
            &[
                "show",
                "wssp-update-deadman.service",
                "--property=ActiveState",
                "--value",
            ],
            Duration::from_secs(5),
        )?;
        anyhow::ensure!(
            out.success,
            "systemd update operation failed: {}",
            out.stderr_line()
        );
        let active = String::from_utf8(out.stdout)?;
        anyhow::ensure!(
            !matches!(active.trim(), "active" | "activating" | "deactivating"),
            "update rollback is running"
        );
    }
    write_unit(&dir.join(format!("{UNIT}.service")), &service)?;
    write_unit(&dir.join(format!("{UNIT}.timer")), &timer)?;
    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", "wssp-update-deadman.timer"])?;
    systemctl(&["restart", "wssp-update-deadman.timer"])?;
    systemctl(&["is-active", "wssp-update-deadman.timer"])
}
fn quote(value: &str, program: bool) -> Result<String> {
    anyhow::ensure!(
        !value.is_empty() && !value.chars().any(char::is_control),
        "unsafe systemd argument"
    );
    anyhow::ensure!(
        !program || (!value.contains('"') && !value.contains('\'')),
        "unsafe systemd executable path"
    );
    let mut v = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    if !program {
        v = v.replace('$', "$$");
    }
    Ok(format!("\"{v}\""))
}
pub fn systemd_units(spec: &Spec) -> Result<(String, String)> {
    anyhow::ensure!(
        sandbox_protocol::valid_update_id(&spec.update_id)
            && spec.program.is_absolute()
            && spec.state_dir.is_absolute(),
        "dead-man requires absolute paths and a valid update id"
    );
    let program = quote(
        spec.program
            .to_str()
            .context("recovery path is not UTF-8")?,
        true,
    )?;
    let dir = quote(
        spec.state_dir.to_str().context("state path is not UTF-8")?,
        false,
    )?;
    let at = calendar(spec.deadline)?;
    Ok((
        format!(
            "[Unit]\nDescription=wssp update dead-man\n\n[Service]\nType=simple\nExecStart={program} host update rollback --if-unconfirmed {} --state-dir {dir}\nTimeoutStartSec=infinity\nRestart=on-failure\nRestartSec=60\n",
            spec.update_id
        ),
        format!(
            "[Unit]\nDescription=wssp update dead-man\n\n[Timer]\nOnCalendar={at}\nPersistent=true\nAccuracySec=1s\nUnit={UNIT}.service\n\n[Install]\nWantedBy=timers.target\n"
        ),
    ))
}
fn calendar(seconds: u64) -> Result<String> {
    // Gregorian civil date from days since the Unix epoch (400-year eras).
    anyhow::ensure!(
        seconds <= 253_402_300_799,
        "update deadline exceeds calendar range"
    );
    let z = (seconds / 86400) as i64 + 719468;
    let era = z / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    let time = seconds % 86400;
    Ok(format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        time / 3600,
        time / 60 % 60,
        time % 60
    ))
}
fn spec(store: &Store, r: &super::state::Record) -> Result<Spec> {
    Ok(Spec {
        update_id: r.update_id.clone(),
        program: Layout::beside(&r.live, &r.update_id)?.recovery,
        state_dir: store.state_dir()?.to_owned(),
        deadline: r.deadline,
    })
}
/// Persist intent before any file rename. Safe to retry after a crash between rename and commit.
pub fn rollback(
    store: &Store,
    id: &str,
    clock: &dyn Clock,
    scheduler: &dyn Scheduler,
    restarter: &dyn Restarter,
    force: bool,
) -> Result<bool> {
    rollback_inner(store, id, clock, scheduler, Some(restarter), force)
}
/// Recover a failed swap or startup without restarting our own systemd unit.
pub fn recover_in_process(
    store: &Store,
    id: &str,
    clock: &dyn Clock,
    scheduler: &dyn Scheduler,
) -> Result<bool> {
    rollback_inner(store, id, clock, scheduler, None, true)
}
fn rollback_inner(
    store: &Store,
    id: &str,
    clock: &dyn Clock,
    scheduler: &dyn Scheduler,
    restarter: Option<&dyn Restarter>,
    force: bool,
) -> Result<bool> {
    let now = clock.now()?;
    let record = store.change(|s| {
        let Some(r) = s.active.as_mut().filter(|r| r.update_id == id) else {
            return Ok(None);
        };
        if r.phase == Phase::Confirmed {
            return Ok(None);
        }
        if r.phase == Phase::Failed {
            return Ok(Some(r.clone()));
        }
        if !force && !matches!(r.phase, Phase::RollingBack | Phase::RolledBack) && now < r.deadline
        {
            // The old timer may have fired just as startup extended the deadline.
            // Returning success consumes that activation: replace it before exiting.
            if scheduler.rearm_from_deadman(&spec(store, r)?).is_ok() {
                return Ok(None);
            }
            // Without a timer, restore now rather than leave unconfirmed bytes live.
        }
        if r.phase == Phase::Armed {
            if live_hash(&r.live)?.as_deref() == Some(&r.from_sha256) {
                r.transition(Phase::Failed)?;
                let record = r.clone();
                s.report(HostUpdateProgress {
                    update_id: record.update_id.clone(),
                    phase: UpdatePhase::Failed,
                    reason: Some(sandbox_protocol::UpdateReason::Internal),
                    detail: Some("update ended before replacement".into()),
                })?;
                return Ok(Some(record));
            }
            r.transition(Phase::Swapped)?;
        }
        if !matches!(r.phase, Phase::RollingBack | Phase::RolledBack) {
            r.transition(Phase::RollingBack)?;
        }
        Ok(Some(r.clone()))
    })?;
    let Some(r) = record else {
        return Ok(false);
    };
    let layout = Layout::beside(&r.live, &r.update_id)?;
    if r.phase == Phase::Failed {
        scheduler.disarm()?;
        install::sweep(&layout, true)?;
        return Ok(false);
    }
    store.change(|s| {
        let current = s
            .active
            .as_mut()
            .context("update disappeared during rollback")?;
        anyhow::ensure!(
            current.update_id == id
                && matches!(current.phase, Phase::RollingBack | Phase::RolledBack),
            "rollback state changed"
        );
        install::restore(&layout, &r.from_sha256)?;
        if current.phase == Phase::RollingBack {
            current.transition(Phase::RolledBack)?;
        }
        if r.phase != Phase::RolledBack {
            current.restart_pending = restarter.is_some();
        }
        current.cleanup_pending = true;
        s.report(HostUpdateProgress {
            update_id: id.to_string(),
            phase: UpdatePhase::RolledBack,
            reason: None,
            detail: None,
        })?;
        Ok(())
    })?;
    if let Some(restarter) = restarter
        && (r.phase != Phase::RolledBack || r.restart_pending)
    {
        restart_with_retry(restarter)?;
    }
    finish_rollback_cleanup(store, &r, scheduler)?;
    Ok(true)
}
// The restored process itself completes this on startup, including a crash after
// disarm or sweep. No recovery executable or prev inode is needed at this point.
fn finish_rollback_cleanup(
    store: &Store,
    r: &super::state::Record,
    scheduler: &dyn Scheduler,
) -> Result<()> {
    scheduler.disarm()?;
    install::sweep(&Layout::beside(&r.live, &r.update_id)?, true)?;
    store.change(|s| {
        if let Some(current) = s
            .active
            .as_mut()
            .filter(|current| current.update_id == r.update_id)
        {
            current.restart_pending = false;
            current.cleanup_pending = false;
        }
        Ok(())
    })
}
fn restart_with_retry(restarter: &dyn Restarter) -> Result<()> {
    for delay in [0, 1, 3] {
        if delay > 0 {
            restarter.wait(Duration::from_secs(delay));
        }
        match restarter.restart() {
            Ok(()) => return Ok(()),
            Err(e) if delay == 3 => return Err(e),
            Err(_) => {}
        }
    }
    anyhow::bail!("host restart failed")
}
/// Called exactly once per daemon process, before its first hello.
pub fn on_start(
    store: &Store,
    live: &Path,
    clock: &dyn Clock,
    scheduler: &dyn Scheduler,
    _restarter: &dyn Restarter,
) -> Result<bool> {
    match on_start_inner(store, live, clock, scheduler) {
        Ok(rolled) => Ok(rolled),
        Err(error) => {
            if let Some(r) = store.read()?.active
                && r.live == live
                && matches!(
                    r.phase,
                    Phase::Armed | Phase::Swapped | Phase::RollingBack | Phase::Unknown
                )
            {
                tracing::warn!(
                    "startup protection could not be committed; restoring now: {error:#}"
                );
                return recover_in_process(store, &r.update_id, clock, scheduler);
            }
            Err(error)
        }
    }
}
fn on_start_inner(
    store: &Store,
    live: &Path,
    clock: &dyn Clock,
    scheduler: &dyn Scheduler,
) -> Result<bool> {
    if store
        .read()?
        .active
        .is_some_and(|r| r.phase == Phase::Confirmed && r.cleanup_pending)
    {
        confirm(store, scheduler, clock)?;
    }
    if let Some(r) = store.read()?.active
        && r.phase == Phase::RolledBack
    {
        finish_rollback_cleanup(store, &r, scheduler)?;
        return Ok(false);
    }
    let action = store.change(|s| {
        let Some(r) = &mut s.active else {
            return Ok(None);
        };
        if r.phase == Phase::RolledBack {
            return Ok(None);
        }
        if !matches!(r.phase, Phase::Armed | Phase::Swapped | Phase::Unknown | Phase::RollingBack) {
            return Ok(None);
        }
        anyhow::ensure!(live == r.live, "update state names a different live binary");
        let hash = live_hash(live)?;
        if hash.as_deref().is_some_and(|h| h != r.to_sha256 && h != r.from_sha256) {
            tracing::warn!(update_id = %r.update_id, "host executable replaced by owner; abandoning update without restoring over it");
            r.phase = Phase::Failed;
            r.restart_pending = false;
            let record = r.clone();
            s.report(HostUpdateProgress { update_id: record.update_id.clone(), phase: UpdatePhase::Failed,
                reason: Some(sandbox_protocol::UpdateReason::Internal), detail: Some("owner replaced installed executable; update abandoned".into()) })?;
            return Ok(Some((record, false)));
        }
        if r.phase == Phase::RollingBack || hash.as_deref() != Some(&r.to_sha256) {
            return Ok(Some((r.clone(), true)));
        }
        if matches!(r.phase, Phase::Armed | Phase::Unknown) {
            r.transition(Phase::Swapped)?;
        }
        r.unconfirmed_starts = r.unconfirmed_starts.saturating_add(1);
        let mut next = r.clone();
        next.deadline = clock.now()?.saturating_add(u64::from(r.rollback_after_secs));
        // Serialize timer replacement with early recovery invocations. The state
        // deadline is extended only while its replacement timer already exists.
        if r.unconfirmed_starts >= 3 || scheduler.arm(&spec(store, &next)?).is_err() {
            return Ok(Some((r.clone(), true)));
        }
        *r = next;
        Ok(Some((r.clone(), false)))
    })?;
    match action {
        Some((r, true)) => rollback_inner(store, &r.update_id, clock, scheduler, None, true),
        Some((r, false)) if r.phase == Phase::Failed => {
            scheduler.disarm()?;
            install::sweep(&Layout::beside(&r.live, &r.update_id)?, true)?;
            Ok(false)
        }
        Some((_, false)) => Ok(false),
        None => Ok(false),
    }
}
pub fn confirm(store: &Store, scheduler: &dyn Scheduler, clock: &dyn Clock) -> Result<bool> {
    let record = store.change(|s| {
        let Some(r) = &mut s.active else {
            return Ok(None);
        };
        if r.phase == Phase::Confirmed && r.cleanup_pending {
            return Ok(Some(r.clone()));
        }
        if r.phase != Phase::Swapped {
            return Ok(None);
        }
        anyhow::ensure!(
            install::sha256_file(&r.live)? == r.to_sha256,
            "installed binary differs from confirmed update"
        );
        // Hashing can consume the remaining window. Recheck under the same lock
        // immediately before the durable confirmation, using the authoritative clock.
        if clock.now()? >= r.deadline {
            return Ok(None);
        }
        r.transition(Phase::Confirmed)?;
        r.cleanup_pending = true;
        let r = r.clone();
        s.pending_action = None;
        s.manual_guard_action = None;
        s.pending_guard_version = None;
        s.report(HostUpdateProgress {
            update_id: r.update_id.clone(),
            phase: UpdatePhase::Confirmed,
            reason: None,
            detail: None,
        })?;
        Ok(Some(r))
    })?;
    let Some(r) = record else {
        return Ok(false);
    };
    scheduler.disarm()?;
    super::gate::sweep_guard(store, None)?;
    install::sweep(&Layout::beside(&r.live, &r.update_id)?, true)?;
    store.change(|s| {
        if let Some(current) = &mut s.active
            && current.update_id == r.update_id
        {
            current.cleanup_pending = false;
        }
        Ok(())
    })?;
    Ok(true)
}

fn live_hash(path: &Path) -> Result<Option<String>> {
    match install::sha256_file(path) {
        Ok(hash) => Ok(Some(hash)),
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}
