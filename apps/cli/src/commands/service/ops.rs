//! Install, status and uninstall over [`System`].

use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;

use super::{Account, System, unit};
use crate::output;

const UNIT: &str = unit::UNIT_NAME;

/// Version line every build of this CLI prints for `--version`.
pub fn cli_version() -> String {
    format!("wssp {}", env!("CARGO_PKG_VERSION"))
}

/// A regular file this user may execute.
pub fn check_executable(path: &Path) -> Result<()> {
    let meta =
        std::fs::metadata(path).with_context(|| format!("cannot read `{}`", path.display()))?;
    if !meta.is_file() {
        bail!("`{}` is not a regular file", path.display());
    }
    rustix::fs::access(path, rustix::fs::Access::EXEC_OK)
        .map_err(|_| anyhow!("`{}` is not executable by this user", path.display()))
}

/// Nobody but this user (and root) can replace `path` or anything on the
/// way to it: the service runs whatever is there with this user's daemon
/// credentials. The file and every ancestor directory must be owned by root
/// or `uid`; none may be world-writable (a directory with the sticky bit
/// excepted, its entries are safe from other users), and group write is
/// accepted only for `private_gid`: a group proven to hold this user alone
/// (the user-private group many distributions give every user).
pub fn check_not_replaceable(path: &Path, uid: u32, private_gid: Option<u32>) -> Result<()> {
    check_not_replaceable_with(path, uid, private_gid, &has_acl)
}

/// A POSIX ACL can grant other users write access that the mode bits only
/// show as the group mask. Unknown answers count as an ACL.
fn has_acl(path: &Path) -> bool {
    acl_state(path).unwrap_or(true)
}

/// Whether `path` carries an access ACL (`system.posix_acl_access`).
pub fn acl_state(path: &Path) -> std::io::Result<bool> {
    let mut buf = [0u8; 256];
    match rustix::fs::getxattr(path, "system.posix_acl_access", &mut buf[..]) {
        Ok(_) | Err(rustix::io::Errno::RANGE) => Ok(true),
        Err(rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP) => Ok(false),
        Err(err) => Err(err.into()),
    }
}

pub fn check_not_replaceable_with(
    path: &Path,
    uid: u32,
    private_gid: Option<u32>,
    acl: &dyn Fn(&Path) -> bool,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let mut current = Some(path);
    while let Some(entry) = current {
        let meta = std::fs::metadata(entry)
            .with_context(|| format!("cannot read `{}`", entry.display()))?;
        let mode = meta.permissions().mode();
        let shown = entry.display();
        if meta.uid() != 0 && meta.uid() != uid {
            bail!(
                "`{shown}` is owned by uid {}: another user could replace the binary the service \
                 runs; install it under a directory you own (e.g. ~/.local/bin)",
                meta.uid()
            );
        }
        let sticky_dir = meta.is_dir() && mode & 0o1000 != 0;
        if mode & 0o002 != 0 && !sticky_dir {
            bail!(
                "`{shown}` is world-writable: anyone could replace the binary the service runs \
                 (`chmod o-w` it)"
            );
        }
        if mode & 0o020 != 0 && !sticky_dir && (Some(meta.gid()) != private_gid || acl(entry)) {
            bail!(
                "`{shown}` is group-writable (group {}) and that group is not provably this \
                 user's alone (or an ACL extends it): others could replace the binary the service \
                 runs (`chmod g-w` it)",
                meta.gid()
            );
        }
        current = entry.parent();
    }
    Ok(())
}

/// Lingering for the service user: without it the user manager, and the
/// daemon with it, stops at logout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Linger {
    On,
    Off,
    Unknown,
}

pub fn read_linger(sys: &mut dyn System, account: &Account) -> Linger {
    let uid = account.uid.to_string();
    match sys.loginctl(&["show-user", &uid, "-p", "Linger"]) {
        Ok(out) if out.success => {
            match out
                .stdout
                .lines()
                .find_map(|line| line.trim().strip_prefix("Linger="))
            {
                Some("yes") => Linger::On,
                Some(_) => Linger::Off,
                None => Linger::Unknown,
            }
        }
        // logind knows only users that are logged in or lingering.
        Ok(out) if out.stderr.contains("not logged in or lingering") => Linger::Off,
        _ => Linger::Unknown,
    }
}

fn linger_command(account: &Account) -> String {
    format!("sudo loginctl enable-linger {}", account.name)
}

/// Linger on, or turned on now (logind lets a user enable it for itself on
/// most distributions), or off with the command for root printed.
fn ensure_linger(sys: &mut dyn System, account: &Account, say: &mut dyn FnMut(String)) -> Linger {
    if read_linger(sys, account) == Linger::On {
        return Linger::On;
    }
    let uid = account.uid.to_string();
    let enabled = sys.loginctl(&["--no-ask-password", "enable-linger", &uid]);
    let now = read_linger(sys, account);
    if now == Linger::On {
        say("enabled lingering: the daemon keeps running after you log out".into());
        return now;
    }
    let reason = match enabled {
        Ok(out) if !out.success => format!(" (`loginctl enable-linger`: {})", out.stderr_line()),
        Err(err) => format!(" ({err:#})"),
        Ok(_) => String::new(),
    };
    say(format!(
        "warning: lingering is off and could not be enabled{reason}. The daemon stops when you \
         log out until root runs: {}",
        linger_command(account)
    ));
    now
}

/// `systemctl --user show` properties install and status read.
const PROPS: &str = "LoadState,ActiveState,SubState,UnitFileState,MainPID,NRestarts,Result,\
ExecMainCode,ExecMainStatus,ExecMainStartTimestamp,ConditionResult,DropInPaths,FragmentPath,\
LoadError,ExecStart";

#[derive(Debug, Default, Clone)]
pub struct Props(HashMap<String, String>);

impl Props {
    pub fn parse(text: &str) -> Self {
        Self(
            text.lines()
                .filter_map(|line| line.split_once('='))
                .map(|(key, value)| (key.to_string(), value.trim().to_string()))
                .collect(),
        )
    }

    pub fn get(&self, key: &str) -> &str {
        self.0.get(key).map_or("", String::as_str)
    }

    fn number(&self, key: &str) -> u64 {
        self.get(key).parse().unwrap_or(0)
    }

    pub fn main_pid(&self) -> u32 {
        self.get("MainPID").parse().unwrap_or(0)
    }

    pub fn running(&self) -> bool {
        self.get("ActiveState") == "active"
            && self.get("SubState") == "running"
            && self.main_pid() != 0
    }

    /// The last start was skipped because the binary is unusable: the unit
    /// condition (boot, manual start) or ExecCondition (automatic restart).
    pub fn condition_failed(&self) -> bool {
        !matches!(self.get("ActiveState"), "active" | "reloading")
            && (self.get("ConditionResult") == "no" || self.get("Result") == "exec-condition")
    }

    /// Loaded with errors (`bad-setting`, `error`, `masked`, …): `LoadError`.
    pub fn load_problem(&self) -> Option<String> {
        match self.get("LoadState") {
            "" | "loaded" | "not-found" => None,
            state => Some(format!(
                "systemd cannot use the unit (LoadState `{state}`: {}); check `systemctl --user \
                 cat wssp-host` and its drop-ins",
                self.get("LoadError")
            )),
        }
    }

    pub fn loaded(&self) -> bool {
        !matches!(self.get("LoadState"), "" | "not-found")
    }

    /// The binary systemd runs: `path=` of the effective `ExecStart`.
    pub fn exec_binary(&self) -> Option<String> {
        let exec = self.get("ExecStart");
        let start = exec.find("path=")? + "path=".len();
        let rest = &exec[start..];
        let end = rest.find(" ;").unwrap_or(rest.len());
        Some(rest[..end].trim().to_string()).filter(|path| !path.is_empty())
    }

    pub fn drop_ins(&self) -> Vec<String> {
        self.get("DropInPaths")
            .split_whitespace()
            .map(str::to_string)
            .collect()
    }

    /// How the main process last ended, if it has.
    pub fn last_exit(&self) -> Option<String> {
        let status = self.number("ExecMainStatus");
        let how = match self.get("ExecMainCode") {
            "1" => format!("exited with status {status}"),
            "2" => format!("killed by signal {status}"),
            "3" => format!("dumped core (signal {status})"),
            _ => return None,
        };
        Some(match self.get("Result") {
            "" | "success" => how,
            result => format!("{how} (result: {result})"),
        })
    }
}

fn show(sys: &mut dyn System) -> Result<Props> {
    let out = sys.systemctl(&["show", UNIT, "-p", PROPS])?;
    if !out.success {
        bail!(
            "`systemctl --user show {UNIT}` failed: {}",
            out.stderr_line()
        );
    }
    Ok(Props::parse(&out.stdout))
}

fn systemctl_ok(sys: &mut dyn System, args: &[&str]) -> Result<()> {
    let out = sys.systemctl(args)?;
    if !out.success {
        bail!(
            "`systemctl --user {}` failed: {}",
            args.join(" "),
            out.stderr_line()
        );
    }
    Ok(())
}

fn no_user_manager(err: anyhow::Error) -> anyhow::Error {
    err.context(
        "cannot reach your systemd user manager; log in as this user directly (not through \
         `su`/`sudo`), or enable lingering, then re-run the command",
    )
}

fn condition_message(binary: &str) -> String {
    format!(
        "systemd skipped the start: `{binary}` is missing or not executable \
         (ConditionFileIsExecutable/ExecCondition), and it stays stopped instead of retrying. Put \
         the binary back, or run `wssp host service install` from where it is now"
    )
}

/// Whether `binary` was written or replaced (its ctime: an in-place write
/// and a rename over it both set it) at or after the main process started.
/// The daemon is non-dumpable, so its `/proc/<pid>/exe` cannot be read;
/// systemd's `ExecMainStartTimestamp` is compared instead (children run with
/// `TZ=UTC`, so every systemd version prints it as `Wed 2026-12-02 03:28:58
/// UTC`). `None` when either time is unknown.
fn replaced_since_start(props: &Props, binary: &Path) -> Option<bool> {
    use std::os::unix::fs::MetadataExt as _;
    let started = parse_utc_timestamp(props.get("ExecMainStartTimestamp"))?;
    let ctime = std::fs::metadata(binary).ok()?.ctime();
    // Same-second ties count as changed: a needless graceful reload is
    // cheaper than a daemon left on the old binary.
    Some(ctime >= started)
}

/// Seconds since the epoch of `Www YYYY-MM-DD HH:MM:SS UTC`.
pub fn parse_utc_timestamp(text: &str) -> Option<i64> {
    let mut parts = text.split_whitespace();
    let (_weekday, date, time, zone) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    if zone != "UTC" || parts.next().is_some() {
        return None;
    }
    let number = |field: Option<&str>| field.and_then(|f| f.parse::<i64>().ok());
    let mut ymd = date.split('-');
    let (year, month, day) = (
        number(ymd.next())?,
        number(ymd.next())?,
        number(ymd.next())?,
    );
    let mut hms = time.split(':');
    let (hour, minute, second) = (
        number(hms.next())?,
        number(hms.next())?,
        number(hms.next())?,
    );
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    // Days from civil (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Prefix of install's staging files next to the unit.
const STAGING_PREFIX: &str = ".wssp-host.service.";

/// The guard installer's write (temp + fsync + rename + fsync(dir)), with a
/// staging name of its own so a concurrent writer never shares it.
fn write_unit(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;
    let dir = path.parent().context("unit path has no directory")?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let tmp = dir.join(format!(
        "{STAGING_PREFIX}{}.{nanos}.tmp",
        std::process::id()
    ));
    let written = (|| -> Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .with_context(|| format!("creating `{}`", tmp.display()))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path).with_context(|| format!("replacing `{}`", path.display()))
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written?;
    std::fs::File::open(dir)
        .and_then(|dir| dir.sync_all())
        .with_context(|| format!("syncing `{}`", dir.display()))
}

/// Leftover staging files of an interrupted install.
fn staging_files(account: &Account) -> Vec<PathBuf> {
    std::fs::read_dir(&account.unit_dir)
        .map(|dir| {
            dir.filter_map(|entry| entry.ok())
                .filter(|entry| {
                    let name = entry.file_name();
                    let name = name.to_string_lossy();
                    name.starts_with(STAGING_PREFIX) && name.ends_with(".tmp")
                })
                .map(|entry| entry.path())
                .collect()
        })
        .unwrap_or_default()
}

/// What install did to the running service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstallOutcome {
    /// Unit and binary as installed, service running: nothing done.
    Unchanged,
    /// The service was not running and is now.
    Started,
    /// The service was restarted onto the new unit or binary.
    Restarted,
    /// A graceful reload was requested; the daemon restarts on the new
    /// binary once running commands finish.
    Reloaded,
}

#[derive(Debug)]
pub struct InstallSummary {
    pub outcome: InstallOutcome,
    pub unit_changed: bool,
    pub binary_changed: bool,
    pub linger: Linger,
    /// A drop-in's `ExecStart` binary that differs from the installed one.
    pub overridden_by: Option<String>,
}

/// State polls after a start or restart, and how long it must then stay up.
const POLL: Duration = Duration::from_millis(500);
const POLLS: u32 = 30;
const SETTLE: Duration = Duration::from_secs(3);
/// How often a long graceful drain reports progress.
const PROGRESS: Duration = Duration::from_secs(30);

/// The unit for `binary` is written (only when it changed), the user manager
/// reloaded, the service enabled and started, restarted or reloaded, and the
/// result verified. Drop-ins are never touched.
pub fn install(
    sys: &mut dyn System,
    account: &Account,
    binary: &Path,
    env: &[(&str, String)],
    restart: bool,
    drain: Duration,
    say: &mut dyn FnMut(String),
) -> Result<InstallSummary> {
    // The caller resolved and checked `binary` ([`super::resolve_binary`]).
    let binary_text = unit::plain_path(binary)?;
    let linger = ensure_linger(sys, account, say);
    let text = unit::installed(&binary_text, env);
    let path = account.unit_path();
    let existing = match std::fs::read_to_string(&path) {
        Ok(existing) => Some(existing),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(err).with_context(|| format!("reading `{}`", path.display())),
    };
    let unit_changed = existing.as_deref() != Some(text.as_str());
    if unit_changed {
        std::fs::create_dir_all(&account.unit_dir)
            .with_context(|| format!("creating `{}`", account.unit_dir.display()))?;
        write_unit(&path, text.as_bytes())?;
        say(format!(
            "wrote `{}` (ExecStart `{binary_text}`)",
            path.display()
        ));
    }
    systemctl_ok(sys, &["daemon-reload"]).map_err(|err| {
        if linger == Linger::On {
            no_user_manager(err)
        } else {
            no_user_manager(err).context(format!(
                "lingering is off, so this user may have no running user manager: have root run \
                 `{}`, then re-run `wssp host service install`",
                linger_command(account)
            ))
        }
    })?;
    let before = show(sys)?;
    if let Some(problem) = before.load_problem() {
        bail!("{problem}");
    }
    let effective = before.exec_binary().with_context(|| {
        format!(
            "systemd reports no ExecStart for `{UNIT}`; a drop-in under `{}` may clear it",
            account.drop_in_dir().display()
        )
    })?;
    let overridden_by = (effective != binary_text).then(|| effective.clone());
    if let Some(other) = &overridden_by {
        say(format!(
            "warning: a drop-in under `{}` sets ExecStart to `{other}`, so the service runs that \
             binary, not `{binary_text}`; edit or remove it (`systemctl --user cat wssp-host`)",
            account.drop_in_dir().display()
        ));
    }
    let active = before.get("ActiveState").to_string();
    let pid = before.main_pid();
    let binary_changed = active == "active"
        && pid != 0
        && match replaced_since_start(&before, Path::new(&effective)) {
            Some(changed) => changed,
            None => {
                say(format!(
                    "cannot tell whether `{effective}` changed since the daemon started; \
                     reloading it to be sure"
                ));
                true
            }
        };
    systemctl_ok(sys, &["enable", UNIT])?;
    let outcome = match active.as_str() {
        "active" | "reloading" if restart => {
            systemctl_ok(sys, &["restart", UNIT])?;
            InstallOutcome::Restarted
        }
        "active" | "reloading" if unit_changed || binary_changed => {
            match systemctl_ok(sys, &["reload", UNIT]) {
                Ok(()) => InstallOutcome::Reloaded,
                Err(err) => {
                    say(format!(
                        "graceful reload failed ({err:#}); restarting instead"
                    ));
                    systemctl_ok(sys, &["restart", UNIT])?;
                    InstallOutcome::Restarted
                }
            }
        }
        "active" | "reloading" => InstallOutcome::Unchanged,
        // Between automatic restarts, or stopping: nothing to drain.
        "activating" | "deactivating" => {
            systemctl_ok(sys, &["restart", UNIT])?;
            InstallOutcome::Restarted
        }
        _ => {
            systemctl_ok(sys, &["start", UNIT])?;
            InstallOutcome::Started
        }
    };
    match outcome {
        InstallOutcome::Started | InstallOutcome::Restarted => {
            wait_running(sys, &effective)?;
        }
        InstallOutcome::Reloaded => {
            // While the old daemon drains it keeps running; once it is gone
            // the replacement must come up and stay up like a fresh start.
            // Wall-clock budget: the systemd queries count against it too.
            let start = sys.now();
            let mut next_note = PROGRESS;
            loop {
                sys.sleep(POLL);
                let now = show(sys)?;
                if !(now.running() && now.main_pid() == pid) {
                    break;
                }
                let waited = sys.now().saturating_sub(start);
                if waited >= drain {
                    bail!(
                        "the old daemon (pid {pid}) is still running {} s after the reload \
                         request; check `journalctl --user -u wssp-host`, or re-run with \
                         `--restart` to stop it at once",
                        drain.as_secs()
                    );
                }
                if waited >= next_note {
                    next_note = waited + PROGRESS;
                    say(format!(
                        "waiting for the old daemon to finish its running commands ({} s so far, \
                         up to `quiesce_max`)",
                        waited.as_secs()
                    ));
                }
            }
            wait_running(sys, &effective)?;
            say("the daemon restarted on the new binary".into());
        }
        InstallOutcome::Unchanged => {}
    }
    let after = show(sys)?;
    if after.get("UnitFileState") != "enabled" {
        bail!(
            "`{UNIT}` is `{}`, not enabled; check `systemctl --user status wssp-host`",
            after.get("UnitFileState")
        );
    }
    Ok(InstallSummary {
        outcome,
        unit_changed,
        binary_changed,
        linger,
        overridden_by,
    })
}

/// Running, and still the same process a few seconds later.
fn wait_running(sys: &mut dyn System, binary: &str) -> Result<()> {
    let mut last = Props::default();
    for _ in 0..POLLS {
        last = show(sys)?;
        if last.condition_failed() {
            bail!("{}", condition_message(binary));
        }
        if last.running() {
            let pid = last.main_pid();
            sys.sleep(SETTLE);
            last = show(sys)?;
            if last.running() && last.main_pid() == pid {
                return Ok(());
            }
        }
        sys.sleep(POLL);
    }
    bail!(
        "the unit is installed and enabled, but the daemon does not stay up ({}{}); systemd keeps \
         retrying every 2 s. Check `journalctl --user -u wssp-host` and `wssp host service status`",
        last.get("ActiveState"),
        last.last_exit()
            .map(|exit| format!(", last {exit}"))
            .unwrap_or_default()
    )
}

pub fn run_install(
    sys: &mut dyn System,
    account: &Account,
    binary: &Path,
    env: &[(&str, String)],
    restart: bool,
    drain: Duration,
) -> Result<()> {
    let mut say = |line: String| {
        let _ = output::diagnostic(line);
    };
    let summary = install(sys, account, binary, env, restart, drain, &mut say)?;
    let changed: Vec<&str> = [
        (summary.unit_changed, "unit"),
        (summary.binary_changed, "binary"),
    ]
    .into_iter()
    .filter_map(|(changed, what)| changed.then_some(what))
    .collect();
    if !changed.is_empty() {
        output::diagnostic(format!("changed: {}", changed.join(", ")))?;
    }
    output::line(match summary.outcome {
        InstallOutcome::Unchanged => "wssp-host is installed and running; nothing changed",
        InstallOutcome::Started => "wssp-host is installed, enabled and running",
        InstallOutcome::Restarted => "wssp-host is installed, enabled and was restarted",
        InstallOutcome::Reloaded => {
            "wssp-host is installed and enabled, and was gracefully reloaded onto the new unit \
             and binary"
        }
    })?;
    if let Some(other) = &summary.overridden_by {
        output::line(format!(
            "note: a drop-in makes the service run `{other}`; `wssp host service status` checks that binary"
        ))?;
    }
    if summary.linger != Linger::On {
        output::line(format!(
            "lingering is off: the daemon stops when you log out until root runs `{}`",
            linger_command(account)
        ))?;
    }
    output::line("check it any time with `wssp host service status`")
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusReport {
    pub healthy: bool,
    pub unit_path: String,
    pub unit_installed: bool,
    /// Written by `wssp host service install` (not a hand copy).
    pub generated: bool,
    /// `ExecStart` binary in the unit file, as written (`%h` and the like kept).
    pub unit_binary: Option<String>,
    /// `ExecStart` binary systemd runs (a drop-in can override it).
    pub effective_binary: Option<String>,
    pub drop_ins: Vec<String>,
    pub binary_executable: bool,
    pub binary_version: Option<String>,
    pub cli_version: String,
    pub active_state: String,
    pub sub_state: String,
    pub enabled: String,
    pub main_pid: u32,
    pub restarts: u64,
    pub last_exit: Option<String>,
    pub linger: Linger,
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
    /// Neutral facts, such as a drop-in that only changes the arguments.
    pub notes: Vec<String>,
}

/// Compares the binary systemd runs with the one the unit file names
/// (`own`, specifiers expanded) and reports an override.
fn report_override(
    props: &Props,
    effective: &str,
    own: &str,
    account: &Account,
    warnings: &mut Vec<String>,
    notes: &mut Vec<String>,
) {
    let setters: Vec<String> = props
        .drop_ins()
        .into_iter()
        .filter(|path| std::fs::read_to_string(path).is_ok_and(|text| unit::sets_exec_start(&text)))
        .collect();
    let by = setters.join(", ");
    match unit::expand_binary(own, account) {
        Some(own) if Path::new(&own) == Path::new(effective) => {
            if !setters.is_empty() {
                notes.push(format!(
                    "a drop-in sets ExecStart ({by}): same binary, its arguments replace the unit's"
                ));
            }
        }
        Some(own) if setters.is_empty() => warnings.push(format!(
            "systemd runs `{effective}`, the unit file names `{own}`, and no readable drop-in \
             sets ExecStart; if the unit file changed, run `systemctl --user daemon-reload`"
        )),
        Some(own) => warnings.push(format!(
            "a drop-in overrides ExecStart: systemd runs `{effective}`, the unit names `{own}` \
             ({by})"
        )),
        None => notes.push(format!(
            "systemd runs `{effective}`; the unit names `{own}`, which cannot be compared{}",
            if setters.is_empty() {
                String::new()
            } else {
                format!(" (a drop-in sets ExecStart: {by})")
            }
        )),
    }
}

pub fn status(sys: &mut dyn System, account: &Account, running_cli: Option<&Path>) -> StatusReport {
    let path = account.unit_path();
    let file = std::fs::read_to_string(&path).ok();
    let mut problems = Vec::new();
    let mut warnings = Vec::new();
    let mut notes = Vec::new();
    let (props, manager) = match show(sys) {
        Ok(props) => (props, true),
        Err(err) => {
            problems.push(format!("{:#}", no_user_manager(err)));
            (Props::default(), false)
        }
    };
    let unit_installed = file.is_some() || props.loaded();
    let generated = file
        .as_deref()
        .is_some_and(|text| text.starts_with(unit::GENERATED_MARK));
    let unit_binary = file.as_deref().and_then(unit::exec_start_binary);
    // What systemd runs; the file's own line only when systemd is unreachable.
    let effective_binary = props.exec_binary().or_else(|| {
        unit_binary
            .as_deref()
            .filter(|_| !manager)
            .and_then(|own| unit::expand_binary(own, account))
    });
    let mut binary_executable = false;
    let mut binary_version = None;
    if !unit_installed {
        problems.push(format!(
            "`{}` is not installed; run `wssp host service install`",
            path.display()
        ));
    } else {
        if let Some(problem) = props.load_problem() {
            problems.push(problem);
        } else if manager && !props.loaded() {
            problems.push(format!(
                "systemd does not see `{}` (LoadState `{}`): is it in the user manager's unit \
                 path? Run `systemctl --user daemon-reload`, or `wssp host service install`",
                path.display(),
                props.get("LoadState")
            ));
        } else if manager && props.exec_binary().is_none() {
            problems.push(format!(
                "systemd reports no ExecStart for the unit; check the drop-ins under `{}`",
                account.drop_in_dir().display()
            ));
        }
        if file.is_none() {
            warnings.push(format!(
                "the unit is loaded from `{}`, not `{}`",
                props.get("FragmentPath"),
                path.display()
            ));
        }
        match (&file, &unit_binary) {
            (Some(_), _) if !generated => warnings.push(
                "the unit is a hand-made copy: `wssp host service install` replaces it with the \
                 current unit"
                    .into(),
            ),
            (Some(text), Some(binary))
                if unit::without_environment(text)
                    != unit::without_environment(&unit::installed(binary, &[])) =>
            {
                warnings.push(
                    "the unit differs from what this wssp installs; re-run \
                     `wssp host service install`"
                        .into(),
                )
            }
            _ => {}
        }
        if let (Some(effective), Some(own)) = (&effective_binary, &unit_binary) {
            report_override(&props, effective, own, account, &mut warnings, &mut notes);
        }
        if let Some(binary) = &effective_binary {
            match check_executable(Path::new(binary)) {
                Ok(()) => binary_executable = true,
                Err(err) => problems.push(format!(
                    "the service binary is unusable: {err:#}; put it back or run \
                     `wssp host service install` from the binary you want"
                )),
            }
            if binary_executable {
                match sys.version_of(Path::new(binary)) {
                    Ok(out) if out.success => {
                        let version = out.stdout.trim().to_string();
                        if version != cli_version() {
                            problems.push(format!(
                                "the service binary reports `{version}`, this CLI is `{}`; run \
                                 `wssp host service install` from the binary the service should run",
                                cli_version()
                            ));
                        }
                        binary_version = Some(version);
                    }
                    Ok(out) => problems.push(format!(
                        "`{binary} --version` failed: {}",
                        out.stderr_line()
                    )),
                    Err(err) => problems.push(format!("`{binary} --version`: {err:#}")),
                }
            }
            if let Some(cli) = running_cli.and_then(Path::to_str)
                && cli != binary
            {
                warnings.push(format!("the service runs `{binary}`, this CLI is `{cli}`"));
            }
        }
        if props.condition_failed() {
            problems.push(condition_message(
                effective_binary.as_deref().unwrap_or("?"),
            ));
        } else if manager && !props.running() {
            problems.push(format!(
                "the service is {} ({}){}; check `journalctl --user -u wssp-host`",
                props.get("ActiveState"),
                props.get("SubState"),
                props
                    .last_exit()
                    .map(|exit| format!(", last {exit}"))
                    .unwrap_or_default()
            ));
        }
        if manager && props.get("UnitFileState") != "enabled" {
            problems.push(format!(
                "the service is `{}`, not enabled: it will not start at boot; run \
                 `wssp host service install`",
                props.get("UnitFileState")
            ));
        }
    }
    let linger = read_linger(sys, account);
    match linger {
        Linger::On => {}
        Linger::Off => problems.push(format!(
            "lingering is off: the daemon stops when you log out; run `loginctl enable-linger` \
             or, as root, `{}`",
            linger_command(account)
        )),
        Linger::Unknown => warnings.push("cannot read lingering from `loginctl`".into()),
    }
    StatusReport {
        healthy: problems.is_empty(),
        unit_path: path.display().to_string(),
        unit_installed,
        generated,
        unit_binary,
        effective_binary,
        drop_ins: props.drop_ins(),
        binary_executable,
        binary_version,
        cli_version: cli_version(),
        active_state: props.get("ActiveState").to_string(),
        sub_state: props.get("SubState").to_string(),
        enabled: props.get("UnitFileState").to_string(),
        main_pid: props.main_pid(),
        restarts: props.number("NRestarts"),
        last_exit: props.last_exit(),
        linger,
        problems,
        warnings,
        notes,
    }
}

pub fn run_status(
    sys: &mut dyn System,
    account: &Account,
    running_cli: Option<&Path>,
    json: bool,
) -> Result<()> {
    let report = status(sys, account, running_cli);
    if json {
        output::json(&report)?;
    } else {
        let or_dash = |value: &Option<String>| value.clone().unwrap_or_else(|| "-".into());
        output::line(format!(
            "unit:      {} ({})",
            report.unit_path,
            match (report.unit_installed, report.generated) {
                (false, _) => "not installed",
                (true, true) => "installed by wssp",
                (true, false) => "hand-made",
            }
        ))?;
        output::line(format!("binary:    {}", or_dash(&report.effective_binary)))?;
        output::line(format!(
            "version:   {} (this CLI: {})",
            or_dash(&report.binary_version),
            report.cli_version
        ))?;
        output::line(format!(
            "service:   {} ({}), {}, pid {}, {} restarts",
            report.active_state,
            report.sub_state,
            if report.enabled.is_empty() {
                "-"
            } else {
                &report.enabled
            },
            report.main_pid,
            report.restarts
        ))?;
        output::line(format!("last exit: {}", or_dash(&report.last_exit)))?;
        output::line(format!(
            "linger:    {}",
            match report.linger {
                Linger::On => "on",
                Linger::Off => "off",
                Linger::Unknown => "unknown",
            }
        ))?;
        if !report.drop_ins.is_empty() {
            output::line(format!("drop-ins:  {}", report.drop_ins.join(", ")))?;
        }
        for note in &report.notes {
            output::line(format!("info: {note}"))?;
        }
        for warning in &report.warnings {
            output::line(format!("warning: {warning}"))?;
        }
        for problem in &report.problems {
            output::line(format!("problem: {problem}"))?;
        }
        if report.healthy {
            output::line("healthy")?;
        }
    }
    if !report.healthy {
        bail!("the wssp-host service is unhealthy");
    }
    Ok(())
}

#[derive(Debug, Default)]
pub struct UninstallReport {
    pub removed: Vec<PathBuf>,
    pub kept_drop_ins: Vec<PathBuf>,
    pub stopped: bool,
    pub disabled: bool,
}

fn drop_in_files(account: &Account) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(account.drop_in_dir())
        .map(|dir| {
            dir.filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files
}

/// Stop (confirmed), then disable, and only then remove the unit and any
/// leftover staging file. `force` removes them even when the stop or
/// disable failed or the user manager cannot be reached; every failure is
/// reported. Drop-ins stay.
pub fn uninstall(
    sys: &mut dyn System,
    account: &Account,
    force: bool,
    say: &mut dyn FnMut(String),
) -> Result<UninstallReport> {
    let path = account.unit_path();
    let mut report = UninstallReport {
        kept_drop_ins: drop_in_files(account),
        ..UninstallReport::default()
    };
    // A failure is fatal unless forced; forced, it is reported and skipped.
    let tolerate = |err: anyhow::Error, say: &mut dyn FnMut(String)| -> Result<()> {
        if force {
            say(format!("warning: {err:#}; continuing because of --force"));
            Ok(())
        } else {
            Err(err)
        }
    };
    let before = match show(sys) {
        Ok(props) => Some(props),
        Err(err) => {
            tolerate(no_user_manager(err), say)?;
            None
        }
    };
    // Drop-ins systemd loads from elsewhere (`--runtime`, other unit paths)
    // stay too; report them with the local ones.
    if let Some(props) = &before {
        report
            .kept_drop_ins
            .extend(props.drop_ins().into_iter().map(PathBuf::from));
        report.kept_drop_ins.sort();
        report.kept_drop_ins.dedup();
    }
    // Anything systemd still runs or knows under this name is stopped first,
    // also when the unit file is already gone.
    let present = before.as_ref().is_some_and(|props| {
        path.exists()
            || props.loaded()
            || props.main_pid() != 0
            || !matches!(props.get("ActiveState"), "" | "inactive")
            || !props.get("UnitFileState").is_empty()
    });
    if present {
        let stopped = systemctl_ok(sys, &["stop", UNIT]).and_then(|()| {
            let state = show(sys)?.get("ActiveState").to_string();
            if matches!(state.as_str(), "inactive" | "failed" | "") {
                Ok(())
            } else {
                bail!("`{UNIT}` is still `{state}`")
            }
        });
        match stopped {
            Ok(()) => report.stopped = true,
            Err(err) => tolerate(
                err.context(
                    "the service was not confirmed stopped; nothing was removed or disabled. Stop \
                     it with `systemctl --user stop wssp-host` and re-run, or pass `--force`",
                ),
                say,
            )?,
        }
        match systemctl_ok(sys, &["disable", UNIT]) {
            Ok(()) => report.disabled = true,
            Err(err) => tolerate(
                err.context("nothing was removed (pass `--force` to remove the unit anyway)"),
                say,
            )?,
        }
    }
    let mut files = vec![path];
    files.extend(staging_files(account));
    for file in files {
        match std::fs::remove_file(&file) {
            Ok(()) => report.removed.push(file),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err).with_context(|| format!("removing `{}`", file.display())),
        }
    }
    if before.is_some() {
        if !report.removed.is_empty()
            && let Err(err) = systemctl_ok(sys, &["daemon-reload"])
        {
            tolerate(err, say)?;
        }
        let _ = sys.systemctl(&["reset-failed", UNIT]);
    }
    Ok(report)
}

pub fn run_uninstall(sys: &mut dyn System, account: &Account, force: bool) -> Result<()> {
    let mut say = |line: String| {
        let _ = output::diagnostic(line);
    };
    let report = uninstall(sys, account, force, &mut say)?;
    if report.removed.is_empty() {
        output::line("no wssp-host unit was installed; nothing removed")?;
    } else {
        output::line(format!(
            "stopped: {}, disabled: {}",
            if report.stopped { "yes" } else { "no (forced)" },
            if report.disabled {
                "yes"
            } else {
                "no (forced)"
            }
        ))?;
        for file in &report.removed {
            output::line(format!("removed `{}`", file.display()))?;
        }
    }
    if !report.kept_drop_ins.is_empty() {
        output::line(format!(
            "kept your drop-ins (remove them by hand if unwanted): {}",
            report
                .kept_drop_ins
                .iter()
                .map(|p| format!("`{}`", p.display()))
                .collect::<Vec<_>>()
                .join(", ")
        ))?;
    }
    output::line(
        "lingering is unchanged; turn it off with `loginctl disable-linger` if nothing else needs it",
    )
}
