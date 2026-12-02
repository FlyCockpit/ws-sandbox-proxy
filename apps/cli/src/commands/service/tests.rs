use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Result;

use super::ops::{self, InstallOutcome, Linger, Props};
use super::{Account, Output, System, unit};

/// A user manager and logind in memory. Commands change its state the way
/// systemd would; every call is recorded.
struct Fake {
    calls: Vec<String>,
    unit_path: PathBuf,
    linger: bool,
    linger_enable_works: bool,
    active: String,
    sub: String,
    pid: u32,
    enabled: bool,
    loaded: bool,
    condition_fails: bool,
    reload_fails: bool,
    /// The daemon exits right after each start (unenrolled, crash).
    crashes: bool,
    stop_fails: bool,
    /// A drop-in's ExecStart binary.
    drop_in_binary: Option<String>,
    /// Whether the main process started after the binary was last written.
    runs_current: bool,
    /// No usable start timestamp.
    old_systemd: bool,
    version: String,
    /// Whether the unit file existed when `disable` ran.
    unit_present_at_disable: Option<bool>,
    /// A user manager is reachable.
    manager: bool,
    /// A drop-in broke the unit (`LoadState=bad-setting`).
    bad_setting: bool,
    /// systemd reports no ExecStart.
    no_exec_start: bool,
    /// The manager does not see the unit file (LoadState=not-found).
    hide_unit: bool,
    /// After a reload, the old daemon keeps running for this many `show`s.
    drain_polls: u32,
    draining: u32,
    /// Virtual monotonic clock and the time each systemd call costs.
    clock: Duration,
    query_cost: Duration,
    calls_seen: usize,
}

impl Fake {
    fn new(unit_path: PathBuf) -> Self {
        Self {
            calls: Vec::new(),
            unit_path,
            linger: true,
            linger_enable_works: true,
            active: "inactive".into(),
            sub: "dead".into(),
            pid: 0,
            enabled: false,
            loaded: false,
            condition_fails: false,
            reload_fails: false,
            crashes: false,
            stop_fails: false,
            drop_in_binary: None,
            runs_current: true,
            old_systemd: false,
            version: ops::cli_version(),
            unit_present_at_disable: None,
            manager: true,
            bad_setting: false,
            no_exec_start: false,
            hide_unit: false,
            drain_polls: 0,
            draining: 0,
            clock: Duration::ZERO,
            query_cost: Duration::ZERO,
            calls_seen: 0,
        }
    }

    fn start(&mut self) {
        if self.condition_fails {
            self.active = "inactive".into();
            self.sub = "dead".into();
            self.pid = 0;
            return;
        }
        self.active = if self.crashes { "activating" } else { "active" }.into();
        self.sub = if self.crashes {
            "auto-restart"
        } else {
            "running"
        }
        .into();
        self.pid = if self.crashes { 0 } else { self.pid + 100 };
        self.runs_current = true;
    }

    fn systemctl_calls(&self) -> Vec<&str> {
        self.calls
            .iter()
            .filter_map(|c| c.strip_prefix("systemctl "))
            .filter(|c| !c.starts_with("show "))
            .collect()
    }

    fn props(&self) -> String {
        let file = std::fs::read_to_string(&self.unit_path).ok();
        let loaded = (self.loaded || file.is_some()) && !self.hide_unit;
        let binary = self.drop_in_binary.clone().or_else(|| {
            let home = self.unit_path.ancestors().nth(4).unwrap();
            file.as_deref()
                .and_then(unit::exec_start_binary)
                .map(|binary| binary.replace("%h", home.to_str().unwrap()))
        });
        let mut text = format!(
            "LoadState={}\nActiveState={}\nSubState={}\nUnitFileState={}\nMainPID={}\nNRestarts=0\n",
            if !loaded {
                "not-found"
            } else if self.bad_setting {
                "bad-setting"
            } else {
                "loaded"
            },
            self.active,
            self.sub,
            if self.enabled { "enabled" } else { "disabled" },
            self.pid,
        );
        text.push_str(&format!(
            "ConditionResult={}\n",
            if self.condition_fails { "no" } else { "yes" }
        ));
        if self.crashes {
            text.push_str("Result=exit-code\nExecMainCode=1\nExecMainStatus=6\n");
        }
        // After the binary's ctime unless it was replaced since the start.
        text.push_str(match (self.old_systemd, self.runs_current) {
            (true, _) => "ExecMainStartTimestamp=n/a\n",
            (false, true) => "ExecMainStartTimestamp=Fri 2100-01-01 00:00:00 UTC\n",
            (false, false) => "ExecMainStartTimestamp=Thu 1970-01-01 00:00:01 UTC\n",
        });
        if self.bad_setting {
            text.push_str("LoadError=org.freedesktop.systemd1.BadUnitSetting \"Unit has a bad unit file setting.\"\n");
        }
        if let Some(binary) = binary.filter(|_| !self.no_exec_start) {
            text.push_str(&format!(
                "ExecStart={{ path={binary} ; argv[]={binary} host run --runtime incus ; ignore_errors=no }}\n"
            ));
        }
        if self.drop_in_binary.is_some() {
            text.push_str("DropInPaths=/home/u/.config/systemd/user/wssp-host.service.d/w2.conf");
            for entry in std::fs::read_dir(self.unit_path.with_extension("service.d"))
                .into_iter()
                .flatten()
            {
                text.push_str(&format!(" {}", entry.unwrap().path().display()));
            }
            text.push('\n');
        }
        text
    }
}

fn ok(stdout: impl Into<String>) -> Result<Output> {
    Ok(Output {
        success: true,
        stdout: stdout.into(),
        stderr: String::new(),
    })
}

fn fail(stderr: &str) -> Result<Output> {
    Ok(Output {
        success: false,
        stdout: String::new(),
        stderr: stderr.into(),
    })
}

impl System for Fake {
    fn systemctl(&mut self, args: &[&str]) -> Result<Output> {
        self.calls.push(format!("systemctl {}", args.join(" ")));
        match args {
            _ if !self.manager => fail("Failed to connect to user scope bus"),
            ["show", ..] => {
                if self.draining > 0 {
                    self.draining -= 1;
                    if self.draining == 0 {
                        self.start();
                    }
                }
                ok(self.props())
            }
            ["daemon-reload"] | ["reset-failed", _] => ok(""),
            ["enable", _] => {
                self.enabled = true;
                ok("")
            }
            ["start", _] | ["restart", _] => {
                self.start();
                ok("")
            }
            ["reload", _] if self.reload_fails => fail("Job for wssp-host.service failed"),
            ["reload", _] => {
                if self.drain_polls > 0 {
                    self.draining = self.drain_polls;
                } else {
                    self.start();
                }
                ok("")
            }
            ["stop", _] => {
                self.unit_present_at_disable = Some(self.unit_path.exists());
                if self.stop_fails {
                    return fail("Job for wssp-host.service canceled");
                }
                self.active = "inactive".into();
                self.sub = "dead".into();
                self.pid = 0;
                ok("")
            }
            ["disable", _] => {
                self.enabled = false;
                ok("")
            }
            other => panic!("unexpected systemctl {other:?}"),
        }
    }

    fn loginctl(&mut self, args: &[&str]) -> Result<Output> {
        self.calls.push(format!("loginctl {}", args.join(" ")));
        match args {
            ["show-user", _, "-p", "Linger"] if self.linger => ok("Linger=yes\n"),
            ["show-user", ..] => {
                fail("Failed to get user: User ID 1000 is not logged in or lingering")
            }
            ["--no-ask-password", "enable-linger", _] if self.linger_enable_works => {
                self.linger = true;
                ok("")
            }
            ["--no-ask-password", "enable-linger", _] => fail("Access denied"),
            other => panic!("unexpected loginctl {other:?}"),
        }
    }

    fn version_of(&mut self, _binary: &Path) -> Result<Output> {
        ok(format!("{}\n", self.version))
    }

    fn sleep(&mut self, duration: Duration) {
        self.clock += duration;
    }

    fn now(&mut self) -> Duration {
        // Every systemd query costs time as well.
        let new_calls = self.calls.len() - self.calls_seen;
        self.clock += self.query_cost * u32::try_from(new_calls).unwrap_or(u32::MAX);
        self.calls_seen = self.calls.len();
        self.clock
    }
}

const DRAIN: Duration = Duration::from_secs(660);

struct Setup {
    _dir: tempfile::TempDir,
    account: Account,
    binary: PathBuf,
}

fn setup() -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().canonicalize().unwrap();
    let bin = home.join("bin");
    std::fs::create_dir(&bin).unwrap();
    let binary = bin.join("wssp");
    std::fs::write(&binary, b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
    Setup {
        account: Account {
            uid: 1000,
            name: "alice".into(),
            home: Some(home.clone()),
            unit_dir: home.join("config/systemd/user"),
        },
        binary,
        _dir: dir,
    }
}

/// Install without the `/tmp` refusal: test binaries live in a temp dir,
/// so the plan writes the unit directly through `ops::install`, which only
/// rejects characters systemd would need escaped.
fn install(
    fake: &mut Fake,
    s: &Setup,
    restart: bool,
) -> Result<(ops::InstallSummary, Vec<String>)> {
    let mut said = Vec::new();
    let summary = ops::install(
        fake,
        &s.account,
        &s.binary,
        &[],
        restart,
        DRAIN,
        &mut |line| said.push(line),
    )?;
    Ok((summary, said))
}

#[test]
fn the_example_unit_is_the_generated_copy() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/wssp-host.service");
    let expected = unit::example();
    if std::env::var_os("WSSP_BLESS_EXAMPLES").is_some() {
        std::fs::write(&path, &expected).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        expected,
        "examples/wssp-host.service drifted from service/unit.rs; regenerate it with \
         `WSSP_BLESS_EXAMPLES=1 cargo test -p wssp the_example_unit_is_the_generated_copy`"
    );
}

#[test]
fn the_installed_unit_runs_the_resolved_binary_and_keeps_the_restart_semantics() {
    let text = unit::installed("/home/alice/.local/bin/wssp", &[]);
    assert!(text.starts_with(unit::GENERATED_MARK));
    for line in [
        "ExecStart=/home/alice/.local/bin/wssp host run --runtime incus",
        "ExecReload=/home/alice/.local/bin/wssp host daemon quiesce",
        "ConditionFileIsExecutable=/home/alice/.local/bin/wssp",
        "ExecCondition=test -x /home/alice/.local/bin/wssp",
        "StartLimitIntervalSec=0",
        "Restart=always",
        "RestartSec=2s",
        "TimeoutStopSec=75s",
        "KillMode=mixed",
        "LimitCORE=0",
        "WantedBy=default.target",
    ] {
        assert!(text.lines().any(|l| l == line), "unit lacks `{line}`");
    }
    // The user manager has no network-online.target.
    assert!(
        !text
            .lines()
            .any(|l| l.starts_with("After=") || l.starts_with("Wants="))
    );
    assert!(!text.contains("%h"));
    assert_eq!(
        unit::exec_start_binary(&text).as_deref(),
        Some("/home/alice/.local/bin/wssp")
    );
    assert_eq!(
        unit::exec_start_binary(&unit::example()).as_deref(),
        Some(unit::EXAMPLE_BINARY)
    );
}

#[test]
fn exec_start_paths_outside_permanent_plain_locations_are_refused() {
    assert_eq!(
        unit::check_unit_path(Path::new("/home/alice/.local/bin/wssp")).unwrap(),
        "/home/alice/.local/bin/wssp"
    );
    assert!(unit::check_unit_path(Path::new("/opt/wssp-1.0/bin/wssp")).is_ok());
    for (path, why) in [
        ("/tmp/wssp", "does not survive"),
        ("/tmp/x/wssp", "does not survive"),
        ("/var/tmp/wssp", "does not survive"),
        ("/dev/shm/wssp", "does not survive"),
        ("/run/user/1000/wssp", "does not survive"),
        ("bin/wssp", "not an absolute path"),
        ("/home/alice/my bin/wssp", "quote or escape"),
        ("/home/alice/100%/wssp", "quote or escape"),
        ("/home/alice/a\"b/wssp", "quote or escape"),
        ("/home/alice/a;b/wssp", "quote or escape"),
    ] {
        let err = unit::check_unit_path(Path::new(path)).unwrap_err();
        assert!(format!("{err}").contains(why), "{path}: {err}");
    }
    // `/tmpfoo` is not under `/tmp`.
    assert!(unit::check_unit_path(Path::new("/tmpfoo/wssp")).is_ok());
}

#[test]
fn a_binary_that_cannot_be_executed_is_refused() {
    let s = setup();
    assert!(ops::check_executable(&s.binary).is_ok());
    std::fs::set_permissions(&s.binary, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = ops::check_executable(&s.binary).unwrap_err();
    assert!(format!("{err}").contains("not executable"), "{err}");
    std::fs::set_permissions(&s.binary, std::fs::Permissions::from_mode(0o757)).unwrap();
    let err = ops::check_not_replaceable(&s.binary, u32::MAX, None).unwrap_err();
    assert!(
        format!("{err}").contains("world-writable") || format!("{err}").contains("owned by"),
        "{err}"
    );
    assert!(ops::check_executable(&s.binary.with_file_name("missing")).is_err());
    assert!(ops::check_executable(s.binary.parent().unwrap()).is_err());
    // The resolver applies the volatile-directory refusal to the real path.
    let err = super::resolve_binary(Path::new("/tmp"), 0, None).unwrap_err();
    assert!(format!("{err}").contains("does not survive"), "{err}");
}

#[test]
fn a_first_install_writes_the_unit_enables_lingering_and_starts_the_service() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    fake.linger = false;
    let (summary, said) = install(&mut fake, &s, false).unwrap();
    assert_eq!(summary.outcome, InstallOutcome::Started);
    assert!(summary.unit_changed);
    assert_eq!(summary.linger, Linger::On);
    assert!(
        said.iter().any(|l| l.contains("enabled lingering")),
        "{said:?}"
    );
    let text = std::fs::read_to_string(s.account.unit_path()).unwrap();
    assert_eq!(text, unit::installed(s.binary.to_str().unwrap(), &[]));
    assert_eq!(
        std::fs::metadata(s.account.unit_path()).unwrap().mode() & 0o777,
        0o644
    );
    assert!(!s.account.unit_path().with_extension("new").exists());
    assert!(
        fake.calls
            .contains(&"loginctl --no-ask-password enable-linger 1000".to_string())
    );
    assert_eq!(
        fake.systemctl_calls(),
        [
            "daemon-reload",
            "enable wssp-host.service",
            "start wssp-host.service"
        ]
    );
}

#[test]
fn a_reinstall_with_nothing_changed_touches_nothing() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    install(&mut fake, &s, false).unwrap();
    let ino = std::fs::metadata(s.account.unit_path()).unwrap().ino();
    fake.calls.clear();
    let (summary, _) = install(&mut fake, &s, false).unwrap();
    assert_eq!(summary.outcome, InstallOutcome::Unchanged);
    assert!(!summary.unit_changed && !summary.binary_changed);
    assert_eq!(std::fs::metadata(s.account.unit_path()).unwrap().ino(), ino);
    assert_eq!(
        fake.systemctl_calls(),
        ["daemon-reload", "enable wssp-host.service"]
    );
    assert!(!fake.calls.iter().any(|c| c.contains("enable-linger")));
}

#[test]
fn a_changed_binary_reloads_gracefully_or_restarts_on_request() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    install(&mut fake, &s, false).unwrap();
    let old_pid = fake.pid;

    // The running daemon's executable was replaced on disk.
    fake.runs_current = false;
    fake.calls.clear();
    let (summary, said) = install(&mut fake, &s, false).unwrap();
    assert_eq!(summary.outcome, InstallOutcome::Reloaded);
    assert!(summary.binary_changed && !summary.unit_changed);
    assert!(fake.systemctl_calls().contains(&"reload wssp-host.service"));
    assert_ne!(fake.pid, old_pid);
    assert!(
        said.iter()
            .any(|l| l.contains("restarted on the new binary")),
        "{said:?}"
    );

    fake.runs_current = false;
    fake.calls.clear();
    let (summary, _) = install(&mut fake, &s, true).unwrap();
    assert_eq!(summary.outcome, InstallOutcome::Restarted);
    assert!(
        fake.systemctl_calls()
            .contains(&"restart wssp-host.service")
    );
    assert!(!fake.systemctl_calls().contains(&"reload wssp-host.service"));

    // A failed reload falls back to a restart.
    fake.runs_current = false;
    fake.reload_fails = true;
    fake.calls.clear();
    let (summary, said) = install(&mut fake, &s, false).unwrap();
    assert_eq!(summary.outcome, InstallOutcome::Restarted);
    let calls = fake.systemctl_calls();
    let reload = calls
        .iter()
        .position(|c| *c == "reload wssp-host.service")
        .unwrap();
    let restart = calls
        .iter()
        .position(|c| *c == "restart wssp-host.service")
        .unwrap();
    assert!(reload < restart);
    assert!(
        said.iter().any(|l| l.contains("restarting instead")),
        "{said:?}"
    );
}

#[test]
fn a_moved_binary_rewrites_the_unit_and_reloads() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    install(&mut fake, &s, false).unwrap();
    let moved = s.binary.with_file_name("wssp-new");
    std::fs::copy(&s.binary, &moved).unwrap();
    let mut said = Vec::new();
    let summary = ops::install(&mut fake, &s.account, &moved, &[], false, DRAIN, &mut |l| {
        said.push(l)
    })
    .unwrap();
    assert!(summary.unit_changed);
    assert_eq!(summary.outcome, InstallOutcome::Reloaded);
    let text = std::fs::read_to_string(s.account.unit_path()).unwrap();
    assert_eq!(unit::exec_start_binary(&text).as_deref(), moved.to_str());
    assert!(text.contains(&format!("ConditionFileIsExecutable={}", moved.display())));
}

#[test]
fn a_missing_binary_stops_with_a_clear_condition_instead_of_spinning() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    fake.condition_fails = true;
    let err = install(&mut fake, &s, false).unwrap_err();
    let text = format!("{err:#}");
    assert!(text.contains("missing or not executable"), "{text}");
    assert!(text.contains("ConditionFileIsExecutable"), "{text}");

    let report = ops::status(&mut fake, &s.account, None);
    assert!(!report.healthy);
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.contains("skipped the start")),
        "{:?}",
        report.problems
    );
}

#[test]
fn a_daemon_that_keeps_exiting_fails_the_install_with_its_exit() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    fake.crashes = true;
    let err = install(&mut fake, &s, false).unwrap_err();
    let text = format!("{err:#}");
    assert!(text.contains("does not stay up"), "{text}");
    assert!(text.contains("exited with status 6"), "{text}");
    // The unit is still installed and enabled for systemd to retry.
    assert!(s.account.unit_path().exists());
    assert!(fake.enabled);
}

#[test]
fn lingering_that_cannot_be_enabled_prints_the_root_command() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    fake.linger = false;
    fake.linger_enable_works = false;
    let (summary, said) = install(&mut fake, &s, false).unwrap();
    assert_eq!(summary.linger, Linger::Off);
    assert!(
        said.iter()
            .any(|l| l.contains("sudo loginctl enable-linger alice") && l.contains("Access denied")),
        "{said:?}"
    );
    let report = ops::status(&mut fake, &s.account, None);
    assert_eq!(report.linger, Linger::Off);
    assert!(!report.healthy);
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.contains("lingering is off"))
    );
}

#[test]
fn drop_ins_are_left_alone_and_a_different_execstart_binary_is_reported() {
    let s = setup();
    let drop_in = s.account.drop_in_dir().join("w2.conf");
    std::fs::create_dir_all(drop_in.parent().unwrap()).unwrap();
    let body = "[Service]\nExecStart=\nExecStart=/opt/other/wssp host run --runtime incus --max-concurrent-commands 128\n";
    std::fs::write(&drop_in, body).unwrap();
    let mut fake = Fake::new(s.account.unit_path());
    fake.drop_in_binary = Some("/opt/other/wssp".into());
    let (summary, said) = install(&mut fake, &s, false).unwrap();
    assert_eq!(summary.overridden_by.as_deref(), Some("/opt/other/wssp"));
    assert!(said.iter().any(|l| l.contains("drop-in")), "{said:?}");
    assert_eq!(std::fs::read_to_string(&drop_in).unwrap(), body);

    let report = ops::status(&mut fake, &s.account, None);
    assert_eq!(report.effective_binary.as_deref(), Some("/opt/other/wssp"));
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("drop-in overrides ExecStart")),
        "{:?}",
        report.warnings
    );

    // The same binary with extra flags is no override: info only.
    fake.drop_in_binary = Some(s.binary.to_str().unwrap().into());
    let report = ops::status(&mut fake, &s.account, Some(&s.binary));
    assert!(report.healthy, "{:?}", report.problems);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);

    let removed = ops::uninstall(&mut fake, &s.account, false, &mut |_| {}).unwrap();
    // The local drop-in and the one systemd reports (elsewhere) are both listed.
    assert!(
        removed.kept_drop_ins.contains(&drop_in),
        "{:?}",
        removed.kept_drop_ins
    );
    assert!(
        removed.kept_drop_ins.contains(&PathBuf::from(
            "/home/u/.config/systemd/user/wssp-host.service.d/w2.conf"
        )),
        "{:?}",
        removed.kept_drop_ins
    );
    assert_eq!(std::fs::read_to_string(&drop_in).unwrap(), body);
}

/// A hand-made `%h` unit, running, with its binary in place.
fn hand_made(s: &Setup) -> (Fake, PathBuf) {
    let binary = s.account.home.as_ref().unwrap().join(".local/bin/wssp");
    std::fs::create_dir_all(binary.parent().unwrap()).unwrap();
    std::fs::copy(&s.binary, &binary).unwrap();
    std::fs::create_dir_all(&s.account.unit_dir).unwrap();
    std::fs::write(s.account.unit_path(), unit::example()).unwrap();
    let mut fake = Fake::new(s.account.unit_path());
    fake.enabled = true;
    fake.start();
    (fake, binary)
}

fn write_drop_in(s: &Setup, body: &str) -> PathBuf {
    let path = s.account.drop_in_dir().join("w2.conf");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, body).unwrap();
    path
}

/// The warnings besides the hand-made one.
fn other_warnings(report: &ops::StatusReport) -> Vec<&String> {
    report
        .warnings
        .iter()
        .filter(|w| !w.contains("hand-made"))
        .collect()
}

#[test]
fn a_specifier_unit_without_a_drop_in_is_no_override() {
    let s = setup();
    let (mut fake, binary) = hand_made(&s);
    let report = ops::status(&mut fake, &s.account, Some(&binary));
    assert!(report.healthy, "{:?}", report.problems);
    assert!(other_warnings(&report).is_empty(), "{:?}", report.warnings);
    assert!(report.notes.is_empty(), "{:?}", report.notes);
    assert_eq!(report.unit_binary.as_deref(), Some(unit::EXAMPLE_BINARY));
    assert_eq!(report.effective_binary.as_deref(), binary.to_str());

    // Without a user manager the unit's own line is checked, expanded too.
    fake.manager = false;
    let report = ops::status(&mut fake, &s.account, Some(&binary));
    assert!(report.binary_executable, "{:?}", report.problems);
    assert_eq!(report.effective_binary.as_deref(), binary.to_str());
}

#[test]
fn a_drop_in_with_the_same_binary_is_info_and_is_named() {
    let s = setup();
    let (mut fake, binary) = hand_made(&s);
    let drop_in = write_drop_in(
        &s,
        "[Service]\nExecStart=\nExecStart=%h/.local/bin/wssp host run --runtime incus --max-concurrent-commands 128\n",
    );
    fake.drop_in_binary = binary.to_str().map(str::to_string);
    let report = ops::status(&mut fake, &s.account, Some(&binary));
    assert!(report.healthy, "{:?}", report.problems);
    assert!(other_warnings(&report).is_empty(), "{:?}", report.warnings);
    let [note] = report.notes.as_slice() else {
        panic!("{:?}", report.notes)
    };
    assert!(
        note.contains("same binary") && note.contains(drop_in.to_str().unwrap()),
        "{note}"
    );

    // A drop-in that leaves ExecStart alone is not mentioned as setting it.
    write_drop_in(&s, "[Service]\n# ExecStart=/x\nNice=5\n");
    let report = ops::status(&mut fake, &s.account, Some(&binary));
    assert!(report.notes.is_empty(), "{:?}", report.notes);
    assert!(other_warnings(&report).is_empty(), "{:?}", report.warnings);
}

#[test]
fn a_drop_in_with_another_binary_is_a_warning_and_is_named() {
    let s = setup();
    let (mut fake, _) = hand_made(&s);
    let drop_in = write_drop_in(
        &s,
        "[Service]\nExecStart=\nExecStart = /opt/other/wssp host run\n",
    );
    fake.drop_in_binary = Some("/opt/other/wssp".into());
    let report = ops::status(&mut fake, &s.account, None);
    let [warning] = other_warnings(&report)[..] else {
        panic!("{:?}", report.warnings)
    };
    assert!(
        warning.contains("drop-in overrides ExecStart")
            && warning.contains("/opt/other/wssp")
            && warning.contains(drop_in.to_str().unwrap()),
        "{warning}"
    );
    assert!(report.notes.is_empty(), "{:?}", report.notes);

    // No drop-in sets ExecStart: the manager runs an older unit text.
    std::fs::remove_file(&drop_in).unwrap();
    let report = ops::status(&mut fake, &s.account, None);
    let [warning] = other_warnings(&report)[..] else {
        panic!("{:?}", report.warnings)
    };
    assert!(
        warning.contains("daemon-reload") && !warning.contains("drop-in overrides"),
        "{warning}"
    );
}

#[test]
fn a_literal_absolute_unit_compares_paths() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    install(&mut fake, &s, false).unwrap();
    let report = ops::status(&mut fake, &s.account, Some(&s.binary));
    assert!(report.warnings.is_empty() && report.notes.is_empty());

    let drop_in = write_drop_in(&s, "[Service]\nExecStart=\nExecStart=…\n");
    fake.drop_in_binary = s.binary.to_str().map(str::to_string);
    let report = ops::status(&mut fake, &s.account, Some(&s.binary));
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert!(report.notes[0].contains(drop_in.to_str().unwrap()));

    fake.drop_in_binary = Some("/opt/other/wssp".into());
    let report = ops::status(&mut fake, &s.account, None);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("drop-in overrides ExecStart")),
        "{:?}",
        report.warnings
    );
}

#[test]
fn unit_binaries_expand_the_specifiers_systemd_would() {
    let account = Account {
        uid: 1000,
        name: "alice".into(),
        home: Some("/srv/homes/alice".into()),
        unit_dir: "/unused".into(),
    };
    let expand = |text: &str| unit::expand_binary(text, &account);
    assert_eq!(
        expand("%h/.local/bin/wssp").as_deref(),
        Some("/srv/homes/alice/.local/bin/wssp")
    );
    assert_eq!(
        expand("/opt/%u/%U/a%%h").as_deref(),
        Some("/opt/alice/1000/a%h")
    );
    assert_eq!(expand("/opt/wssp").as_deref(), Some("/opt/wssp"));
    for unknown in ["%t/wssp", "/opt/wssp%", "wssp", "\"/opt\"/wssp"] {
        assert_eq!(expand(unknown), None, "{unknown}");
    }
    let homeless = Account {
        home: None,
        ..account.clone()
    };
    assert_eq!(unit::expand_binary("%h/wssp", &homeless), None);
}

#[test]
fn exec_start_is_read_from_the_service_section_and_unquoted() {
    let binary = |line: &str| {
        unit::exec_start_binary(&format!("[Unit]\nExecStart=/no\n[Service]\n{line}\n"))
    };
    for line in [
        "ExecStart=\"%h/bin/wssp\" host run",
        "ExecStart = '%h/bin/wssp' host run",
        "ExecStart=-%h/bin/wssp host run",
        "ExecStart=-\"%h/bin/wssp\"",
    ] {
        assert_eq!(binary(line).as_deref(), Some("%h/bin/wssp"), "{line}");
    }
    assert_eq!(binary("Nice=5"), None);
    assert!(!unit::sets_exec_start(
        "[X-Example]\nExecStart=/opt/other/wssp\n[Service]\nNice=5\n"
    ));
    assert!(unit::sets_exec_start("[Service]\nExecStart=\n"));
}

#[test]
fn a_quoted_unit_binary_still_shows_a_real_override() {
    let s = setup();
    let (mut fake, _) = hand_made(&s);
    std::fs::write(
        s.account.unit_path(),
        "[Service]\nExecStart=\"%h/.local/bin/wssp\" host run\n",
    )
    .unwrap();
    write_drop_in(
        &s,
        "[Service]\nExecStart=\nExecStart=/opt/other/wssp host run\n",
    );
    fake.drop_in_binary = Some("/opt/other/wssp".into());
    let report = ops::status(&mut fake, &s.account, None);
    assert!(
        other_warnings(&report)
            .iter()
            .any(|w| w.contains("drop-in overrides ExecStart")),
        "{:?}",
        report.warnings
    );
}

#[test]
fn a_unit_binary_that_cannot_be_expanded_is_info_not_a_warning() {
    let s = setup();
    let (mut fake, _) = hand_made(&s);
    std::fs::write(
        s.account.unit_path(),
        "[Service]\nExecStart=%t/wssp host run\n",
    )
    .unwrap();
    fake.drop_in_binary = s.binary.to_str().map(str::to_string);
    let report = ops::status(&mut fake, &s.account, None);
    assert!(other_warnings(&report).is_empty(), "{:?}", report.warnings);
    assert!(
        report.notes[0].contains("cannot be compared"),
        "{:?}",
        report.notes
    );
}

#[test]
fn the_account_home_comes_from_nss_then_home() {
    let entry = |_: u32| Some(("alice".to_string(), PathBuf::from("/srv/alice")));
    let same = |_: &str| Some(1000);
    let clash = |_: &str| Some(2000);
    let env = || Some(PathBuf::from("/home/env"));
    let home = |by_name: &dyn Fn(&str) -> Option<u32>, env| {
        super::account_home_with(1000, &entry, by_name, env)
    };
    assert_eq!(home(&same, env()), Some("/srv/alice".into()));
    assert_eq!(home(&clash, env()), Some("/home/env".into()));
    assert_eq!(home(&clash, Some("relative".into())), None);
    assert_eq!(
        super::account_home_with(1000, &|_| None, &same, env()),
        Some("/home/env".into())
    );
}

#[test]
fn status_reports_health_version_and_a_hand_made_unit() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    let report = ops::status(&mut fake, &s.account, None);
    assert!(!report.healthy && !report.unit_installed);
    assert!(report.problems[0].contains("not installed"));

    install(&mut fake, &s, false).unwrap();
    let report = ops::status(&mut fake, &s.account, Some(&s.binary));
    assert!(report.healthy, "{:?}", report.problems);
    assert!(report.generated && report.binary_executable);
    assert_eq!(
        report.binary_version.as_deref(),
        Some(ops::cli_version().as_str())
    );
    assert_eq!(report.enabled, "enabled");

    fake.version = "wssp 0.9.0".into();
    let report = ops::status(&mut fake, &s.account, None);
    assert!(
        report.problems.iter().any(|p| p.contains("wssp 0.9.0")),
        "{:?}",
        report.problems
    );
    fake.version = ops::cli_version();

    // The binary went away: no longer executable, and systemd skips starts.
    std::fs::remove_file(&s.binary).unwrap();
    let report = ops::status(&mut fake, &s.account, None);
    assert!(
        report.problems.iter().any(|p| p.contains("unusable")),
        "{:?}",
        report.problems
    );
    std::fs::write(&s.binary, b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&s.binary, std::fs::Permissions::from_mode(0o755)).unwrap();

    std::fs::write(s.account.unit_path(), unit::example()).unwrap();
    fake.drop_in_binary = Some(s.binary.to_str().unwrap().into());
    let report = ops::status(&mut fake, &s.account, None);
    assert!(!report.generated);
    assert!(
        report.warnings.iter().any(|w| w.contains("hand-made")),
        "{:?}",
        report.warnings
    );

    fake.active = "failed".into();
    fake.sub = "failed".into();
    fake.crashes = true;
    let report = ops::status(&mut fake, &s.account, None);
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.contains("failed (failed), last exited with status 6")),
        "{:?}",
        report.problems
    );
}

#[test]
fn uninstall_stops_and_disables_before_removing_the_unit() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    install(&mut fake, &s, false).unwrap();
    fake.calls.clear();
    let report = ops::uninstall(&mut fake, &s.account, false, &mut |_| {}).unwrap();
    assert_eq!(fake.unit_present_at_disable, Some(true));
    assert!(report.stopped && report.disabled);
    assert_eq!(report.removed, vec![s.account.unit_path()]);
    assert!(!s.account.unit_path().exists());
    assert_eq!(
        fake.systemctl_calls(),
        [
            "stop wssp-host.service",
            "disable wssp-host.service",
            "daemon-reload",
            "reset-failed wssp-host.service"
        ]
    );
    // Nothing left: a second uninstall is a no-op.
    let again = ops::uninstall(&mut fake, &s.account, false, &mut |_| {}).unwrap();
    assert!(again.removed.is_empty());
}

#[test]
fn uninstall_removes_nothing_when_the_stop_is_not_confirmed_unless_forced() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    install(&mut fake, &s, false).unwrap();
    fake.stop_fails = true;
    let err = ops::uninstall(&mut fake, &s.account, false, &mut |_| {}).unwrap_err();
    assert!(format!("{err}").contains("nothing was removed"), "{err}");
    assert!(s.account.unit_path().exists());

    let report = ops::uninstall(&mut fake, &s.account, true, &mut |_| {}).unwrap();
    assert!(!report.stopped);
    assert!(!s.account.unit_path().exists());
}

#[test]
fn show_output_is_parsed() {
    let props = Props::parse(
        "MainPID=0\nExecMainCode=2\nExecMainStatus=15\nResult=signal\n\
         ExecStart={ path=/a/wssp ; argv[]=/a/wssp host run ; ignore_errors=no }\n",
    );
    assert_eq!(props.exec_binary().as_deref(), Some("/a/wssp"));
    assert_eq!(
        props.last_exit().as_deref(),
        Some("killed by signal 15 (result: signal)")
    );
    assert!(!props.running());
    assert_eq!(Props::parse("ExecMainCode=0\n").last_exit(), None);
    assert_eq!(Props::parse("ExecStart=\n").exec_binary(), None);
}

#[test]
fn no_user_manager_without_lingering_names_the_root_command() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    fake.linger = false;
    fake.linger_enable_works = false;
    fake.manager = false;
    let err = install(&mut fake, &s, false).unwrap_err();
    let text = format!("{err:#}");
    assert!(text.contains("sudo loginctl enable-linger alice"), "{text}");
    assert!(
        text.contains("cannot reach your systemd user manager"),
        "{text}"
    );
    // Re-running is safe: the unit is in place, nothing was enabled.
    assert!(s.account.unit_path().exists());
    assert!(!fake.enabled);
}

#[test]
fn without_a_start_timestamp_install_reloads_rather_than_guess() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    install(&mut fake, &s, false).unwrap();
    fake.old_systemd = true;
    fake.runs_current = false;
    let (summary, said) = install(&mut fake, &s, false).unwrap();
    // Unknown counts as changed: a graceful reload, never a silent no-op.
    assert_eq!(summary.outcome, InstallOutcome::Reloaded);
    assert!(said.iter().any(|l| l.contains("cannot tell")), "{said:?}");
}

#[test]
fn an_automatic_restart_skipped_by_exec_condition_is_reported() {
    let props = Props::parse(
        "LoadState=loaded\nActiveState=inactive\nSubState=dead\nConditionResult=yes\n\
         Result=exec-condition\nExecMainCode=1\nExecMainStatus=1\n",
    );
    assert!(props.condition_failed());
    // A running unit's stale condition result is not a problem.
    assert!(!Props::parse("ActiveState=active\nConditionResult=no\n").condition_failed());
}

#[test]
fn systemd_timestamps_parse_as_utc_seconds() {
    assert_eq!(
        ops::parse_utc_timestamp("Thu 1970-01-01 00:00:01 UTC"),
        Some(1)
    );
    assert_eq!(
        ops::parse_utc_timestamp("Wed 2026-12-02 03:28:58 UTC"),
        Some(1_796_182_138)
    );
    assert_eq!(
        ops::parse_utc_timestamp("Sun 2024-02-29 12:00:00 UTC"),
        Some(1_709_208_000)
    );
    for bad in [
        "",
        "n/a",
        "Wed 2026-12-02 03:28:58 CET",
        "Wed 2026-13-02 03:28:58 UTC",
        "@1796182138",
    ] {
        assert_eq!(ops::parse_utc_timestamp(bad), None, "{bad}");
    }
}

#[test]
fn explicit_restart_restarts_even_when_nothing_changed() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    install(&mut fake, &s, false).unwrap();
    let pid = fake.pid;
    fake.calls.clear();
    let (summary, _) = install(&mut fake, &s, true).unwrap();
    assert_eq!(summary.outcome, InstallOutcome::Restarted);
    assert_ne!(fake.pid, pid);
}

#[test]
fn a_reload_whose_new_daemon_keeps_failing_fails_the_install() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    install(&mut fake, &s, false).unwrap();
    fake.runs_current = false;
    fake.crashes = true;
    let err = install(&mut fake, &s, false).unwrap_err();
    assert!(format!("{err:#}").contains("does not stay up"), "{err:#}");
}

#[test]
fn a_binary_others_can_replace_is_refused() {
    use std::os::unix::fs::MetadataExt as _;
    let s = setup();
    let me = std::fs::metadata(&s.binary).unwrap();
    let (uid, gid) = (me.uid(), me.gid());
    assert!(ops::check_not_replaceable(&s.binary, uid, Some(gid)).is_ok());
    let dir = s.binary.parent().unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let err = ops::check_not_replaceable(&s.binary, uid, Some(gid)).unwrap_err();
    assert!(format!("{err}").contains("world-writable"), "{err}");
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o775)).unwrap();
    // A fresh directory has no ACL.
    assert_eq!(ops::acl_state(dir).map_err(|e| e.raw_os_error()), Ok(false));
    // Group write is fine for the user's own private group only.
    let ok = ops::check_not_replaceable(&s.binary, uid, Some(gid));
    assert!(ok.is_ok(), "{ok:?}");
    // Not proven private: group write is refused.
    let err = ops::check_not_replaceable(&s.binary, uid, None).unwrap_err();
    assert!(format!("{err}").contains("group-writable"), "{err}");
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Owned by someone else (as seen from another uid).
    if uid != 0 {
        let err = ops::check_not_replaceable(&s.binary, uid + 1, Some(gid)).unwrap_err();
        assert!(format!("{err}").contains("owned by uid"), "{err}");
    }
}

#[test]
fn forced_uninstall_removes_the_unit_without_a_user_manager() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    install(&mut fake, &s, false).unwrap();
    std::fs::write(s.account.unit_dir.join(".wssp-host.service.1.2.tmp"), b"x").unwrap();
    fake.manager = false;
    assert!(ops::uninstall(&mut fake, &s.account, false, &mut |_| {}).is_err());
    assert!(s.account.unit_path().exists());
    let mut said = Vec::new();
    let report = ops::uninstall(&mut fake, &s.account, true, &mut |l| said.push(l)).unwrap();
    assert_eq!(report.removed.len(), 2, "{:?}", report.removed);
    assert!(!s.account.unit_path().exists());
    assert!(said.iter().any(|l| l.contains("--force")), "{said:?}");
}

#[test]
fn a_unit_systemd_cannot_use_is_unhealthy_and_stops_the_install() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    install(&mut fake, &s, false).unwrap();
    // A drop-in cleared ExecStart; the old daemon still runs.
    fake.bad_setting = true;
    fake.no_exec_start = true;
    let report = ops::status(&mut fake, &s.account, None);
    assert!(!report.healthy);
    assert!(
        report.problems.iter().any(|p| p.contains("bad-setting")),
        "{:?}",
        report.problems
    );
    assert_eq!(report.effective_binary, None);
    let err = install(&mut fake, &s, false).unwrap_err();
    assert!(format!("{err:#}").contains("BadUnitSetting"), "{err:#}");
    fake.bad_setting = false;
    let report = ops::status(&mut fake, &s.account, None);
    assert!(
        report.problems.iter().any(|p| p.contains("no ExecStart")),
        "{:?}",
        report.problems
    );
    let err = install(&mut fake, &s, false).unwrap_err();
    assert!(format!("{err:#}").contains("no ExecStart"), "{err:#}");
}

#[test]
fn directory_overrides_go_into_the_unit_and_do_not_count_as_drift() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    let env = [
        ("WSSP_CONFIG_DIR", "/srv/wssp/config".to_string()),
        ("WSSP_DATA_DIR", "/srv/wssp/data".to_string()),
    ];
    ops::install(
        &mut fake,
        &s.account,
        &s.binary,
        &env,
        false,
        DRAIN,
        &mut |_| {},
    )
    .unwrap();
    let text = std::fs::read_to_string(s.account.unit_path()).unwrap();
    assert!(
        text.contains("\nEnvironment=WSSP_CONFIG_DIR=/srv/wssp/config\n"),
        "{text}"
    );
    assert!(
        text.contains("\nEnvironment=WSSP_DATA_DIR=/srv/wssp/data\n"),
        "{text}"
    );
    let report = ops::status(&mut fake, &s.account, None);
    assert!(report.healthy, "{:?}", report.problems);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
}

#[test]
fn a_group_writable_path_needs_a_private_group_without_acl() {
    use std::os::unix::fs::MetadataExt as _;
    let s = setup();
    let meta = std::fs::metadata(&s.binary).unwrap();
    let dir = s.binary.parent().unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o775)).unwrap();
    let no_acl = |_: &Path| false;
    let acl_on_dir = |p: &Path| p == dir;
    assert!(
        ops::check_not_replaceable_with(&s.binary, meta.uid(), Some(meta.gid()), &no_acl).is_ok()
    );
    let err = ops::check_not_replaceable_with(&s.binary, meta.uid(), Some(meta.gid()), &acl_on_dir)
        .unwrap_err();
    assert!(format!("{err}").contains("ACL"), "{err}");
}

#[test]
fn status_flags_a_unit_file_systemd_does_not_see() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    install(&mut fake, &s, false).unwrap();
    // The file is there, but the manager reports not-found (other unit path).
    fake.hide_unit = true;
    let report = ops::status(&mut fake, &s.account, None);
    assert!(!report.healthy);
    assert!(
        report
            .problems
            .iter()
            .any(|p| p.contains("systemd does not see")),
        "{:?}",
        report.problems
    );
}

#[test]
fn uninstall_stops_a_daemon_whose_unit_file_is_already_gone() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    install(&mut fake, &s, false).unwrap();
    std::fs::remove_file(s.account.unit_path()).unwrap();
    fake.hide_unit = true;
    fake.calls.clear();
    let report = ops::uninstall(&mut fake, &s.account, false, &mut |_| {}).unwrap();
    assert!(report.stopped);
    assert!(fake.systemctl_calls().contains(&"stop wssp-host.service"));
    assert_eq!(fake.pid, 0);
}

#[test]
fn a_reload_waits_for_a_long_drain_then_verifies_the_new_daemon() {
    let s = setup();
    let mut fake = Fake::new(s.account.unit_path());
    install(&mut fake, &s, false).unwrap();
    fake.runs_current = false;
    // The old daemon drains for 40 polls before it exits.
    fake.drain_polls = 40;
    let old = fake.pid;
    let (summary, said) = install(&mut fake, &s, false).unwrap();
    assert_eq!(summary.outcome, InstallOutcome::Reloaded);
    assert_ne!(fake.pid, old);
    assert!(
        said.iter()
            .any(|l| l.contains("restarted on the new binary")),
        "{said:?}"
    );
    // A drain longer than the budget fails the install instead of passing it.
    fake.runs_current = false;
    fake.drain_polls = 100_000;
    let err = install(&mut fake, &s, false).unwrap_err();
    assert!(format!("{err:#}").contains("still running"), "{err:#}");
    // Slow systemd queries count against the budget (wall clock, not polls).
    let mut fake = Fake::new(s.account.unit_path());
    install(&mut fake, &s, false).unwrap();
    fake.runs_current = false;
    fake.drain_polls = 100_000;
    fake.query_cost = Duration::from_secs(5);
    let before = fake.calls.len();
    let err = install(&mut fake, &s, false).unwrap_err();
    assert!(format!("{err:#}").contains("still running"), "{err:#}");
    assert!(
        fake.calls.len() - before < 200,
        "{} calls",
        fake.calls.len() - before
    );
}

#[test]
fn the_account_name_comes_from_nss_not_a_stale_user_variable() {
    let users = |name: &str| match name {
        "root" => Some(0),
        "user" => Some(1000),
        "alice" => Some(2000),
        _ => None,
    };
    let stale_env = |key: &str| (key == "USER").then(|| "root".to_string());
    // The NSS name wins over a stale `$USER`.
    let nss = |_: u32| Some("user".to_string());
    assert_eq!(
        super::account_name_with(1000, &nss, &users, &stale_env),
        "user"
    );
    // An NSS name that resolves to another uid (name clash) is not used;
    // neither is the stale variable: the uid is the fallback.
    let clash = |_: u32| Some("alice".to_string());
    assert_eq!(
        super::account_name_with(1000, &clash, &users, &stale_env),
        "1000"
    );
    // Without NSS, a variable that maps back to this uid is used.
    let none = |_: u32| None;
    let good_env = |key: &str| (key == "LOGNAME").then(|| "user".to_string());
    assert_eq!(
        super::account_name_with(1000, &none, &users, &good_env),
        "user"
    );
}
