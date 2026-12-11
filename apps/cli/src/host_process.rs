//! Per-command Linux subreapers. Each per-command supervisor has one known direct
//! child, so adopted orphans can be killed/reaped without stealing runtime or
//! PTY exit statuses from other daemon threads. No command data is logged.
use std::collections::HashMap;
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

pub const ENTRY: &str = "__wssp-host-child";

/// Why a supervisor gave up on its command. Recorded in the report so the
/// daemon can log it: the supervisor's own stderr is the command's output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    /// `/proc` could not be read, so descendants could not be tracked.
    Scan = 1,
    /// Waiting for the command's process failed.
    Wait = 2,
    /// Descendants were still alive after the command exited and the kill.
    Cleanup = 3,
}
impl Failure {
    fn from_code(code: u8) -> Option<Option<Self>> {
        Some(match code {
            0 => None,
            1 => Some(Self::Scan),
            2 => Some(Self::Wait),
            3 => Some(Self::Cleanup),
            _ => return None,
        })
    }
}

pub(crate) struct Report {
    pub pid: u32,
    pub status: Option<i32>,
    pub clean: bool,
    pub failure: Option<Failure>,
    /// The OS error behind `failure`, 0 when there was none.
    pub os_error: i32,
}
const REPORT_LEN: usize = 19;
impl Report {
    pub fn read(path: &Path) -> Option<Self> {
        use std::io::Read;
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .ok()?
            .take(REPORT_LEN as u64 + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() != REPORT_LEN || &bytes[..4] != b"WHP2" || bytes[12] > 1 || bytes[13] > 1 {
            return None;
        }
        let raw_status = i32::from_le_bytes(bytes[8..12].try_into().ok()?);
        Some(Self {
            pid: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
            status: (bytes[12] == 1).then_some(raw_status),
            clean: bytes[13] == 1,
            failure: Failure::from_code(bytes[14])?,
            os_error: i32::from_le_bytes(bytes[15..19].try_into().ok()?),
        })
    }
    fn write(&self, path: &Path) -> io::Result<()> {
        // Fixed local metadata, not a relay frame; never serialize command data.
        let mut bytes = Vec::from(*b"WHP2");
        bytes.extend_from_slice(&self.pid.to_le_bytes());
        bytes.extend_from_slice(&self.status.unwrap_or_default().to_le_bytes());
        bytes.push(u8::from(self.status.is_some()));
        bytes.push(u8::from(self.clean));
        bytes.push(self.failure.map_or(0, |f| f as u8));
        bytes.extend_from_slice(&self.os_error.to_le_bytes());
        std::fs::write(path, bytes)
    }
}

/// Entered before clap, logging, config or any credential handling. This is a
/// plain unprivileged process, with the host-command environment and no daemon
/// credentials, state access or authorization of its own.
#[doc(hidden)]
pub fn run() -> i32 {
    supervise().unwrap_or(125)
}
fn supervise() -> io::Result<i32> {
    nix::sys::prctl::set_child_subreaper(true).map_err(io::Error::from)?;
    let stopped = Arc::new(AtomicBool::new(false));
    for signal in [
        signal_hook::consts::SIGTERM,
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGHUP,
    ] {
        signal_hook::flag::register(signal, stopped.clone())?;
    }
    let mut args = std::env::args_os().skip(2);
    let report_path = args
        .next()
        .ok_or_else(|| io::Error::other("missing host report"))?;
    let program = args
        .next()
        .ok_or_else(|| io::Error::other("missing host program"))?;
    // A `HostChild`: the command's pid and group are signalled only while
    // it is unreaped (its slot), here and through the tree.
    let mut child = sandbox_runtime::HostChild::spawn(
        sandbox_runtime::host_agent_command(program)
            .args(args)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit()),
    )?;
    let path = Path::new(&report_path);
    let mut tree = Tree::new(&child, true);
    let pid = child.id();
    if (Report {
        pid,
        status: None,
        clean: false,
        failure: None,
        os_error: 0,
    })
    .write(path)
    .is_err()
    {
        tree.kill();
        child.kill_group();
        let _ = child.reap();
        let _ = tree.finish();
        return Err(io::Error::other("host report unavailable"));
    }
    let status = loop {
        if let Err(error) = tree.refresh() {
            return fail(&mut tree, &mut child, path, Failure::Scan, error);
        }
        if stopped.load(Ordering::Acquire) {
            tree.signal(rustix::process::Signal::TERM);
        }
        match child.try_reap() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(error) => return fail(&mut tree, &mut child, path, Failure::Wait, error),
        }
        if stopped.load(Ordering::Acquire) {
            // The supervisor must finish cleanup before its parent escalates
            // to SIGKILL. Untrusted descendants get no unbounded grace period.
            tree.kill();
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let clean = tree.finish();
    Report {
        pid,
        status: Some(status.into_raw()),
        clean,
        failure: (!clean).then_some(Failure::Cleanup),
        os_error: 0,
    }
    .write(path)?;
    Ok(if clean { 0 } else { 125 })
}

/// Kill and reap the whole tree, then record why; the daemon logs the reason.
/// The command's own process group is killed through the unreaped child even
/// when no scan ever succeeded, so a failure never leaves it running.
fn fail(
    tree: &mut Tree,
    child: &mut sandbox_runtime::HostChild,
    path: &Path,
    failure: Failure,
    error: io::Error,
) -> io::Result<i32> {
    // The command's group is killed through its slot: a no-op once it is
    // reaped or lost (`ECHILD` empties the slot), so a recycled pid is never
    // signalled; the pidfd-pinned tree is killed either way.
    tree.kill();
    child.kill_group();
    let _ = child.reap();
    let _ = tree.finish();
    let _ = (Report {
        pid: child.id(),
        status: None,
        clean: false,
        failure: Some(failure),
        os_error: os_error(&error),
    })
    .write(path);
    Err(error)
}

/// A `/proc/<pid>/stat` that stayed unreadable, with the pid for the log
/// and the OS error kept for the report.
#[derive(Debug)]
struct ScanError {
    pid: u32,
    source: io::Error,
}
impl std::fmt::Display for ScanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "process {} stat: {}", self.pid, self.source)
    }
}
impl std::error::Error for ScanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}
/// The OS error behind a scan or wait failure, 0 when there is none.
pub(crate) fn os_error(error: &io::Error) -> i32 {
    error
        .raw_os_error()
        .or_else(|| {
            error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<ScanError>())
                .and_then(|scan| scan.source.raw_os_error())
        })
        .unwrap_or(0)
}

#[derive(Clone, Copy, Debug)]
struct Process {
    pid: u32,
    parent: u32,
    group: u32,
    session: u32,
    start: u64,
    zombie: bool,
}
fn processes(lenient: bool) -> io::Result<HashMap<u32, Process>> {
    processes_in(Path::new("/proc"), lenient, |path| std::fs::read(path))
}
/// Every live process. Processes exit while `/proc` is being read: an exited
/// or exiting process is skipped, never reported as an error, because any
/// error here kills the command's whole tree. Only a process that is still
/// present and still unreadable after a second read is a real failure.
/// `lenient` skips even those, for cleanup after such a failure: it can only
/// find more processes to kill, never fewer.
fn processes_in(
    root: &Path,
    lenient: bool,
    mut read_stat: impl FnMut(&Path) -> io::Result<Vec<u8>>,
) -> io::Result<HashMap<u32, Process>> {
    let mut all = HashMap::new();
    for dir in std::fs::read_dir(root)? {
        let dir = dir?;
        let Some(pid) = dir.file_name().to_str().and_then(|s| s.parse().ok()) else {
            continue;
        };
        match scan_process(pid, &dir.path(), &mut read_stat) {
            Ok(Some(process)) => {
                all.insert(pid, process);
            }
            Ok(None) => {}
            Err(_) if lenient => {}
            Err(error) => return Err(error),
        }
    }
    Ok(all)
}
fn scan_process(
    pid: u32,
    dir: &Path,
    read_stat: &mut impl FnMut(&Path) -> io::Result<Vec<u8>>,
) -> io::Result<Option<Process>> {
    let path = dir.join("stat");
    let mut failure = None;
    for _ in 0..2 {
        match read_stat(&path) {
            Ok(stat) => match parse_stat(pid, &stat) {
                Stat::Live(process) => return Ok(Some(process)),
                Stat::Dead => return Ok(None),
                Stat::Malformed => {
                    failure = Some(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("process {pid}: malformed stat"),
                    ));
                }
            },
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    || e.raw_os_error() == Some(nix::libc::ESRCH) =>
            {
                return Ok(None);
            }
            Err(e) => {
                failure = Some(io::Error::new(e.kind(), ScanError { pid, source: e }));
            }
        }
        // A process that exited mid-read (EINVAL/EIO/partial stat) is gone.
        if !dir.exists() {
            return Ok(None);
        }
    }
    Err(failure.unwrap_or_else(|| io::Error::other(format!("process {pid}: unreadable"))))
}
enum Stat {
    Live(Process),
    /// Exited and being released (`X`): it has no pgrp/session (-1) and no
    /// children, and cannot be signalled.
    Dead,
    Malformed,
}
/// The command name may hold any bytes, including `)`, spaces and invalid
/// UTF-8 (`prctl(PR_SET_NAME)`), so fields are taken after the last `)`.
fn parse_stat(pid: u32, stat: &[u8]) -> Stat {
    let Some(close) = stat.iter().rposition(|&b| b == b')') else {
        return Stat::Malformed;
    };
    let Ok(tail) = std::str::from_utf8(&stat[close + 1..]) else {
        return Stat::Malformed;
    };
    let fields: Vec<_> = tail.split_ascii_whitespace().collect();
    if matches!(fields.first(), Some(&"X" | &"x")) {
        return Stat::Dead;
    }
    let parse = |index: usize| fields.get(index).and_then(|s| s.parse::<u32>().ok());
    let Some((((parent, group), session), threads)) =
        parse(1).zip(parse(2)).zip(parse(3)).zip(parse(17))
    else {
        return Stat::Malformed;
    };
    let Some(start) = fields.get(19).and_then(|s| s.parse::<u64>().ok()) else {
        return Stat::Malformed;
    };
    Stat::Live(Process {
        pid,
        parent,
        group,
        session,
        start,
        // INVARIANT: a process is finished only when its whole thread group
        // has exited. `stat` describes the thread-group leader: one that
        // called `pthread_exit` shows `Z` while its other threads run (the
        // kernel keeps it unreapable until they are gone). `num_threads`,
        // read in the same `stat`, still counts the leader and every thread
        // not yet released, so only `Z` with one thread left is finished.
        zombie: fields.first() == Some(&"Z") && threads <= 1,
    })
}

pub(crate) struct Tree {
    root: u32,
    root_start: Option<u64>,
    /// The root's slot: its group is signalled only through it, and it alone
    /// says whether the root was reaped (or lost), so a recycled root pid is
    /// never signalled or adopted.
    root_group: sandbox_runtime::GroupHandle,
    adopt_unknown: bool,
    known: HashMap<u32, Process>,
}
impl Tree {
    pub fn new(root: &sandbox_runtime::HostChild, adopt_unknown: bool) -> Self {
        let root_group = root.handle();
        let root = root.id();
        Self {
            root,
            // Read only while the root is unreaped (its pid is pinned).
            root_start: (!root_group.is_reaped())
                .then(|| crate::sandbox_relay::quiesce::process_start_time(root))
                .flatten(),
            root_group,
            adopt_unknown,
            known: HashMap::new(),
        }
    }
    fn root_reaped(&self) -> bool {
        self.root_group.is_reaped()
    }
    pub fn refresh(&mut self) -> io::Result<()> {
        self.scan(false)
    }
    /// A strict scan, falling back to a lenient one so that cleanup after a
    /// scan failure still finds every readable descendant (a command cannot
    /// make its own processes unreadable). Returns whether the strict scan
    /// succeeded, i.e. whether the result proves anything.
    fn cleanup_scan(&mut self) -> bool {
        if self.scan(false).is_ok() {
            return true;
        }
        let _ = self.scan(true);
        false
    }
    fn scan(&mut self, lenient: bool) -> io::Result<()> {
        #[cfg(test)]
        if !lenient && test_faults::scan_fails(self.root) {
            return Err(io::Error::from_raw_os_error(nix::libc::EACCES));
        }
        let all = processes(lenient)?;
        self.known
            .retain(|pid, old| all.get(pid).is_some_and(|p| p.start == old.start));
        if !self.root_reaped()
            && let Some(root) = all.get(&self.root)
            && Some(root.start) == self.root_start
        {
            self.known.entry(self.root).or_insert(*root);
        }
        // Iterate to a fixed point, including sessions and groups whose leader
        // belongs to this command. Never adopt the daemon's shared session.
        loop {
            let before = self.known.len();
            for p in all.values() {
                if p.pid == self.root && Some(p.start) != self.root_start {
                    continue;
                }
                if self.known.contains_key(&p.parent)
                    || self.known.contains_key(&p.group)
                    || self.known.contains_key(&p.session)
                    || (self.adopt_unknown && p.parent == std::process::id())
                {
                    self.known.insert(p.pid, *p);
                }
            }
            if before == self.known.len() {
                break;
            }
        }
        // Only this command's adopted orphans are reaped. The root's Child
        // remains the sole waiter for its exit status.
        // Only the per-command supervisor (`adopt_unknown`) is a subreaper with
        // adopted orphans of its own; the daemon reaps nothing here.
        for p in self.known.values_mut() {
            if self.adopt_unknown
                && p.pid != self.root
                && p.parent == std::process::id()
                && p.zombie
            {
                let _ = nix::sys::wait::waitpid(
                    nix::unistd::Pid::from_raw(p.pid as i32),
                    Some(nix::sys::wait::WaitPidFlag::WNOHANG),
                );
            }
        }
        Ok(())
    }
    pub fn signal(&self, signal: rustix::process::Signal) {
        for p in self.known.values() {
            // A reaped root's pid may be recycled.
            if p.pid == self.root && self.root_reaped() {
                continue;
            }
            let Some(pid) = i32::try_from(p.pid)
                .ok()
                .and_then(rustix::process::Pid::from_raw)
            else {
                continue;
            };
            // Pin before rechecking start time, so pid reuse never signals an
            // unrelated child. Failure is reflected by the final live scan.
            if let Ok(fd) = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())
                && crate::sandbox_relay::quiesce::process_start_time(p.pid) == Some(p.start)
            {
                let _ = rustix::process::pidfd_send_signal(&fd, signal);
            }
        }
    }
    pub fn kill(&mut self) {
        self.cleanup_scan();
        self.signal(rustix::process::Signal::KILL);
        // The root's own group, through its slot (a no-op once reaped).
        if self.known.contains_key(&self.root) {
            self.root_group.kill_group();
        }
    }
    /// Kill the tree until only the reaped root is left. A zombie (its
    /// whole thread group exited) is not killed again: it waits for its
    /// reaper (this supervisor for adopted orphans, else its parent or
    /// init), and a chain of zombies clears one level per scan, so the scan
    /// repeats until the deadline instead of judging the first result.
    pub fn finish(&mut self) -> bool {
        let until = Instant::now() + Duration::from_millis(750);
        // After a failed strict scan, cleanup goes on through the lenient
        // one, but the result can no longer prove that nothing survived.
        let mut proven = true;
        loop {
            proven &= self.cleanup_scan();
            let root_done = self.root_reaped();
            let left = |p: &Process| !(p.pid == self.root && root_done);
            if !self.known.values().any(left) {
                return proven;
            }
            if self.known.values().any(|p| left(p) && !p.zombie) {
                self.kill();
            }
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

pub(crate) fn command(report: &Path, argv: &[String]) -> io::Result<Command> {
    #[cfg(not(test))]
    let exe = Path::new("/proc/self/exe");
    // A missing binary is a test-setup error, not a spawn failure to report:
    // every caller would only see `SpawnFailed` (or a later timeout).
    #[cfg(test)]
    let exe = test_wssp_binary()
        .unwrap_or_else(|error| panic!("a host command needs the wssp binary: {error}"));
    let mut cmd = sandbox_runtime::host_agent_command(exe);
    cmd.arg(ENTRY).arg(report).args(argv);
    Ok(cmd)
}

/// The `wssp` binary for lib unit tests, which get no `CARGO_BIN_EXE_wssp`.
/// Nextest names it; under `cargo test` the package's integration tests make
/// Cargo build it into the artifact dir (`<target-dir>/<profile>/wssp`). That
/// dir is an ancestor of the test binary in every build-dir layout (Cargo
/// before 1.100: `<profile>/deps/`; 1.100: `<profile>/build/wssp/<hash>/out/`),
/// so search the ancestors instead of assuming either layout's depth, but
/// never above the target dir (the one Cargo marks with `CACHEDIR.TAG`).
#[cfg(test)]
pub(crate) fn test_wssp_binary() -> io::Result<std::path::PathBuf> {
    if let Some(exe) = std::env::var_os("NEXTEST_BIN_EXE_wssp") {
        return Ok(exe.into());
    }
    let test_binary = std::env::current_exe()?;
    for dir in test_binary.ancestors().skip(1) {
        let candidate = dir.join("wssp");
        if candidate.is_file() {
            return Ok(candidate);
        }
        if dir.join("CACHEDIR.TAG").is_file() {
            break;
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "no `wssp` binary in the target dir above `{}`: build it (`cargo build -p wssp`) or run the package's tests",
            test_binary.display()
        ),
    ))
}

pub(crate) fn exit_status(report: &Path) -> Option<ExitStatus> {
    let report = Report::read(report)?;
    report.clean.then_some(ExitStatus::from_raw(report.status?))
}

/// Scan failures injected for one tree root, so parallel tests' trees and
/// the real scan stay unaffected.
#[cfg(test)]
pub(crate) mod test_faults {
    use std::collections::HashSet;
    use std::sync::Mutex;
    static FAILING: Mutex<Option<HashSet<u32>>> = Mutex::new(None);
    pub(crate) fn fail_scans_for(root: u32) {
        FAILING
            .lock()
            .unwrap()
            .get_or_insert_with(HashSet::new)
            .insert(root);
    }
    pub(crate) fn clear(root: u32) {
        if let Some(set) = FAILING.lock().unwrap().as_mut() {
            set.remove(&root);
        }
    }
    pub(super) fn scan_fails(root: u32) -> bool {
        FAILING
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|set| set.contains(&root))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    fn live(pid: u32) -> Vec<u8> {
        format!("{pid} (child) S 1 {pid} {pid} {}99", "0 ".repeat(15)).into_bytes()
    }
    fn proc_dir(pids: &[u32]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for pid in pids {
            std::fs::create_dir(dir.path().join(pid.to_string())).unwrap();
        }
        dir
    }
    fn pid_of(path: &Path) -> u32 {
        path.parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap()
    }
    #[test]
    fn process_scan_skips_disappeared_processes_but_refuses_other_errors() {
        let dir = proc_dir(&[42, 43]);
        for errno in [nix::libc::ESRCH, nix::libc::ENOENT] {
            let found = processes_in(dir.path(), false, |path| {
                if pid_of(path) == 42 {
                    Err(io::Error::from_raw_os_error(errno))
                } else {
                    Ok(live(43))
                }
            })
            .unwrap();
            assert_eq!(found.len(), 1);
            assert_eq!(found[&43].start, 99);
        }
        // A process that is still there and stays unreadable is a real failure.
        let error = processes_in(dir.path(), false, |_| {
            Err(io::Error::from_raw_os_error(nix::libc::EACCES))
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(os_error(&error), nix::libc::EACCES);
        // Cleanup after such a failure still sees every readable process.
        let found = processes_in(dir.path(), true, |path| {
            if pid_of(path) == 42 {
                Err(io::Error::from_raw_os_error(nix::libc::EACCES))
            } else {
                Ok(live(43))
            }
        })
        .unwrap();
        assert_eq!(found.keys().copied().collect::<Vec<_>>(), vec![43]);
        assert!(error.to_string().starts_with("process 4"), "{error}");
    }
    /// The line captured on Halo 0 when `sleep 700` host commands died: a
    /// process being released reports state X, ppid 0, pgrp and session -1.
    #[test]
    fn a_process_caught_mid_exit_is_skipped() {
        let dir = proc_dir(&[104151, 43]);
        let found = processes_in(dir.path(), false, |path| {
            Ok(if pid_of(path) == 104151 {
                b"104151 (sleep) X 0 -1 -1 0 -1 4227084 453 0 0 0 0 0 0 0 39 19 0 0 156768696 0 0 0 0 0 0 0 0 0 0 0 0 1 0 0 17 22 0 0 0 0 0 0 0 0 0 0 0 0 0\n".to_vec()
            } else {
                live(43)
            })
        })
        .unwrap();
        assert_eq!(found.keys().copied().collect::<Vec<_>>(), vec![43]);
    }
    /// A `Z` leader is finished only once its thread group is empty: a
    /// leader that called `pthread_exit` while another thread runs is live.
    #[test]
    fn a_zombie_leader_with_live_threads_is_a_live_process() {
        // `num_threads` is field 20 of `stat`.
        let stat = |state: &str, threads: u32| {
            format!(
                "42 (child) {state} 1 42 42 {}{threads} 0 99",
                "0 ".repeat(13)
            )
            .into_bytes()
        };
        let zombie = |state, threads| match parse_stat(42, &stat(state, threads)) {
            Stat::Live(p) => {
                assert_eq!(p.start, 99);
                p.zombie
            }
            _ => panic!("{state} {threads}: not parsed"),
        };
        assert!(!zombie("Z", 2), "a leader with a live thread is live");
        assert!(!zombie("Z", 9));
        assert!(zombie("Z", 1), "only the leader is left");
        assert!(!zombie("S", 1));
        assert!(!zombie("S", 3));
        // Without the thread count the stat proves nothing.
        assert!(matches!(
            parse_stat(
                42,
                format!("42 (child) Z 1 42 42 {}", "0 ".repeat(13)).as_bytes()
            ),
            Stat::Malformed
        ));
    }
    /// The real case: a descendant whose main thread exited (`pthread_exit`)
    /// while another thread runs, outside the command's process group.
    /// `finish` must kill it instead of counting the zombie leader as gone.
    #[test]
    fn finish_kills_a_descendant_whose_leader_exited_before_its_threads() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("threaded.pid");
        // The thread outlives the leader; `pthread_exit` ends only the main thread.
        let program = "import ctypes, threading, time\n\
                       threading.Thread(target=time.sleep, args=(60,)).start()\n\
                       ctypes.CDLL(None).pthread_exit(None)\n";
        let mut child = sandbox_runtime::HostChild::spawn(
            Command::new("/bin/sh")
                .arg("-c")
                .arg(r#"setsid python3 -c "$1" </dev/null >/dev/null 2>&1 & echo $! > "$2"; exec /bin/sleep 60"#)
                .arg("sh")
                .arg(program)
                .arg(&pidfile),
        )
        .unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        let threaded = loop {
            if let Some(pid) = std::fs::read_to_string(&pidfile)
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok())
            {
                break pid;
            }
            assert!(Instant::now() < until, "threaded child did not start");
            std::thread::sleep(Duration::from_millis(5));
        };
        let task_count =
            || std::fs::read_dir(format!("/proc/{threaded}/task")).map_or(0, |tasks| tasks.count());
        // Wait for the shape under test: a `Z` leader plus a running thread.
        let leader_exited = || {
            std::fs::read_to_string(format!("/proc/{threaded}/stat")).is_ok_and(|s| {
                s.rsplit_once(") ")
                    .is_some_and(|(_, tail)| tail.starts_with('Z'))
            })
        };
        while !(leader_exited() && task_count() >= 2) {
            assert!(
                Instant::now() < until,
                "leader did not exit before its thread"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut tree = Tree::new(&child, false);
        tree.refresh().unwrap();
        assert!(
            tree.known.get(&threaded).is_some_and(|p| !p.zombie),
            "the threaded descendant is tracked as live"
        );
        // The command exits; its detached descendant is left behind.
        child.kill_group();
        child.reap().unwrap();
        let _ = tree.finish();
        let until = Instant::now() + Duration::from_secs(5);
        while task_count() > 1 {
            assert!(
                Instant::now() < until,
                "a thread of the descendant survived the cleanup"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    #[test]
    fn transient_read_errors_and_partial_stats_of_a_vanished_process_are_skipped() {
        for failure in [
            Some(nix::libc::EINVAL),
            Some(nix::libc::EIO),
            Some(nix::libc::EACCES),
            None, // a truncated, partial or empty stat
        ] {
            let dir = proc_dir(&[42, 43]);
            let found = processes_in(dir.path(), false, |path| {
                if pid_of(path) != 42 {
                    return Ok(live(43));
                }
                // The process exits while it is being read.
                std::fs::remove_dir(path.parent().unwrap()).unwrap();
                match failure {
                    Some(errno) => Err(io::Error::from_raw_os_error(errno)),
                    None => Ok(b"42 (chi".to_vec()),
                }
            })
            .unwrap();
            assert_eq!(
                found.keys().copied().collect::<Vec<_>>(),
                vec![43],
                "{failure:?}"
            );
        }
    }
    #[test]
    fn a_failed_read_is_retried_once_before_it_fails_the_scan() {
        for first in [Err(nix::libc::EINVAL), Ok(b"".to_vec())] {
            let dir = proc_dir(&[42]);
            let reads = Cell::new(0);
            let found = processes_in(dir.path(), false, |_| {
                reads.set(reads.get() + 1);
                if reads.get() == 1 {
                    first.clone().map_err(io::Error::from_raw_os_error)
                } else {
                    Ok(live(42))
                }
            })
            .unwrap();
            assert_eq!(reads.get(), 2);
            assert!(found.contains_key(&42));
        }
        let dir = proc_dir(&[42]);
        let error =
            processes_in(dir.path(), false, |_| Ok(b"42 (child) S 1 x".to_vec())).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("process 42"), "{error}");
    }
    #[test]
    fn stat_names_may_hold_any_bytes() {
        let mut stat = b"42 (\xff\xfe) Z 0 -1) S 7 8 9 ".to_vec();
        stat.extend_from_slice(format!("{}1234\n", "0 ".repeat(15)).as_bytes());
        let Stat::Live(process) = parse_stat(42, &stat) else {
            panic!("non-UTF-8 name was not parsed")
        };
        assert_eq!(
            (
                process.parent,
                process.group,
                process.session,
                process.start
            ),
            (7, 8, 9, 1234)
        );
        assert!(!process.zombie);
        assert!(matches!(parse_stat(42, b"42 (z) Z 7 8 9"), Stat::Malformed));
        assert!(matches!(parse_stat(42, b"no parenthesis"), Stat::Malformed));
    }
    /// A supervisor whose very first scan fails knows no descendants; it
    /// must still kill the command instead of waiting for it to finish.
    #[test]
    fn a_supervisor_failure_kills_the_command_without_a_scan() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report");
        let mut child =
            sandbox_runtime::HostChild::spawn(Command::new("/bin/sleep").arg("300")).unwrap();
        let mut tree = Tree::new(&child, false);
        test_faults::fail_scans_for(child.id());
        let began = Instant::now();
        let error = tree.refresh().unwrap_err();
        assert!(fail(&mut tree, &mut child, &path, Failure::Scan, error).is_err());
        test_faults::clear(child.id());
        assert!(began.elapsed() < Duration::from_secs(5));
        assert_eq!(
            child.try_reap().unwrap().and_then(|s| s.signal()),
            Some(nix::libc::SIGKILL)
        );
        let report = Report::read(&path).unwrap();
        assert_eq!(report.failure, Some(Failure::Scan));
        assert_eq!(report.os_error, nix::libc::EACCES);
        assert!(!report.clean);
    }
    /// With the strict scan failing from the start, the kill still finds a
    /// detached (`setsid`) descendant outside the root's process group.
    #[test]
    fn a_failed_scan_still_kills_detached_descendants() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report");
        let pidfile = dir.path().join("detached.pid");
        let mut child = sandbox_runtime::HostChild::spawn(
            Command::new("/bin/sh").arg("-c").arg(format!(
                "setsid /bin/sleep 300 </dev/null >/dev/null 2>&1 & echo $! > {}; exec /bin/sleep 300",
                pidfile.display()
            )),
        )
        .unwrap();
        test_faults::fail_scans_for(child.id());
        let until = Instant::now() + Duration::from_secs(5);
        let detached = loop {
            if let Some(pid) = std::fs::read_to_string(&pidfile)
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok())
            {
                break pid;
            }
            assert!(Instant::now() < until, "detached child did not start");
            std::thread::sleep(Duration::from_millis(5));
        };
        // The pid is written before `setsid` runs: wait until it really
        // leads its own session, outside the root's process group.
        let until = Instant::now() + Duration::from_secs(5);
        while !std::fs::read(format!("/proc/{detached}/stat")).is_ok_and(|stat| {
            matches!(parse_stat(detached, &stat), Stat::Live(p) if p.session == detached && p.group == detached)
        }) {
            assert!(Instant::now() < until, "detached child did not call setsid");
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut tree = Tree::new(&child, false);
        let error = tree.refresh().unwrap_err();
        assert!(fail(&mut tree, &mut child, &path, Failure::Scan, error).is_err());
        test_faults::clear(child.id());
        let until = Instant::now() + Duration::from_secs(5);
        while Path::new(&format!("/proc/{detached}")).exists()
            && crate::sandbox_relay::quiesce::process_start_time(detached).is_some()
            && !std::fs::read(format!("/proc/{detached}/stat"))
                .is_ok_and(|s| matches!(parse_stat(detached, &s), Stat::Live(p) if p.zombie))
        {
            assert!(Instant::now() < until, "detached descendant survived");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!Report::read(&path).unwrap().clean);
    }
    #[test]
    fn reports_round_trip_with_the_failure_reason() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("report");
        for (status, clean, failure, os_error) in [
            (None, false, None, 0),
            (Some(0), true, None, 0),
            (None, false, Some(Failure::Scan), nix::libc::EACCES),
            (None, false, Some(Failure::Wait), nix::libc::ECHILD),
            (Some(9), false, Some(Failure::Cleanup), 0),
        ] {
            Report {
                pid: 77,
                status,
                clean,
                failure,
                os_error,
            }
            .write(&path)
            .unwrap();
            let read = Report::read(&path).unwrap();
            assert_eq!(
                (
                    read.pid,
                    read.status,
                    read.clean,
                    read.failure,
                    read.os_error
                ),
                (77, status, clean, failure, os_error)
            );
        }
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[14] = 9;
        std::fs::write(&path, &bytes).unwrap();
        assert!(Report::read(&path).is_none(), "unknown failure code");
        std::fs::write(&path, &bytes[..14]).unwrap();
        assert!(Report::read(&path).is_none(), "short report");
    }
}
