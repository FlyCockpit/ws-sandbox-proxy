//! Shared test-only child ownership. Every asynchronous CLI spawn goes here.
//!
//! INVARIANT (pid reuse): a test signals a child's pid or process group only
//! while that child is unreaped, and only this helper reaps it. The child is
//! the daemon's own `sandbox_runtime::HostChild`: its reap and every signal
//! share one slot lock, so no signal can follow the reap (after which the
//! pid, and the group id it named, may already belong to another process).
//! No `std::process::Child` is exposed, so a test cannot reap behind the
//! slot; signals from other threads go through [`ManagedChild::handle`].
//! `wait`/`try_wait` observe the exit without reaping, so the leader stays a
//! zombie that pins its group id until `Drop` (or `wait_with_output`) kills
//! the rest of the group and reaps.
//! `pid_reuse_policy` keeps raw signal and wait primitives out of this file.
use std::io::{self, Read};
use std::process::{ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Output};
use std::time::{Duration, Instant};

use sandbox_runtime::{ChildSignal, GroupHandle, GroupSignal, HostChild};

#[allow(dead_code)] // Some integration binaries never touch a pipe.
pub struct ManagedChild {
    child: HostChild,
    pub stdin: Option<ChildStdin>,
    pub stdout: Option<ChildStdout>,
    pub stderr: Option<ChildStderr>,
}

#[allow(dead_code)] // Each integration binary uses part of the helper.
impl ManagedChild {
    /// Spawn `command` as the leader of its own process group.
    pub fn spawn(command: &mut Command) -> io::Result<Self> {
        let mut child = HostChild::spawn(command)?;
        Ok(Self {
            stdin: child.stdin().take(),
            stdout: child.stdout().take(),
            stderr: child.stderr().take(),
            child,
        })
    }

    pub fn id(&self) -> u32 {
        self.child.id()
    }

    /// The right to signal this child's group from another thread (a
    /// watchdog): a no-op once the child is reaped.
    pub fn handle(&self) -> GroupHandle {
        self.child.handle()
    }

    /// Signal the leader alone, only while it is unreaped (`Ok` and nothing
    /// sent once reaped, like std's `Child::kill`).
    pub fn signal(&self, signal: ChildSignal) -> io::Result<()> {
        sent(self.child.signal_leader(signal))
    }

    /// Signal the leader's whole process group, only while it is unreaped.
    pub fn signal_group(&self, signal: ChildSignal) -> io::Result<()> {
        sent(self.child.signal_group(signal))
    }

    /// SIGKILL the leader alone (std `Child::kill`): a test of what its
    /// descendants do when it dies must not have them killed with it.
    pub fn kill(&mut self) -> io::Result<()> {
        self.signal(ChildSignal::SIGKILL)
    }

    /// Wait for the leader to exit (closing stdin first) and return its
    /// status, WITHOUT reaping it: the exited leader keeps its process-group
    /// id pinned until this helper drops, which then kills whatever is left
    /// of the group and reaps. So the rest of the group is untouched here (a
    /// test of what dies with its leader stays honest) and still cleaned up
    /// afterwards, never through a recycled id.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        drop(self.stdin.take());
        self.child.wait_exited()?;
        self.try_wait()?
            .ok_or_else(|| io::Error::other("the exited child reported no status"))
    }

    /// `wait` without blocking: `None` while the leader runs.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.exit_status()
    }

    /// Keep ownership while draining pipes and waiting, including on panic.
    pub fn wait_with_output(mut self) -> io::Result<Output> {
        let stdout = self.stdout.take();
        let stderr = self.stderr.take();
        drop(self.stdin.take());
        std::thread::scope(|scope| {
            let drain = |pipe: Option<Box<dyn Read + Send>>| -> io::Result<Vec<u8>> {
                let mut bytes = Vec::new();
                if let Some(mut pipe) = pipe {
                    pipe.read_to_end(&mut bytes)?;
                }
                Ok(bytes)
            };
            let out = scope.spawn(move || drain(stdout.map(|p| Box::new(p) as _)));
            let err = scope.spawn(move || drain(stderr.map(|p| Box::new(p) as _)));
            // The group is killed before the reap: an exited leader may leave
            // a descendant holding its pipe open. A failed wait still owns a
            // live child: end it before joining the readers.
            let status = self.child.finish();
            if status.is_err() {
                self.terminate();
            }
            Ok(Output {
                status: status?,
                stdout: out.join().expect("stdout reader panicked")?,
                stderr: err.join().expect("stderr reader panicked")?,
            })
        })
    }

    /// Kill the group, then the leader in case it left its group (both
    /// no-ops once reaped), then reap it within a bound. A child that does
    /// not die in time (uninterruptible sleep) goes to the runtime's custody
    /// reaper when the `HostChild` drops, instead of hanging the test.
    fn terminate(&mut self) {
        self.child.kill_group();
        self.child.signal_leader(ChildSignal::SIGKILL);
        let until = Instant::now() + Duration::from_secs(10);
        while matches!(self.child.exited(), Ok(false)) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = self.child.try_reap();
    }
}

fn sent(result: GroupSignal) -> io::Result<()> {
    match result {
        GroupSignal::Sent | GroupSignal::Reaped => Ok(()),
        GroupSignal::Refused => Err(io::Error::other("signal target refused")),
        GroupSignal::Failed => Err(io::Error::other("the kernel refused the signal")),
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        self.terminate();
    }
}

/// A process that is NOT our child (a grandchild, an escaped `setsid`
/// sleeper), killed at drop through a pidfd. Cleanup authority comes only
/// from the process's identity, pid plus kernel start time, which the
/// fixture published itself ([`published_identity`]): the pidfd is opened
/// first and the start time checked after, so the pidfd provably names
/// the original process. A mismatch (the pid was recycled) leaves an inert
/// guard; nothing is ever signalled through an unverified pidfd (Linux).
#[cfg(target_os = "linux")]
#[allow(dead_code)] // Each test binary uses part of the helper.
pub struct Pinned(Option<rustix::fd::OwnedFd>);

#[cfg(target_os = "linux")]
#[allow(dead_code)]
impl Pinned {
    pub fn new(pid: u32, start: u64) -> Self {
        let Some(fd) = i32::try_from(pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
            .and_then(|pid| {
                rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).ok()
            })
        else {
            return Self(None);
        };
        // After the open: an unrelated process now holding `pid` has
        // another start time, and the unarmed descriptor just closes.
        Self((start_ticks(pid) == Some(start)).then_some(fd))
    }

    /// Whether a verified process is pinned.
    pub fn is_pinned(&self) -> bool {
        self.0.is_some()
    }

    /// Signal the pinned process (nothing when nothing was verified).
    pub fn signal(&self, signal: rustix::process::Signal) {
        if let Some(fd) = &self.0 {
            let _ = rustix::process::pidfd_send_signal(fd, signal);
        }
    }

    /// SIGKILL the pinned process (nothing when nothing was verified).
    pub fn kill(&self) {
        self.signal(rustix::process::Signal::KILL);
    }
}

#[cfg(target_os = "linux")]
impl Drop for Pinned {
    fn drop(&mut self) {
        self.kill();
    }
}

/// `(state, process group, start ticks)` of `pid` from `/proc/<pid>/stat`
/// (fields 3, 5 and 22; the name may hold any bytes), `None` once gone.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
fn stat_fields(pid: u32) -> Option<(u8, u32, u64)> {
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    let close = stat.iter().rposition(|&b| b == b')')?;
    let tail = String::from_utf8_lossy(&stat[close + 1..]).into_owned();
    let fields: Vec<&str> = tail.split_ascii_whitespace().collect();
    Some((
        *fields.first()?.as_bytes().first()?,
        fields.get(2)?.parse().ok()?,
        fields.get(19)?.parse().ok()?,
    ))
}

#[cfg(target_os = "linux")]
#[allow(dead_code)]
fn stat_identity(pid: u32) -> Option<(u8, u64)> {
    stat_fields(pid).map(|(state, _, start)| (state, start))
}

/// Kill every process of the group that a fixture's leader leads (the
/// leader's identity as it published it), never signalling a group id by
/// number: freeze, then kill.
///
/// Attribution: the leader is stopped first, through a pidfd verified
/// against its identity, and is accepted as stopped only from a `stat`
/// record that also carries its published start time and leads its own
/// group (a stopped replacement under a recycled pid is rejected). A
/// stopped leader can neither exit nor fork, so while it stays stopped its
/// group id stays pinned; every member scan is followed by that same check
/// before any listed member is signalled.
///
/// Completeness: members are stopped (so they cannot fork past the scan)
/// and killed, scan after scan, until a scan finds none left; only then is
/// the leader killed. The freeze wait is bounded; the kill rounds are not
/// cut short by it (each round only signals attributed members). A leader
/// that is gone or not the published process attributes nothing, and
/// nothing is signalled.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub fn kill_group(leader: u32, start: u64) {
    // The published leader itself, stopped, still leading its group.
    let leader_stopped = || matches!(stat_fields(leader), Some((b'T' | b't', group, at)) if at == start && group == leader);
    let pinned_leader = Pinned::new(leader, start);
    if !pinned_leader.is_pinned() {
        return;
    }
    pinned_leader.signal(rustix::process::Signal::STOP);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !leader_stopped() {
        if !is_running(leader, start) || Instant::now() >= deadline {
            // It exited first (or never stopped): nothing is attributable.
            return;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let mut guards: Vec<Pinned> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    // Bounded only against a member that survives SIGKILL; each round
    // stops then kills every member it lists.
    for _ in 0..10_000 {
        let members: Vec<(u32, u64)> = std::fs::read_dir("/proc")
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
            .filter(|&pid| pid != leader)
            .filter_map(|pid| {
                let (state, group, at) = stat_fields(pid)?;
                (group == leader && !matches!(state, b'Z' | b'X')).then_some((pid, at))
            })
            .collect();
        // Listed while the published leader was (and still is) stopped:
        // the group id was pinned throughout, so these are its members.
        if !leader_stopped() {
            return;
        }
        if members.is_empty() {
            break;
        }
        for &(pid, at) in &members {
            if seen.insert((pid, at)) {
                let member = Pinned::new(pid, at);
                member.signal(rustix::process::Signal::STOP);
                guards.push(member);
            }
        }
        // Stopped members cannot fork any more; kill them all.
        for member in &guards {
            member.kill();
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    drop(guards);
    drop(pinned_leader);
}

/// Kills a fixture's process group ([`kill_group`]) when dropped: created as
/// soon as the fixture's leader identity is known, so an assertion failure or
/// a timeout before the test's own cleanup still cleans the group up.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub struct GroupCleanup {
    pub leader: u32,
    pub start: u64,
}

#[cfg(target_os = "linux")]
impl Drop for GroupCleanup {
    fn drop(&mut self) {
        kill_group(self.leader, self.start);
    }
}

/// The kernel start time of `pid` (clock ticks since boot): with the pid,
/// the process's identity.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub fn start_ticks(pid: u32) -> Option<u64> {
    stat_identity(pid).map(|(_, start)| start)
}

/// Whether the process with this identity is still running (not a zombie):
/// while it runs, neither its pid nor a process group it leads can be
/// recycled.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub fn is_running(pid: u32, start: u64) -> bool {
    stat_identity(pid).is_some_and(|(state, at)| at == start && !matches!(state, b'Z' | b'X'))
}

/// The identity a fixture published at `path` as `<pid> <start ticks>`,
/// waiting (10 s) for a complete record. Fixtures publish it with
/// [`PUBLISH_IDENTITY`], all at once by rename, so a reader never sees a
/// partial one.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub fn published_identity(path: &std::path::Path) -> (u32, u64) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let record = std::fs::read_to_string(path).unwrap_or_default();
        let mut fields = record.split_ascii_whitespace();
        if let (Some(Ok(pid)), Some(Ok(start))) =
            (fields.next().map(str::parse), fields.next().map(str::parse))
        {
            return (pid, start);
        }
        assert!(
            Instant::now() < deadline,
            "no identity published at {path:?}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Shell (sh) that publishes the identity of the process whose pid is in
/// `$wssp_pid` to the file named by `$wssp_at`: `<pid> <start ticks>`,
/// written to a temporary name and renamed, so it appears complete. It runs
/// in a subshell and leaves the caller's arguments alone.
#[allow(dead_code)]
pub const PUBLISH_IDENTITY: &str = r#"( read -r wssp_s < "/proc/$wssp_pid/stat" && wssp_s=${wssp_s##*\) } && set -- $wssp_s && printf '%s %s\n' "$wssp_pid" "${20}" > "$wssp_at.tmp" && mv "$wssp_at.tmp" "$wssp_at" )"#;
