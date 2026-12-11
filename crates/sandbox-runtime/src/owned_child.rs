//! Host children whose pid and process group are signalled only while the
//! child is known unreaped.
//!
//! INVARIANT (pid reuse): the daemon signals a child's pid or process group
//! only while holding the child's slot, and the slot holds the
//! `std::process::Child` itself: the reap happens only inside the slot and
//! empties it, so no signal can land between "reaped" (the pid may be
//! recycled, possibly as another helper's group leader) and "forgotten". The
//! pid of an unreaped child (running or zombie) cannot be reused, so its
//! group id names only the group that child created (every `HostChild` is
//! spawned as a group leader).
//!
//! Exit is observed without reaping (`waitid(WNOWAIT)`), so a caller that must
//! kill descendants still holding pipes after the leader exited does that
//! first and reaps last. Registries and other threads hold a [`GroupHandle`],
//! never a raw pid. Nothing in the daemon reaps by wildcard (`waitpid(-1)`,
//! `SIGCHLD` ignored), so the owner here is the only reaper; if the kernel
//! ever reports the child gone (`ECHILD`), the slot is emptied as if reaped.
//! Any other observation error proves nothing and keeps custody: an owner
//! that lets go of an unreaped child hands it to the process-wide
//! [`custody`] reaper, and the service registry
//! (`incus::client::HostChildren`) also keeps the registration and kills the
//! abandoned group itself.
use std::io;
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use nix::errno::Errno;
use nix::sys::signal::{Signal, killpg};
use nix::unistd::Pid;
use rustix::process::{Pid as RawPid, WaitId, WaitIdOptions, WaitIdStatus, waitid};

#[derive(Debug)]
struct Slot {
    pid: u32,
    /// The unreaped child; `None` once reaped. Only the reap empties it, and
    /// every signal holds this lock.
    child: Mutex<Option<Child>>,
    // Keep counts with the slot so they survive a reap without following a recycled pid.
    #[cfg(test)]
    group_signals: AtomicUsize,
    #[cfg(test)]
    observations: AtomicUsize,
}

fn lock(slot: &Slot) -> MutexGuard<'_, Option<Child>> {
    slot.child.lock().unwrap_or_else(|err| err.into_inner())
}

/// What a group signal did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupSignal {
    /// Delivered to the group of the unreaped child.
    Sent,
    /// The child was already reaped: nothing was signalled.
    Reaped,
    /// C55 scoping refused the target (pid 0/1, the daemon, its own group).
    Refused,
    /// The kernel refused the signal.
    Failed,
}

/// A cloneable, thread-safe right to signal one child's process group while
/// that child is unreaped. It reaps only as a registry's custody fallback
/// ([`GroupHandle::kill_and_reap_abandoned`]).
#[derive(Debug, Clone)]
pub struct GroupHandle(Arc<Slot>);

impl GroupHandle {
    pub fn pid(&self) -> u32 {
        self.0.pid
    }

    /// SIGKILL the child's whole process group (pgid == pid), only while the
    /// child is unreaped.
    pub fn kill_group(&self) -> GroupSignal {
        self.signal_group(Signal::SIGKILL)
    }

    pub fn signal_group(&self, signal: Signal) -> GroupSignal {
        #[cfg(test)]
        seam::reach(self.0.pid, seam::Point::BeforeSignal);
        let child = lock(&self.0);
        if child.is_none() {
            return GroupSignal::Reaped;
        }
        let sent = signal_group_of(
            self.0.pid,
            signal,
            #[cfg(test)]
            Some(&self.0),
        );
        drop(child);
        sent
    }

    /// Signal the leader alone (not its group), only while it is unreaped:
    /// the same slot rule as [`Self::signal_group`]. Refused for pid 0/1 and
    /// this process.
    pub fn signal_leader(&self, signal: Signal) -> GroupSignal {
        let child = lock(&self.0);
        if child.is_none() {
            return GroupSignal::Reaped;
        }
        let pid = self.0.pid;
        let Some(raw) = i32::try_from(pid)
            .ok()
            .filter(|_| pid > 1 && pid != std::process::id())
        else {
            return GroupSignal::Refused;
        };
        let sent = match nix::sys::signal::kill(Pid::from_raw(raw), signal) {
            Ok(()) => GroupSignal::Sent,
            Err(_) => GroupSignal::Failed,
        };
        drop(child);
        sent
    }

    pub fn is_reaped(&self) -> bool {
        lock(&self.0).is_none()
    }

    /// Custody fallback for a registry whose owner let go of this child
    /// unreaped (an exit observation failed, or the owner unwound). Inside
    /// one slot lock: SIGKILL the group while the unreaped leader still pins
    /// its id, then reap the leader if it has terminated (`waitpid` through
    /// std, which decodes any signal number). Returns whether the slot is
    /// now empty (reaped, or the kernel no longer knows the child).
    pub(crate) fn kill_and_reap_abandoned(&self) -> bool {
        let mut slot = lock(&self.0);
        let Some(child) = slot.as_mut() else {
            return true;
        };
        signal_group_of(
            self.0.pid,
            Signal::SIGKILL,
            #[cfg(test)]
            Some(&self.0),
        );
        #[cfg(test)]
        if seam::reap_deferred(self.0.pid) {
            return false;
        }
        let done = match child.try_wait() {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(err) => err.raw_os_error() == Some(Errno::ECHILD as i32),
        };
        if done {
            slot.take();
        }
        done
    }
}

fn signal_group_of(pid: u32, signal: Signal, #[cfg(test)] slot: Option<&Slot>) -> GroupSignal {
    let Some(group) = killable_group(pid, own_process_group()) else {
        return GroupSignal::Refused;
    };
    #[cfg(test)]
    {
        seam::record(pid, signal);
        if let Some(slot) = slot {
            slot.group_signals.fetch_add(1, Ordering::Relaxed);
        }
    }
    match killpg(Pid::from_raw(group), signal) {
        Ok(()) => GroupSignal::Sent,
        Err(_) => GroupSignal::Failed,
    }
}

/// SIGKILL the group led by a portable-pty child (`IncusPtyChild`), which is
/// not a [`HostChild`]. Sound only from that child's sole owner, before the
/// owner has reaped it: `IncusPtyChild::kill_group` checks its own reap mark
/// and the non-reaping [`exit_state`] and calls this before its `try_wait`,
/// on the same thread. The only raw group kill left in the runtime (pinned by
/// the pid-reuse policy test).
pub(crate) fn kill_unreaped_pty_group(pid: u32) -> GroupSignal {
    signal_group_of(
        pid,
        Signal::SIGKILL,
        #[cfg(test)]
        None,
    )
}

/// The group id for a HOST process-group signal to a child this daemon
/// spawned as a group leader (C55 kill scoping). Refused (`None`) for pid 0
/// (the caller's own group), pid 1 (every process the daemon may signal), the
/// daemon itself and the daemon's own process group.
pub(crate) fn killable_group(pid: u32, own_group: Option<u32>) -> Option<i32> {
    if pid <= 1 || pid == std::process::id() || own_group == Some(pid) {
        return None;
    }
    i32::try_from(pid).ok()
}

fn own_process_group() -> Option<u32> {
    u32::try_from(nix::unistd::getpgrp().as_raw()).ok()
}

/// A direct child's state, observed WITHOUT reaping it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitState {
    Running,
    /// Terminated (zombie): exited, or killed by ANY signal number (real-time
    /// signals included). Its pid and group stay pinned until it is reaped.
    Exited,
    /// Not (or no longer) our unreaped child (`ECHILD`): already reaped.
    Gone,
}

/// The one non-reaping exit observer for every host child the daemon or CLI
/// spawned: `waitid(P_PID, pid, WEXITED | WNOWAIT [| WNOHANG])`. `block`
/// waits for the exit.
///
/// The terminal status is decoded from the raw `si_code`, never through a
/// signal enum: nix's `WaitStatus` maps the killing signal through `Signal`,
/// which has no real-time values, so a child killed by `SIGRTMIN+n` came
/// back as `EINVAL` and was never reaped. An `Err` here proves nothing about
/// the child: callers keep custody of it (only `Gone` ends custody without
/// a reap).
pub fn exit_state(pid: u32, block: bool) -> io::Result<ExitState> {
    let observed = observe(
        pid,
        block,
        #[cfg(test)]
        None,
    )?;
    Ok(match observed {
        Observation::Running => ExitState::Running,
        Observation::Terminated(_) => ExitState::Exited,
        Observation::Gone => ExitState::Gone,
    })
}

/// One non-reaping observation: running, terminated (with its exit status:
/// the code, or the signal that killed it), or gone (`ECHILD`).
enum Observation {
    Running,
    Terminated(ExitStatus),
    Gone,
}

/// The single `waitid` behind [`exit_state`] and [`HostChild::exited_code`].
fn observe(pid: u32, block: bool, #[cfg(test)] slot: Option<&Slot>) -> io::Result<Observation> {
    let raw = i32::try_from(pid).map_err(|_| io::Error::from(Errno::EINVAL))?;
    let pid = RawPid::from_raw(raw).ok_or_else(|| io::Error::from(Errno::EINVAL))?;
    let mut options = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT;
    if !block {
        options |= WaitIdOptions::NOHANG;
    }
    loop {
        #[cfg(test)]
        if let Some(err) = seam::observation_error(u32::try_from(raw).unwrap_or_default()) {
            return Err(err);
        }
        #[cfg(test)]
        if let Some(slot) = slot {
            slot.observations.fetch_add(1, Ordering::Relaxed);
        }
        match waitid(WaitId::Pid(pid), options) {
            Ok(None) => return Ok(Observation::Running),
            Ok(Some(status)) => return terminal_status(&status).map(Observation::Terminated),
            // A signal handler (quiesce, shutdown) interrupted the wait.
            Err(rustix::io::Errno::INTR) => continue,
            Err(rustix::io::Errno::CHILD) => return Ok(Observation::Gone),
            Err(err) => return Err(err.into()),
        }
    }
}

/// `WEXITED` reports only terminations: a normal exit (`CLD_EXITED`) or a
/// death by any signal number (`CLD_KILLED` / `CLD_DUMPED`). Anything else
/// is not proof of exit.
/// The status is rebuilt from the same raw `siginfo` in the wait-status
/// encoding `ExitStatus` decodes on Linux and macOS alike: the code
/// (`si_status` of `CLD_EXITED`) in bits 8..16, or the signal number (any,
/// real-time included) in bits 0..7 with 0x80 for a core dump.
fn terminal_status(status: &WaitIdStatus) -> io::Result<ExitStatus> {
    use std::os::unix::process::ExitStatusExt;
    if status.exited() {
        Ok(ExitStatus::from_raw(
            (status.exit_status().unwrap_or_default() & 0xff) << 8,
        ))
    } else if status.killed() || status.dumped() {
        let signal = status.terminating_signal().unwrap_or_default() & 0x7f;
        let core = if status.dumped() { 0x80 } else { 0 };
        Ok(ExitStatus::from_raw(signal | core))
    } else {
        Err(io::Error::other(format!(
            "waitid reported a non-terminal state (si_code {})",
            status.raw_code()
        )))
    }
}

/// A spawned host child plus the slot its reap and its signals share.
#[derive(Debug)]
pub struct HostChild {
    handle: GroupHandle,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    status: Option<ExitStatus>,
}

impl HostChild {
    /// Spawn `command` as the leader of a new process group (pgid == pid),
    /// which every group signal relies on.
    ///
    /// Admitted only while the process-wide custodian runs, so a child that
    /// is later let go of unreaped always has a reaper.
    pub fn spawn(command: &mut Command) -> io::Result<Self> {
        custody::ensure_started()?;
        command.process_group(0).spawn().map(Self::from_spawned)
    }

    /// Take ownership of a freshly spawned group leader nobody waited for.
    fn from_spawned(mut child: Child) -> Self {
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        Self {
            handle: GroupHandle(Arc::new(Slot {
                pid: child.id(),
                child: Mutex::new(Some(child)),
                #[cfg(test)]
                group_signals: AtomicUsize::new(0),
                #[cfg(test)]
                observations: AtomicUsize::new(0),
            })),
            stdin,
            stdout,
            stderr,
            status: None,
        }
    }

    /// Test helper: adopt a group leader spawned by hand.
    #[cfg(test)]
    pub(crate) fn adopt(child: Child) -> Self {
        Self::from_spawned(child)
    }

    pub fn id(&self) -> u32 {
        self.handle.pid()
    }

    pub fn handle(&self) -> GroupHandle {
        self.handle.clone()
    }

    pub fn stdin(&mut self) -> &mut Option<ChildStdin> {
        &mut self.stdin
    }

    pub fn stdout(&mut self) -> &mut Option<ChildStdout> {
        &mut self.stdout
    }

    pub fn stderr(&mut self) -> &mut Option<ChildStderr> {
        &mut self.stderr
    }

    pub fn kill_group(&self) -> GroupSignal {
        self.handle.kill_group()
    }

    pub fn signal_group(&self, signal: Signal) -> GroupSignal {
        self.handle.signal_group(signal)
    }

    pub fn signal_leader(&self, signal: Signal) -> GroupSignal {
        self.handle.signal_leader(signal)
    }

    /// The child was lost (`ECHILD`): its pid may already be recycled, so
    /// not even `waitid` may name it again.
    fn lost(&self) -> bool {
        self.status.is_none() && self.handle.is_reaped()
    }

    fn observe(&self, block: bool) -> io::Result<Observation> {
        observe(
            self.id(),
            block,
            #[cfg(test)]
            Some(&self.handle.0),
        )
    }

    /// Whether the leader has exited, WITHOUT reaping it: the pid and group
    /// stay pinned until [`Self::try_reap`] / [`Self::reap`].
    pub fn exited(&self) -> io::Result<bool> {
        if self.status.is_some() || self.lost() {
            return Ok(true);
        }
        match self.observe(false)? {
            Observation::Running => Ok(false),
            Observation::Terminated(_) => Ok(true),
            Observation::Gone => {
                self.forget_lost();
                Ok(true)
            }
        }
    }

    /// The leader's exit code once it has exited, WITHOUT reaping it (the
    /// same `WNOWAIT` peek as [`Self::exited`]): `None` while it runs, `-1`
    /// when a signal ended it or the kernel no longer knows it.
    pub fn exited_code(&self) -> io::Result<Option<i32>> {
        if let Some(status) = self.status {
            return Ok(Some(status.code().unwrap_or(-1)));
        }
        if self.lost() {
            return Ok(Some(-1));
        }
        match self.observe(false)? {
            Observation::Running => Ok(None),
            Observation::Terminated(status) => Ok(Some(status.code().unwrap_or(-1))),
            Observation::Gone => {
                self.forget_lost();
                Ok(Some(-1))
            }
        }
    }

    /// The kernel no longer knows this child: nothing may signal its pid.
    /// The leader's exit status once it has exited, WITHOUT reaping it: the
    /// pid and group stay pinned until [`Self::try_reap`] / [`Self::reap`].
    /// `None` while it runs; `ECHILD` once it was lost.
    pub fn exit_status(&self) -> io::Result<Option<ExitStatus>> {
        if let Some(status) = self.status {
            return Ok(Some(status));
        }
        if self.lost() {
            return Err(Errno::ECHILD.into());
        }
        match self.observe(false)? {
            Observation::Running => Ok(None),
            Observation::Terminated(status) => Ok(Some(status)),
            Observation::Gone => {
                self.forget_lost();
                Err(Errno::ECHILD.into())
            }
        }
    }

    fn forget_lost(&self) {
        lock(&self.handle.0).take();
    }

    /// Reap the leader if it has exited. After this, no signal reaches its
    /// pid or group.
    pub fn try_reap(&mut self) -> io::Result<Option<ExitStatus>> {
        if let Some(status) = self.status {
            return Ok(Some(status));
        }
        if self.lost() {
            return Err(Errno::ECHILD.into());
        }
        match self.observe(false)? {
            Observation::Running => Ok(None),
            Observation::Terminated(_) => self.reap_exited().map(Some),
            Observation::Gone => {
                self.forget_lost();
                Err(Errno::ECHILD.into())
            }
        }
    }

    /// Wait (outside the slot) for the leader to exit, WITHOUT reaping it.
    pub fn wait_exited(&self) -> io::Result<()> {
        if self.status.is_some() || self.lost() {
            return Ok(());
        }
        if matches!(self.observe(true)?, Observation::Gone) {
            self.forget_lost();
        }
        Ok(())
    }

    /// Wait (outside the slot) for the leader to exit, then reap it.
    pub fn reap(&mut self) -> io::Result<ExitStatus> {
        if let Some(status) = self.status {
            return Ok(status);
        }
        self.wait_exited()?;
        if self.lost() {
            return Err(Errno::ECHILD.into());
        }
        self.reap_exited()
    }

    /// The final step for a child whose descendants must not outlive it:
    /// wait for the leader to exit, SIGKILL what is left of its group while
    /// the exited leader still pins the group id, then reap. Use after the
    /// caller's own reads/joins no longer need the group alive.
    pub fn finish(&mut self) -> io::Result<ExitStatus> {
        self.wait_exited()?;
        self.kill_group();
        self.reap()
    }

    /// The leader is a zombie, so the reap inside the slot never blocks.
    fn reap_exited(&mut self) -> io::Result<ExitStatus> {
        #[cfg(test)]
        seam::reach(self.id(), seam::Point::BeforeReap);
        let mut slot = lock(&self.handle.0);
        let status = match slot.as_mut() {
            Some(child) => child.wait(),
            None => Err(Errno::ECHILD.into()),
        };
        // Reaped (or lost): from here on every signal sees an empty slot.
        slot.take();
        #[cfg(test)]
        seam::reach(self.id(), seam::Point::ReapedInsideSlot);
        drop(slot);
        let status = status?;
        self.status = Some(status);
        Ok(status)
    }
}

impl Drop for HostChild {
    /// Reap a leader that already exited (no zombie); never blocks. A leader
    /// still unreaped here (running, or its exit observation failed) passes
    /// to the process-wide custodian, never out of custody.
    fn drop(&mut self) {
        let _ = self.try_reap();
        if self.status.is_none() && !self.handle.is_reaped() {
            custody::adopt(Box::new(SlotCustody(self.handle.0.clone())));
        }
    }
}

/// An abandoned [`HostChild`]'s slot: reaped by the custodian once the
/// leader has terminated (`waitpid` through std, inside the slot lock, so
/// handles held elsewhere see the reap and never signal the pid again).
struct SlotCustody(Arc<Slot>);

impl custody::Abandoned for SlotCustody {
    fn settle(&mut self) -> bool {
        let mut slot = lock(&self.0);
        let Some(child) = slot.as_mut() else {
            return true;
        };
        #[cfg(test)]
        if seam::reap_deferred(self.0.pid) {
            return false;
        }
        let done = match child.try_wait() {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(err) => err.raw_os_error() == Some(Errno::ECHILD as i32),
        };
        if done {
            slot.take();
        }
        done
    }
}

/// CUSTODY RULE (every owner, every registry): a direct child whose owner
/// lets go of it unreaped is never forgotten. The process-wide custodian
/// keeps it and settles it (reap, or kill-then-reap for a PTY session) on a
/// background thread, without any further API call, until it is reaped or
/// the kernel reports it gone. An observation error is never "gone".
///
/// The custodian thread is started BEFORE any child is spawned
/// ([`custody::ensure_started`] gates `HostChild::spawn` and every PTY
/// spawn), so adoption never depends on starting a thread: a child that can
/// be abandoned always has a running reaper.
pub(crate) mod custody {
    use std::io;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::{Condvar, Mutex, MutexGuard, OnceLock};
    use std::thread;
    use std::time::Duration;

    /// The custodian's poll while it holds unsettled children.
    const POLL: Duration = Duration::from_millis(50);

    /// A child its owner gave up unreaped.
    pub(crate) trait Abandoned: Send {
        /// One non-blocking custody step; `true` once nothing is left to
        /// reap (reaped, or the kernel no longer knows the child).
        fn settle(&mut self) -> bool;
    }

    #[derive(Default)]
    struct Custodian {
        pending: Mutex<Vec<Box<dyn Abandoned>>>,
        wake: Condvar,
        started: Mutex<bool>,
    }

    fn custodian() -> &'static Custodian {
        static CUSTODIAN: OnceLock<Custodian> = OnceLock::new();
        CUSTODIAN.get_or_init(Custodian::default)
    }

    fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex.lock().unwrap_or_else(|err| err.into_inner())
    }

    /// The spawn admission gate: start the custodian thread once (serialized;
    /// a refused start is retried by the next spawn, which is refused until
    /// it succeeds). Call before spawning any child that may be abandoned.
    pub(crate) fn ensure_started() -> io::Result<()> {
        #[cfg(test)]
        if REFUSE_START.with(std::cell::Cell::get) {
            return Err(io::Error::other("test: custodian start refused"));
        }
        let custodian = custodian();
        let mut started = guard(&custodian.started);
        if !*started {
            thread::Builder::new()
                .name("wssp-child-custody".into())
                .spawn(run)?;
            *started = true;
        }
        Ok(())
    }

    /// Take custody of `child` (settled at once when possible). Its spawn
    /// passed [`ensure_started`], so the reaper thread is running.
    pub(crate) fn adopt(mut child: Box<dyn Abandoned>) {
        if settle(&mut child) {
            return;
        }
        let custodian = custodian();
        guard(&custodian.pending).push(child);
        custodian.wake.notify_one();
    }

    /// One step; a panicking step keeps the child (custody is never lost)
    /// and never takes the reaper thread down.
    fn settle(child: &mut Box<dyn Abandoned>) -> bool {
        catch_unwind(AssertUnwindSafe(|| child.settle())).unwrap_or(false)
    }

    fn run() {
        let custodian = custodian();
        loop {
            let batch = {
                let mut pending = guard(&custodian.pending);
                while pending.is_empty() {
                    pending = custodian
                        .wake
                        .wait(pending)
                        .unwrap_or_else(|err| err.into_inner());
                }
                std::mem::take(&mut *pending)
            };
            // Settled outside the pending lock: a step takes a child's slot.
            let left: Vec<_> = batch
                .into_iter()
                .filter_map(|mut child| (!settle(&mut child)).then_some(child))
                .collect();
            let wait = !left.is_empty();
            guard(&custodian.pending).extend(left);
            if wait {
                thread::sleep(POLL);
            }
        }
    }

    #[cfg(test)]
    thread_local! {
        /// Refuse [`ensure_started`] on this test thread only.
        pub(crate) static REFUSE_START: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
}

/// Test seams: run a hook at a reap/signal point for one pid, and record
/// every group signal actually issued.
#[cfg(test)]
pub(crate) mod seam {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex, OnceLock};

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub(crate) enum Point {
        /// Exit observed, the slot not yet taken.
        BeforeReap,
        /// `wait` returned; the slot is still held.
        ReapedInsideSlot,
        /// A group signal is about to take the slot.
        BeforeSignal,
    }

    type Hook = Arc<dyn Fn() + Send + Sync>;

    fn hooks() -> &'static Mutex<HashMap<(u32, Point), Hook>> {
        static HOOKS: OnceLock<Mutex<HashMap<(u32, Point), Hook>>> = OnceLock::new();
        HOOKS.get_or_init(Default::default)
    }

    fn sent() -> &'static Mutex<Vec<(u32, nix::sys::signal::Signal)>> {
        static SENT: OnceLock<Mutex<Vec<(u32, nix::sys::signal::Signal)>>> = OnceLock::new();
        SENT.get_or_init(Default::default)
    }

    pub(crate) fn on(pid: u32, point: Point, hook: impl Fn() + Send + Sync + 'static) {
        hooks()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((pid, point), Arc::new(hook));
    }

    pub(crate) fn reach(pid: u32, point: Point) {
        let hook = hooks()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&(pid, point));
        if let Some(hook) = hook {
            hook();
        }
    }

    pub(crate) fn record(pid: u32, signal: nix::sys::signal::Signal) {
        sent()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((pid, signal));
    }

    /// Per pid: (errno, observations still allowed to succeed first).
    fn failing() -> &'static Mutex<HashMap<u32, (i32, usize)>> {
        static FAILING: OnceLock<Mutex<HashMap<u32, (i32, usize)>>> = OnceLock::new();
        FAILING.get_or_init(Default::default)
    }

    /// Make every exit observation of `pid` fail with `errno` (`None` stops).
    pub(crate) fn fail_observations(pid: u32, errno: Option<i32>) {
        let mut failing = failing().lock().unwrap_or_else(|e| e.into_inner());
        match errno {
            Some(errno) => failing.insert(pid, (errno, 0)),
            None => failing.remove(&pid),
        };
    }

    /// Let the next `succeed` observations of `pid` through, then fail every
    /// later one with `errno`.
    pub(crate) fn fail_observations_after(pid: u32, succeed: usize, errno: i32) {
        failing()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(pid, (errno, succeed));
    }

    pub(crate) fn observation_error(pid: u32) -> Option<std::io::Error> {
        let mut failing = failing().lock().unwrap_or_else(|e| e.into_inner());
        let (errno, succeed) = failing.get_mut(&pid)?;
        if *succeed > 0 {
            *succeed -= 1;
            return None;
        }
        Some(std::io::Error::from_raw_os_error(*errno))
    }

    fn held() -> &'static Mutex<std::collections::HashSet<u32>> {
        static HELD: OnceLock<Mutex<std::collections::HashSet<u32>>> = OnceLock::new();
        HELD.get_or_init(Default::default)
    }

    /// While the returned guard lives, every custody reap of `pid`
    /// (abandoned fallback and custodian) reports "not yet" without reaping
    /// and without blocking. Dropping the guard (also on unwind) releases it.
    pub(crate) struct ReapHold(u32);

    pub(crate) fn hold_reaps(pid: u32) -> ReapHold {
        held().lock().unwrap_or_else(|e| e.into_inner()).insert(pid);
        ReapHold(pid)
    }

    impl Drop for ReapHold {
        fn drop(&mut self) {
            held()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.0);
        }
    }

    pub(crate) fn reap_deferred(pid: u32) -> bool {
        held()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&pid)
    }

    /// Group signals issued to `pid` so far.
    pub(crate) fn signals_to(pid: u32) -> usize {
        sent()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(p, _)| *p == pid)
            .count()
    }
}

/// Linux-only: the tests use `/proc`, real-time signals and Linux `waitid`.
#[cfg(all(test, target_os = "linux"))]
#[path = "owned_child_tests.rs"]
mod tests;
