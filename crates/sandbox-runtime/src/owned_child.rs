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
use std::io;
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus};
use std::sync::{Arc, Mutex, MutexGuard};

use nix::errno::Errno;
use nix::sys::signal::{Signal, killpg};
use nix::sys::wait::{Id, WaitPidFlag, WaitStatus, waitid};
use nix::unistd::Pid;

#[derive(Debug)]
struct Slot {
    pid: u32,
    /// The unreaped child; `None` once reaped. Only the reap empties it, and
    /// every signal holds this lock.
    child: Mutex<Option<Child>>,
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
/// that child is unreaped. It never reaps.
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
        let sent = signal_group_of(self.0.pid, signal);
        drop(child);
        sent
    }

    pub fn is_reaped(&self) -> bool {
        lock(&self.0).is_none()
    }
}

fn signal_group_of(pid: u32, signal: Signal) -> GroupSignal {
    let Some(group) = killable_group(pid, own_process_group()) else {
        return GroupSignal::Refused;
    };
    #[cfg(test)]
    seam::record(pid, signal);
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
    signal_group_of(pid, Signal::SIGKILL)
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
pub(crate) enum ExitState {
    Running,
    /// Exited (zombie): its pid and group stay pinned until it is reaped.
    Exited,
    /// Not (or no longer) our unreaped child (`ECHILD`): already reaped.
    Gone,
}

/// `waitid(P_PID, pid, WEXITED | WNOWAIT [| WNOHANG])`: observes the exit of
/// our own child without reaping it. `block` waits for the exit.
pub(crate) fn exit_state(pid: u32, block: bool) -> io::Result<ExitState> {
    let pid = i32::try_from(pid).map_err(|_| io::Error::from(Errno::EINVAL))?;
    #[cfg(test)]
    seam::observed(u32::try_from(pid).unwrap_or_default());
    let mut flags = WaitPidFlag::WEXITED | WaitPidFlag::WNOWAIT;
    if !block {
        flags |= WaitPidFlag::WNOHANG;
    }
    loop {
        match waitid(Id::Pid(Pid::from_raw(pid)), flags) {
            Ok(WaitStatus::StillAlive) => return Ok(ExitState::Running),
            Ok(_) => return Ok(ExitState::Exited),
            // A signal handler (quiesce, shutdown) interrupted the wait.
            Err(Errno::EINTR) => continue,
            Err(Errno::ECHILD) => return Ok(ExitState::Gone),
            Err(err) => return Err(err.into()),
        }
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
    pub fn spawn(command: &mut Command) -> io::Result<Self> {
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

    /// The child was lost (`ECHILD`): its pid may already be recycled, so
    /// not even `waitid` may name it again.
    fn lost(&self) -> bool {
        self.status.is_none() && self.handle.is_reaped()
    }

    /// Whether the leader has exited, WITHOUT reaping it: the pid and group
    /// stay pinned until [`Self::try_reap`] / [`Self::reap`].
    pub fn exited(&self) -> io::Result<bool> {
        if self.status.is_some() || self.lost() {
            return Ok(true);
        }
        match exit_state(self.id(), false)? {
            ExitState::Running => Ok(false),
            ExitState::Exited => Ok(true),
            ExitState::Gone => {
                self.forget_lost();
                Ok(true)
            }
        }
    }

    /// The kernel no longer knows this child: nothing may signal its pid.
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
        match exit_state(self.id(), false)? {
            ExitState::Running => Ok(None),
            ExitState::Exited => self.reap_exited().map(Some),
            ExitState::Gone => {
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
        if exit_state(self.id(), true)? == ExitState::Gone {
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
    /// Reap a leader that already exited (no zombie); never blocks.
    fn drop(&mut self) {
        let _ = self.try_reap();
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

    fn observations() -> &'static Mutex<HashMap<u32, usize>> {
        static OBSERVED: OnceLock<Mutex<HashMap<u32, usize>>> = OnceLock::new();
        OBSERVED.get_or_init(Default::default)
    }

    pub(crate) fn observed(pid: u32) {
        *observations()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(pid)
            .or_insert(0) += 1;
    }

    /// `waitid` observations of `pid` so far.
    pub(crate) fn observations_of(pid: u32) -> usize {
        observations()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pid)
            .copied()
            .unwrap_or(0)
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

#[cfg(test)]
#[path = "owned_child_tests.rs"]
mod tests;
