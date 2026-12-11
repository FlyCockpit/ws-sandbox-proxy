use super::*;
use std::io::{BufRead, BufReader};
use std::os::unix::process::CommandExt;
use std::process::Stdio;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

fn spawn(script: &str) -> HostChild {
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", script])
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    HostChild::spawn(&mut command).expect("spawn")
}

fn wait_exited(child: &HostChild) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !child.exited().expect("observe exit") {
        assert!(Instant::now() < deadline, "leader did not exit");
        thread::sleep(Duration::from_millis(5));
    }
}

/// A live (non-zombie) process `pid`.
fn alive(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|stat| {
            stat.rsplit_once(')')
                .and_then(|(_, rest)| rest.split_whitespace().next().map(str::to_owned))
        })
        .is_some_and(|state| state != "Z" && state != "X")
}

fn gone_within(pid: u32, bound: Duration) -> bool {
    let deadline = Instant::now() + bound;
    while alive(pid) {
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(10));
    }
    true
}

/// Leader exits at once; a descendant in its group keeps running and holds
/// stdout. Returns the descendant's pid.
fn leader_with_descendant() -> (HostChild, u32) {
    let mut child = spawn("sleep 30 & echo $!; exec >&-; exit 0");
    let mut line = String::new();
    BufReader::new(child.stdout().take().expect("stdout"))
        .read_line(&mut line)
        .expect("descendant pid");
    (child, line.trim().parse().expect("pid"))
}

#[test]
fn a_reaped_child_is_never_signalled() {
    let mut child = spawn("exit 3");
    let handle = child.handle();
    assert_eq!(child.reap().expect("reap").code(), Some(3));
    assert_eq!(handle.kill_group(), GroupSignal::Reaped);
    assert_eq!(child.kill_group(), GroupSignal::Reaped);
    assert!(handle.is_reaped());
    assert_eq!(handle.0.group_signals.load(Ordering::Relaxed), 0);
}

#[test]
fn exit_is_observed_without_reaping_so_the_group_stays_pinned() {
    let (mut child, descendant) = leader_with_descendant();
    wait_exited(&child);
    // Still unreaped: the zombie pins pid and group, so the kill is the
    // group's, and it reaches the descendant left behind.
    assert!(!child.handle().is_reaped());
    assert_eq!(child.kill_group(), GroupSignal::Sent);
    assert!(gone_within(descendant, Duration::from_secs(5)));
    assert_eq!(
        child.try_reap().expect("reap").map(|s| s.code()),
        Some(Some(0))
    );
    assert_eq!(child.kill_group(), GroupSignal::Reaped);
}

/// The reuse window: exit observed, reap about to start. A signal there is
/// still sound (zombie), and the reap that follows ends all signalling.
#[test]
fn a_signal_in_the_window_before_the_reap_hits_only_the_pinned_group() {
    let (mut child, descendant) = leader_with_descendant();
    let pid = child.id();
    let handle = child.handle();
    let signaller = handle.clone();
    let (tx, rx) = mpsc::channel();
    seam::on(pid, seam::Point::BeforeReap, move || {
        let _ = tx.send(signaller.kill_group());
    });
    child.reap().expect("reap");
    assert_eq!(rx.recv().expect("hook ran"), GroupSignal::Sent);
    assert_eq!(handle.0.group_signals.load(Ordering::Relaxed), 1);
    assert!(gone_within(descendant, Duration::from_secs(5)));
    assert_eq!(child.kill_group(), GroupSignal::Reaped);
    assert_eq!(handle.0.group_signals.load(Ordering::Relaxed), 1);
}

/// A signaller racing the reap waits for it and then sees the reap:
/// nothing is sent to a pid that may already be recycled. The signaller is
/// proven to be at the slot (BeforeSignal) and still without a result while
/// the reap holds the slot.
#[test]
fn a_signal_racing_the_reap_waits_for_it_and_sends_nothing() {
    let mut child = spawn("exit 0");
    let pid = child.id();
    let handle = child.handle();
    let signaller = handle.clone();
    let (result_tx, result_rx) = mpsc::channel();
    let result_rx = std::sync::Arc::new(std::sync::Mutex::new(result_rx));
    let held = result_rx.clone();
    let (at_slot_tx, at_slot_rx) = mpsc::channel();
    let at_slot_rx = std::sync::Mutex::new(at_slot_rx);
    seam::on(pid, seam::Point::BeforeSignal, move || {
        let _ = at_slot_tx.send(());
    });
    seam::on(pid, seam::Point::ReapedInsideSlot, move || {
        let handle = signaller.clone();
        let result_tx = result_tx.clone();
        thread::spawn(move || {
            let _ = result_tx.send(handle.kill_group());
        });
        at_slot_rx
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(10))
            .expect("signaller reached the slot");
        // Blocked on the slot this reap holds: no result yet.
        thread::sleep(Duration::from_millis(20));
        assert!(
            held.lock().unwrap().try_recv().is_err(),
            "the signal did not wait for the reap"
        );
    });
    wait_exited(&child);
    child.reap().expect("reap");
    assert_eq!(
        result_rx
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .expect("signaller"),
        GroupSignal::Reaped
    );
    assert_eq!(handle.0.group_signals.load(Ordering::Relaxed), 0);
}

/// A lost child (`ECHILD`: reaped behind its owner's back) empties the slot
/// and is never named again, not even by `waitid`.
#[test]
fn a_lost_child_is_never_signalled_or_waited_for_again() {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", "exit 0"]);
    let mut child = HostChild::spawn(&mut command).expect("spawn");
    let pid = child.id();
    let handle = child.handle();
    // Steal the reap, as a wildcard reaper would.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < deadline, "child did not exit");
        if let Ok(nix::sys::wait::WaitStatus::Exited(..)) = nix::sys::wait::waitid(
            nix::sys::wait::Id::Pid(nix::unistd::Pid::from_raw(pid as i32)),
            nix::sys::wait::WaitPidFlag::WEXITED | nix::sys::wait::WaitPidFlag::WNOHANG,
        ) {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(child.exited().expect("exited"), "lost counts as exited");
    assert!(handle.is_reaped(), "the slot is emptied");
    // From here on the pid may be recycled: nothing names it again.
    let observed = handle.0.observations.load(Ordering::Relaxed);
    assert!(observed > 0, "the ECHILD observation was recorded");
    assert_eq!(handle.kill_group(), GroupSignal::Reaped);
    assert!(child.exited().expect("exited"));
    assert!(child.try_reap().is_err());
    assert!(child.reap().is_err(), "never blocks on a recycled pid");
    child.wait_exited().expect("lost counts as exited");
    assert!(child.finish().is_err());
    drop(child);
    assert_eq!(
        handle.0.observations.load(Ordering::Relaxed),
        observed,
        "waitid named a lost pid"
    );
    assert_eq!(handle.0.group_signals.load(Ordering::Relaxed), 0);
}

#[test]
fn dropping_an_exited_child_reaps_it() {
    let child = spawn("exit 0");
    let handle = child.handle();
    wait_exited(&child);
    drop(child);
    assert!(handle.is_reaped());
    assert_eq!(handle.kill_group(), GroupSignal::Reaped);
}

#[test]
fn try_reap_leaves_a_running_child_unreaped() {
    let mut child = spawn("sleep 30");
    assert!(child.try_reap().expect("try_reap").is_none());
    assert!(child.exit_status().expect("exit_status").is_none());
    assert_eq!(child.kill_group(), GroupSignal::Sent);
    assert!(child.reap().expect("reap").code().is_none());
}

#[test]
fn group_scoping_refuses_init_the_daemon_and_its_own_group() {
    let own = own_process_group();
    for pid in [0, 1, std::process::id()] {
        assert_eq!(killable_group(pid, own), None, "pid {pid}");
    }
    if let Some(group) = own {
        assert_eq!(killable_group(group, own), None, "own group");
    }
    let child = std::process::id() + 1;
    assert_eq!(
        killable_group(child, Some(child + 1)),
        i32::try_from(child).ok()
    );
}

/// A leader that terminates by itself: a plain exit, a classic signal, or a
/// real-time signal (`SIGRTMIN+2`, which nix's `Signal` cannot represent).
/// Each case is (label, script, expected exit code, expected signal).
fn terminations() -> Vec<(&'static str, String, Option<i32>, Option<i32>)> {
    let rt = libc::SIGRTMIN() + 2;
    vec![
        ("exit", "exit 7".to_string(), Some(7), None),
        (
            "SIGTERM",
            "kill -TERM $$; sleep 5".to_string(),
            None,
            Some(libc::SIGTERM),
        ),
        (
            "SIGRTMIN+2",
            format!("kill -{rt} $$; sleep 5"),
            None,
            Some(rt),
        ),
    ]
}

fn assert_status(label: &str, status: ExitStatus, code: Option<i32>, signal: Option<i32>) {
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(status.code(), code, "{label}: exit code");
    assert_eq!(status.signal(), signal, "{label}: terminating signal");
}

fn assert_reaped(label: &str, pid: u32, handle: &GroupHandle) {
    assert!(handle.is_reaped(), "{label}: slot still holds the child");
    assert_eq!(handle.kill_group(), GroupSignal::Reaped, "{label}");
    assert!(
        !std::path::Path::new(&format!("/proc/{pid}")).exists(),
        "{label}: zombie left behind"
    );
}

#[test]
fn any_termination_including_a_real_time_signal_is_observed_and_reaped_on_every_path() {
    for (label, script, code, signal) in terminations() {
        // The observer itself: blocking and polling.
        let mut child = spawn(&script);
        assert_eq!(
            exit_state(child.id(), true).expect("observe"),
            ExitState::Exited,
            "{label}: blocking observation"
        );
        assert!(child.exited().expect("exited"), "{label}");
        assert!(!child.handle().is_reaped(), "{label}: observed, not reaped");
        // The full status, still without reaping: the same as the reap's.
        let observed = child.exit_status().expect("exit_status").expect("exited");
        assert_status(label, observed, code, signal);
        assert!(
            !child.handle().is_reaped(),
            "{label}: status read, not reaped"
        );
        let (pid, handle) = (child.id(), child.handle());
        assert_status(
            label,
            child.try_reap().expect("try_reap").expect("terminated"),
            code,
            signal,
        );
        assert_reaped(label, pid, &handle);
        assert_eq!(
            child.exit_status().expect("kept"),
            Some(observed),
            "{label}"
        );
        assert_eq!(
            exit_state(pid, false).expect("gone"),
            ExitState::Gone,
            "{label}"
        );

        // `finish` (collect_output) and `reap`.
        let mut child = spawn(&script);
        let (pid, handle) = (child.id(), child.handle());
        assert_status(label, child.finish().expect("finish"), code, signal);
        assert_reaped(label, pid, &handle);
        let mut child = spawn(&script);
        let (pid, handle) = (child.id(), child.handle());
        assert_status(label, child.reap().expect("reap"), code, signal);
        assert_reaped(label, pid, &handle);

        // `Drop` of a terminated leader.
        let child = spawn(&script);
        let (pid, handle) = (child.id(), child.handle());
        wait_exited(&child);
        drop(child);
        assert_reaped(label, pid, &handle);
    }
}

#[test]
fn an_observation_error_keeps_custody_until_an_observation_succeeds() {
    let mut child = spawn("exit 4");
    let (pid, handle) = (child.id(), child.handle());
    seam::fail_observations(pid, Some(libc::EIO));
    // Terminated by now or soon: an error must never read as "gone".
    thread::sleep(Duration::from_millis(50));
    for _ in 0..3 {
        assert!(child.try_reap().is_err());
        assert!(child.exited().is_err());
        assert!(child.wait_exited().is_err());
        assert!(child.finish().is_err());
        assert!(
            !handle.is_reaped(),
            "an observation error released the slot"
        );
    }
    seam::fail_observations(pid, None);
    assert_eq!(child.reap().expect("reap").code(), Some(4));
    assert_reaped("after the error", pid, &handle);
}

#[test]
fn the_abandoned_child_fallback_kills_the_group_then_reaps() {
    let (mut child, descendant) = leader_with_descendant();
    let (pid, handle) = (child.id(), child.handle());
    seam::fail_observations(pid, Some(libc::EIO));
    // The owner still holds the child but cannot observe it: its own reap
    // fails, so only the registry fallback below may settle it.
    assert!(child.try_reap().is_err());
    assert!(!handle.is_reaped());
    let deadline = Instant::now() + Duration::from_secs(5);
    while !handle.kill_and_reap_abandoned() {
        assert!(Instant::now() < deadline, "abandoned child never reaped");
        thread::sleep(Duration::from_millis(5));
    }
    seam::fail_observations(pid, None);
    let sent = handle.0.group_signals.load(Ordering::Relaxed);
    assert!(sent >= 1, "reaped without the group kill");
    assert_reaped("abandoned", pid, &handle);
    assert!(
        gone_within(descendant, Duration::from_secs(5)),
        "the group kill missed the descendant"
    );
    assert!(
        handle.kill_and_reap_abandoned(),
        "an empty slot stays released"
    );
    assert_eq!(
        handle.0.group_signals.load(Ordering::Relaxed),
        sent,
        "a signal after the reap"
    );
    // The owner learns the child was reaped elsewhere; nothing is adopted.
    assert!(child.try_reap().is_err());
    drop(child);
}

/// Custody survives the owner: a HostChild dropped while its exit cannot be
/// observed (running, or already a zombie) passes to the process-wide
/// custodian, which reaps it with no further call by anyone.
#[test]
fn an_owner_dropping_an_unobservable_child_hands_it_to_the_custodian() {
    for exited_first in [false, true] {
        let script = if exited_first {
            "exit 0"
        } else {
            "sleep 0.3; exit 0"
        };
        let child = spawn(script);
        let (pid, handle) = (child.id(), child.handle());
        if exited_first {
            wait_exited(&child);
        }
        seam::fail_observations(pid, Some(libc::EIO));
        drop(child);
        if !exited_first {
            assert!(alive(pid), "custody must not kill a running child");
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while std::path::Path::new(&format!("/proc/{pid}")).exists() {
            assert!(
                Instant::now() < deadline,
                "exited_first {exited_first}: dropped child left as a zombie"
            );
            thread::sleep(Duration::from_millis(10));
        }
        assert!(handle.is_reaped(), "reaped inside the slot");
        assert_eq!(handle.kill_group(), GroupSignal::Reaped);
        seam::fail_observations(pid, None);
    }
}

/// The custodian runs before any child exists: a spawn whose custodian
/// cannot start is refused before the program runs (so no child can ever be
/// abandoned without a reaper), and a later spawn recovers.
#[test]
fn a_spawn_is_refused_before_the_program_runs_when_the_custodian_cannot_start() {
    let dir = crate::scratch::ScratchDir::new("custody-refused");
    let marker = dir.path().join("ran");
    let script = format!("touch '{}'", marker.display());
    custody::REFUSE_START.with(|refuse| refuse.set(true));
    let mut command = Command::new("/bin/sh");
    command.args(["-c", &script]);
    assert!(HostChild::spawn(&mut command).is_err(), "spawn admitted");
    custody::REFUSE_START.with(|refuse| refuse.set(false));
    thread::sleep(Duration::from_millis(100));
    assert!(!marker.exists(), "the refused program ran");
    let mut child = spawn(&script);
    assert_eq!(child.reap().expect("reap").code(), Some(0));
    assert!(marker.exists());
}
