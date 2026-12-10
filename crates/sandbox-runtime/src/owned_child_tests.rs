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
    let pid = child.id();
    assert_eq!(child.reap().expect("reap").code(), Some(3));
    assert_eq!(handle.kill_group(), GroupSignal::Reaped);
    assert_eq!(child.kill_group(), GroupSignal::Reaped);
    assert!(handle.is_reaped());
    assert_eq!(seam::signals_to(pid), 0);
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
    let (tx, rx) = mpsc::channel();
    seam::on(pid, seam::Point::BeforeReap, move || {
        let _ = tx.send(handle.kill_group());
    });
    child.reap().expect("reap");
    assert_eq!(rx.recv().expect("hook ran"), GroupSignal::Sent);
    assert_eq!(seam::signals_to(pid), 1);
    assert!(gone_within(descendant, Duration::from_secs(5)));
    assert_eq!(child.kill_group(), GroupSignal::Reaped);
    assert_eq!(seam::signals_to(pid), 1);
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
    let (result_tx, result_rx) = mpsc::channel();
    let result_rx = std::sync::Arc::new(std::sync::Mutex::new(result_rx));
    let held = result_rx.clone();
    let (at_slot_tx, at_slot_rx) = mpsc::channel();
    let at_slot_rx = std::sync::Mutex::new(at_slot_rx);
    seam::on(pid, seam::Point::BeforeSignal, move || {
        let _ = at_slot_tx.send(());
    });
    seam::on(pid, seam::Point::ReapedInsideSlot, move || {
        let handle = handle.clone();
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
    assert_eq!(seam::signals_to(pid), 0);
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
    let observed = seam::observations_of(pid);
    assert_eq!(handle.kill_group(), GroupSignal::Reaped);
    assert!(child.exited().expect("exited"));
    assert!(child.try_reap().is_err());
    assert!(child.reap().is_err(), "never blocks on a recycled pid");
    child.wait_exited().expect("lost counts as exited");
    assert!(child.finish().is_err());
    drop(child);
    assert_eq!(
        seam::observations_of(pid),
        observed,
        "waitid named a lost pid"
    );
    assert_eq!(seam::signals_to(pid), 0);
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
