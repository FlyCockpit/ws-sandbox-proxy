//! Custody of a PTY leader whose exit cannot be observed: never reaped before
//! its group is killed (the group id would be free for reuse while
//! descendants that ignore SIGHUP still hold the tty), never dropped out of
//! custody, for an exit, a classic signal and a real-time signal.

use super::*;
use crate::owned_child::{ExitState, exit_state, seam};
use std::path::Path;
use std::thread;

/// A setsid PTY leader whose descendant ignores SIGHUP and outlives it,
/// ended by `end`. Returns the child, the leader pid and the descendant.
fn leader(dir: &Path, end: &str) -> (IncusPtyChild, u32, u32) {
    // As every production PTY spawn does (`pre::spawn_pty`, host PTYs).
    crate::owned_child::custody::ensure_started().expect("custodian");
    let pair = portable_pty::native_pty_system()
        .openpty(portable_pty::PtySize {
            rows: 24,
            cols: 80,
            pixel_width: 0,
            pixel_height: 0,
        })
        .expect("openpty");
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let pid_file = dir.join(format!("descendant-{n}"));
    let mut command = portable_pty::CommandBuilder::new("/bin/sh");
    command.args([
        "-c",
        &format!(
            "trap '' HUP; sleep 30 & echo $! > '{}'; {end}",
            pid_file.display()
        ),
    ]);
    let child = pair.slave.spawn_command(command).expect("spawn");
    drop(pair.slave);
    let pid = child.process_id().expect("pid");
    let deadline = Instant::now() + Duration::from_secs(5);
    let descendant = loop {
        if let Some(pid) = std::fs::read_to_string(&pid_file)
            .ok()
            .and_then(|text| text.trim().parse::<u32>().ok())
        {
            break pid;
        }
        assert!(Instant::now() < deadline, "descendant never started");
        thread::sleep(POLL);
    };
    while exit_state(pid, false).expect("observe") != ExitState::Exited {
        assert!(Instant::now() < deadline, "leader never exited");
        thread::sleep(POLL);
    }
    let child = IncusPtyChild {
        child,
        master: Some(pair.master),
        tty: None,
        reaped: None,
        group_killed: false,
    };
    (child, pid, descendant)
}

/// Present at all (a zombie counts: still unreaped).
fn exists(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

/// Present and not a zombie.
fn alive(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .is_some_and(|state| state != "Z" && state != "X")
    })
}

/// Dead within a bound (its reaper, init, may still be collecting it).
fn gone(pid: u32) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    while alive(pid) {
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(POLL);
    }
    true
}

fn ends() -> Vec<(String, Option<i32>)> {
    let rt = libc::SIGRTMIN() + 2;
    vec![
        ("exit 3".to_string(), Some(3)),
        ("kill -TERM $$".to_string(), None),
        (format!("kill -{rt} $$"), None),
    ]
}

#[test]
fn an_unobservable_leader_is_not_reaped_before_its_group_is_killed() {
    // PTY tests share the process-wide descriptor baseline.
    let _serial = crate::incus::pty_shim_tests::lock();
    let dir = crate::scratch::ScratchDir::new("pty-custody");
    for (end, code) in ends() {
        // `succeed` 0: the first observation fails; 1: the second one,
        // inside `kill_group`, fails after `try_reap` saw the exit.
        for succeed in [0, 1] {
            let (mut child, pid, descendant) = leader(dir.path(), &end);
            seam::fail_observations_after(pid, succeed, libc::EIO);
            assert_eq!(
                child.try_reap(),
                None,
                "{end} ({succeed}): reaped unobserved"
            );
            assert!(
                exists(pid),
                "{end} ({succeed}): leader reaped before the group kill"
            );
            assert!(
                alive(descendant),
                "{end} ({succeed}): descendant signalled unobserved"
            );
            assert!(
                !child.group_killed,
                "{end} ({succeed}): signalled unobserved"
            );
            seam::fail_observations(pid, None);
            assert_eq!(child.try_reap(), Some(code), "{end} ({succeed})");
            assert!(
                child.group_killed,
                "{end} ({succeed}): reaped without the group kill"
            );
            assert!(
                gone(descendant),
                "{end} ({succeed}): descendant outlived the session"
            );
            assert!(!exists(pid), "{end} ({succeed}): zombie left");
        }
    }
}

#[test]
fn a_dropped_unobservable_session_stays_in_custody_until_killed_and_reaped() {
    let _serial = crate::incus::pty_shim_tests::lock();
    let dir = crate::scratch::ScratchDir::new("pty-custody-drop");
    let rt = libc::SIGRTMIN() + 2;
    let (child, pid, descendant) = leader(dir.path(), &format!("kill -{rt} $$"));
    seam::fail_observations(pid, Some(libc::EIO));
    // The bounded terminate cannot observe the leader: custody passes on.
    drop(child);
    thread::sleep(Duration::from_millis(200));
    assert!(exists(pid), "dropped session reaped before its group kill");
    assert!(alive(descendant), "descendant killed while unobservable");
    seam::fail_observations(pid, None);
    // No further call by anyone: the custodian kills, then reaps.
    assert!(gone(descendant), "descendant outlived the dropped session");
    let deadline = Instant::now() + Duration::from_secs(10);
    while exists(pid) {
        assert!(
            Instant::now() < deadline,
            "dropped session left as a zombie"
        );
        thread::sleep(POLL);
    }
}
