//! `xtask leak-check` black-box: it passes a clean command's status through,
//! and fails, names and kills every process the command left behind, also
//! one detached with `setsid`, one with a non-UTF-8 name, and one whose main
//! thread exited while another thread runs; an interrupted check still
//! kills what it started.
#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn leak_check(script: &str, dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_xtask"));
    command
        .args([
            "leak-check",
            "--grace",
            "1",
            "--",
            "/bin/sh",
            "-c",
            script,
            "sh",
        ])
        .arg(dir)
        .stdin(Stdio::null());
    command
}

fn run(script: &str, dir: &Path) -> Output {
    leak_check(script, dir).output().expect("run xtask")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The pid the script wrote to `<dir>/leak.pid`, once it is there.
fn leaked_pid(dir: &Path) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(pid) = std::fs::read_to_string(dir.join("leak.pid"))
            .ok()
            .and_then(|pid| pid.trim().parse().ok())
        {
            return pid;
        }
        assert!(Instant::now() < deadline, "the script never wrote its pid");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Whether `pid` still runs a command line containing `marker`: a zombie
/// has none, and a recycled pid runs something else.
fn still_runs(pid: u32, marker: &str) -> bool {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .is_ok_and(|line| text(&line).replace('\0', " ").contains(marker))
}

/// A scratch directory, removed at drop (no extra dev-dependency).
struct Scratch(std::path::PathBuf);
impl Scratch {
    fn new() -> Self {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "wssp-leak-check-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_clean_command_passes_with_its_own_status() {
    let dir = Scratch::new();
    let out = run("exit 0", dir.path());
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(!text(&out.stderr).contains("leak-check"));
    let out = run("exit 3", dir.path());
    assert_eq!(out.status.code(), Some(3));
    // A child that ends on its own within the grace is no leak.
    let out = run("(sleep 0.3 &) ; exit 0", dir.path());
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
}

#[test]
fn a_detached_leftover_fails_the_check_and_is_killed() {
    let dir = Scratch::new();
    let out = run(
        "setsid sleep 37 </dev/null >/dev/null 2>&1 & echo $! > \"$1/leak.pid\"",
        dir.path(),
    );
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("outlived"), "{stderr}");
    assert!(stderr.contains("sleep 37"), "{stderr}");
    assert!(!still_runs(leaked_pid(dir.path()), "sleep 37"));
    // The command's own failure wins over the leak.
    let out = run(
        "setsid sleep 38 </dev/null >/dev/null 2>&1 & echo $! > \"$1/leak.pid\"; exit 5",
        dir.path(),
    );
    assert_eq!(out.status.code(), Some(5));
    assert!(text(&out.stderr).contains("sleep 38"));
    assert!(!still_runs(leaked_pid(dir.path()), "sleep 38"));
}

#[test]
fn a_leftover_with_a_non_utf8_name_is_still_found() {
    let dir = Scratch::new();
    let out = run(
        "setsid python3 -c 'import ctypes, time; ctypes.CDLL(None).prctl(15, b\"\\xff\\xfeleak\", 0, 0, 0); time.sleep(39)' </dev/null >/dev/null 2>&1 & echo $! > \"$1/leak.pid\"; sleep 0.5",
        dir.path(),
    );
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("time.sleep(39)"), "{stderr}");
    assert!(!still_runs(leaked_pid(dir.path()), "time.sleep(39)"));
}

#[test]
fn a_zombie_leader_with_a_live_thread_is_a_leak() {
    let dir = Scratch::new();
    let out = run(
        "setsid python3 -c 'import ctypes, threading, time\nthreading.Thread(target=time.sleep, args=(41,)).start()\nctypes.CDLL(None).pthread_exit(None)' </dev/null >/dev/null 2>&1 & echo $! > \"$1/leak.pid\"; sleep 0.5",
        dir.path(),
    );
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("outlived"), "{stderr}");
    let pid = leaked_pid(dir.path());
    let threads = std::fs::read_dir(format!("/proc/{pid}/task")).map_or(0, |t| t.count());
    assert!(threads <= 1, "a thread of the leaked process survived");
}

#[test]
fn an_interrupted_check_kills_what_it_started() {
    let dir = Scratch::new();
    let mut check = leak_check(
        "setsid sleep 43 </dev/null >/dev/null 2>&1 & echo $! > \"$1/leak.pid\"; exec sleep 44",
        dir.path(),
    )
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
    let pid = leaked_pid(dir.path());
    // The pid is written before `setsid` has exec'd the sleeper.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !still_runs(pid, "sleep 43") {
        assert!(Instant::now() < deadline, "the sleeper never started");
        std::thread::sleep(Duration::from_millis(10));
    }
    // Our own unreaped child: its pid cannot be recycled yet.
    assert!(
        Command::new("kill")
            .args(["-TERM", &check.id().to_string()])
            .status()
            .unwrap()
            .success()
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = check.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "the interrupted check hung");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(128 + 15));
    assert!(!still_runs(pid, "sleep 43"));
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut check.stderr.take().unwrap(), &mut stderr).unwrap();
    assert!(stderr.contains("sleep 43"), "{stderr}");
}

/// A shutdown signal while the check waits out its grace (the command has
/// already exited) ends it at once, as interrupted, and still kills.
#[test]
fn a_signal_during_the_grace_kills_at_once_and_reports_the_signal() {
    for (signal, number) in [("INT", 2), ("TERM", 15), ("HUP", 1)] {
        let dir = Scratch::new();
        let mut check = Command::new(env!("CARGO_BIN_EXE_xtask"));
        check
            .args(["leak-check", "--grace", "60", "--", "/bin/sh", "-c"])
            .arg("setsid sleep 47 </dev/null >/dev/null 2>&1 & echo $! > \"$1/leak.pid\"; touch \"$1/exited\"")
            .arg("sh")
            .arg(dir.path())
            .stdin(Stdio::null())
            .stderr(Stdio::piped());
        let mut check = check.spawn().unwrap();
        let pid = leaked_pid(dir.path());
        let deadline = Instant::now() + Duration::from_secs(10);
        while !dir.path().join("exited").exists() {
            assert!(Instant::now() < deadline, "the command never finished");
            std::thread::sleep(Duration::from_millis(10));
        }
        // Let the check reap the command and enter its grace.
        std::thread::sleep(Duration::from_millis(300));
        let started = Instant::now();
        // Our own unreaped child: its pid cannot be recycled yet.
        assert!(
            Command::new("kill")
                .args([&format!("-{signal}"), &check.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        let status = loop {
            if let Some(status) = check.try_wait().unwrap() {
                break status;
            }
            assert!(
                started.elapsed() < Duration::from_secs(15),
                "{signal}: the check waited out its grace"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(status.code(), Some(128 + number), "{signal}");
        assert!(!still_runs(pid, "sleep 47"), "{signal}");
    }
}
