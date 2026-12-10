//! Regression coverage for asynchronous test child ownership.
#![cfg(unix)]
#[path = "../../../crates/sandbox-runtime/tests/support/managed_child.rs"]
mod managed_child;
use managed_child::ManagedChild;
use std::path::Path;
use std::process::Command;

fn rust_files(dir: &Path, paths: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, paths);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            paths.push(path);
        }
    }
}

#[test]
fn asynchronous_cli_children_use_the_shared_guard() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut paths = Vec::new();
    for dir in ["apps/cli/tests", "apps/cli/src", "crates"] {
        rust_files(&root.join(dir), &mut paths);
    }
    for path in paths {
        if path.ends_with("child_guard.rs") {
            continue;
        }
        let source = std::fs::read_to_string(&path).unwrap();
        let test_file = path.components().any(|part| part.as_os_str() == "tests")
            || path
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .ends_with("_tests.rs")
            || path.ends_with("test_support.rs")
            || path.ends_with("tests.rs");
        let tests = if test_file {
            source.as_str()
        } else if let Some(start) = source.find("mod tests {") {
            &source[start..]
        } else {
            continue;
        };
        let compact: String = tests.chars().filter(|c| !c.is_whitespace()).collect();
        // Pin the existing non-daemon fixtures, rather than relying on the
        // spelling of a wssp binary path (helpers/wrappers can obscure it).
        // A new zero-argument process spawn in ANY Rust test fails this gate.
        let relative = path.strip_prefix(&root).unwrap().to_str().unwrap();
        let expected = match relative {
            // The Python signal-helper fixture (4b, no wssp binary); the exact
            // wrapper goes through ManagedChild.
            "crates/sandbox-runtime/src/incus/signal_helper_tests.rs" => 1,
            // Bounded-output shell fixtures (streaming excess and exact cap), never wssp.
            "crates/sandbox-runtime/src/incus/client.rs" => 2,
            // Disposable shell/setsid fixtures exercising guest wrappers.
            "crates/sandbox-runtime/src/incus/exec.rs" => 2,
            // Python fixture processes for FIFO/file lifetime tests.
            "crates/sandbox-runtime/src/incus/files.rs" => 2,
            // The channel wrapper run directly against a held-full frame pipe, never wssp.
            "crates/sandbox-runtime/src/incus/channel_shim_tests.rs" => 1,
            // Python credential-helper fixture fed over piped stdin, never wssp.
            "crates/sandbox-runtime/src/credentials_tests.rs" => 1,
            // The credential helper run against a scratch tree (staging scrub), never wssp.
            "crates/sandbox-runtime/src/incus/credentials_tests.rs" => 1,
            // gzip/zstd compressor fixtures for the image validator, never wssp.
            "crates/sandbox-runtime/src/image_validate_tests.rs" => 1,
            // sleep bystanders in process-group isolation tests.
            "crates/sandbox-runtime/src/incus/pty_shim_tests.rs" => 2,
            // The guest sudo helper run locally against a temp tree, never wssp.
            "crates/sandbox-runtime/src/incus/guest_sudo_tests.rs" => 1,
            // The root-grow helper run locally against a temp tree, never wssp.
            "crates/sandbox-runtime/src/incus/root_grow_tests.rs" => 1,
            // The SSH readiness helper run locally against a temp tree, never wssp.
            "crates/sandbox-runtime/src/incus/ssh_ready_tests.rs" => 1,
            // Unprivileged loopback dnsmasq in front of the DNS stub, never wssp.
            "crates/sandbox-runtime/src/incus/dns_stub.rs" => 1,
            // A /bin/sh fake tool for the guard's process-group kill tests, never wssp.
            "apps/cli/src/commands/guard/tools.rs" => 1,
            _ => 0,
        };
        assert_eq!(
            compact.matches(".spawn()").count(),
            expected,
            "asynchronous process spawn inventory changed in {relative}: use ManagedChild::spawn for CLI/daemon children"
        );
    }
}

#[test]
fn drop_kills_and_reaps_on_panic_including_the_process_group() {
    let dir = tempfile::tempdir().unwrap();
    let ready = dir.path().join("ready");
    let mut pid = 0;
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut command = Command::new("sh");
        command
            .args(["-c", "sleep 60 & echo $! > \"$1\"; wait", "sh"])
            .arg(&ready);
        let child = ManagedChild::spawn(&mut command).unwrap();
        pid = child.id();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready.exists() {
            assert!(std::time::Instant::now() < deadline, "child never ready");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("exercise unwinding with a live child");
    }));
    assert!(result.is_err());
    // Output collection must clean descendants before joining pipe readers,
    // even when their leader exits normally. The fallback sleep bounds a
    // regression without leaking an indefinitely blocked fixture.
    let started = std::time::Instant::now();
    let output = ManagedChild::spawn(
        Command::new("sh")
            .args(["-c", "sleep 10 & printf leader"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped()),
    )
    .unwrap()
    .wait_with_output()
    .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"leader");
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    // Linux /proc absence proves the direct child was reaped, not just killed.
    #[cfg(target_os = "linux")]
    {
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "child was not reaped"
        );
        let descendant = std::fs::read_to_string(ready).unwrap();
        let stat = format!("/proc/{}/stat", descendant.trim());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let state = std::fs::read_to_string(&stat).ok();
            // A grandchild zombie belongs to init; it cannot continue running.
            if state
                .as_ref()
                .is_none_or(|s| s.rsplit_once(") ").unwrap().1.starts_with('Z'))
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "descendant survived drop"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

/// `wait` reports the leader's exit without reaping it: the exited leader
/// pins its process-group id, the rest of the group is left alone (a test of
/// what dies with its leader stays honest), and `Drop` then kills what is
/// left of the group and reaps. After that nothing signals the (recyclable)
/// pid or group again, from any handle.
#[test]
fn wait_leaves_the_group_pinned_and_drop_cleans_it_up() {
    use sandbox_runtime::{ChildSignal, GroupSignal};
    let dir = tempfile::tempdir().unwrap();
    let pidfile = dir.path().join("sleeper.pid");
    let mut child = ManagedChild::spawn(
        Command::new("sh")
            .args(["-c", "sleep 60 & echo $! > \"$1\"", "sh"])
            .arg(&pidfile)
            .stdin(std::process::Stdio::null()),
    )
    .unwrap();
    let group = child.handle();
    assert!(child.wait().unwrap().success());
    assert!(child.try_wait().unwrap().is_some_and(|s| s.success()));
    assert!(!group.is_reaped(), "the exited leader still pins its group");
    let sleeper = std::fs::read_to_string(&pidfile).unwrap();
    let sleeper = sleeper.trim();
    // `ps` state of the sleeper: running/sleeping, or a zombie/absent once dead.
    let running = || {
        Command::new("ps")
            .args(["-o", "stat=", "-p", sleeper])
            .output()
            .is_ok_and(|out| {
                let stat = String::from_utf8_lossy(&out.stdout);
                out.status.success() && !stat.trim().is_empty() && !stat.trim().starts_with('Z')
            })
    };
    assert!(running(), "wait left the rest of the group alone");
    // Signals to the exited leader are harmless while it is pinned.
    child.signal(ChildSignal::SIGTERM).unwrap();
    child.kill().unwrap();
    drop(child);
    assert!(group.is_reaped());
    assert_eq!(group.kill_group(), GroupSignal::Reaped);
    assert_eq!(
        group.signal_leader(ChildSignal::SIGKILL),
        GroupSignal::Reaped
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while running() {
        assert!(
            std::time::Instant::now() < deadline,
            "drop left the group member running"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// A non-child is armed for cleanup only by its own published identity,
/// checked after the pidfd is open: a wrong start time leaves an inert
/// guard (the process survives its drop), the right one kills it.
#[cfg(target_os = "linux")]
#[test]
fn a_pinned_process_is_killed_only_under_its_own_identity() {
    use managed_child::{PUBLISH_IDENTITY, Pinned, published_identity, start_ticks};
    let dir = tempfile::tempdir().unwrap();
    let at = dir.path().join("identity");
    let mut sleeper = ManagedChild::spawn(
        Command::new("/bin/sh")
            .arg("-c")
            .arg(format!(
                "wssp_pid=$$ wssp_at=\"$1\"\n{PUBLISH_IDENTITY}\nexec sleep 30\n"
            ))
            .arg("sh")
            .arg(&at)
            .stdin(std::process::Stdio::null()),
    )
    .unwrap();
    // The fixture published itself: exactly its own pid and start time.
    let (pid, start) = published_identity(&at);
    assert_eq!(pid, sleeper.id());
    assert_eq!(Some(start), start_ticks(pid));
    let wrong = Pinned::new(pid, start + 1);
    assert!(!wrong.is_pinned());
    drop(wrong);
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(
        sleeper.try_wait().unwrap().is_none(),
        "an inert guard killed"
    );
    let right = Pinned::new(pid, start);
    assert!(right.is_pinned());
    drop(right);
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(sleeper.wait().unwrap().signal(), Some(9));
}

/// A fixture's group is frozen, then killed member by member, only under its
/// leader's published identity: a wrong identity kills nothing, and a leader
/// that keeps forking cannot slip a member past the cleanup. A bystander
/// outside the group survives.
#[cfg(target_os = "linux")]
#[test]
fn a_fixture_group_dies_only_under_its_leaders_identity() {
    use managed_child::{kill_group, start_ticks};
    let dir = tempfile::tempdir().unwrap();
    let pids = dir.path().join("members");
    // Forks a new member every few milliseconds, all through the cleanup.
    let mut leader = ManagedChild::spawn(
        Command::new("/bin/sh")
            .arg("-c")
            .arg("while :; do sleep 30 & echo $! >> \"$1\"; sleep 0.003; done")
            .arg("sh")
            .arg(&pids)
            .stdin(std::process::Stdio::null()),
    )
    .unwrap();
    let mut bystander = ManagedChild::spawn(
        Command::new("sleep")
            .arg("30")
            .stdin(std::process::Stdio::null()),
    )
    .unwrap();
    let members = || -> Vec<u32> {
        std::fs::read_to_string(&pids)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| line.trim().parse().ok())
            .collect()
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while members().len() < 5 {
        assert!(
            std::time::Instant::now() < deadline,
            "members never started"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let start = start_ticks(leader.id()).unwrap();
    kill_group(leader.id(), start + 1);
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(
        leader.try_wait().unwrap().is_none(),
        "a wrong identity killed"
    );
    kill_group(leader.id(), start);
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(leader.wait().unwrap().signal(), Some(9));
    // Every member the leader ever started is dead (a zombie at most).
    for member in members() {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::fs::read_to_string(format!("/proc/{member}/stat")).is_ok_and(|stat| {
            stat.rsplit_once(") ")
                .is_some_and(|(_, t)| !t.starts_with('Z'))
        }) && std::fs::read_to_string(format!("/proc/{member}/cmdline"))
            .is_ok_and(|line| line.starts_with("sleep\x0030"))
        {
            assert!(
                std::time::Instant::now() < deadline,
                "group member {member} survived"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    assert!(
        bystander.try_wait().unwrap().is_none(),
        "the bystander died"
    );
}
