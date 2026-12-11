//! Tunnel manager tests with a stand-in client: a Python script speaking the
//! client's `--state-dir … daemon` contract (newline JSON on `daemon.sock`,
//! exit 3 for a gone tunnel). The token picks its behaviour.

use super::*;
use crate::sandbox_relay::test_support::install_executable;
use sandbox_runtime::FakeRuntime;

const FAKE_CLIENT: &str = r#"#!/usr/bin/env python3
import ctypes, json, os, socket, sys
# Like the real client: non-dumpable, so its /proc/<pid> is owned by root.
ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)
state = sys.argv[sys.argv.index("--state-dir") + 1]
os.makedirs(state, mode=0o700, exist_ok=True)
token = os.environ.get("TUNNEL_TOKEN", "")
with open(os.path.join(state, "seen.json"), "w") as f:
    json.dump({"argv": sys.argv, "target": os.environ.get("TUNNEL_TARGET_HOST"),
               "server": os.environ.get("TUNNEL_SERVER"), "token_set": bool(token),
               "env_keys": sorted(os.environ.keys()), "path": os.environ.get("PATH")}, f)
if "exitthree" in token:
    sys.exit(3)
if "crash" in token:
    sys.exit(1)
path = os.path.join(state, "daemon.sock")
try:
    os.unlink(path)
except FileNotFoundError:
    pass
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(path)
srv.listen(4)
ports = []
while True:
    conn, _ = srv.accept()
    f = conn.makefile("rw")
    line = f.readline()
    req = json.loads(line)
    if req["type"] == "expose" and "experr" in token:
        f.write(json.dumps({"type": "error", "message": "declaration failed"}) + "\n")
        f.flush()
        conn.close()
        continue
    if req["type"] == "expose":
        ports = req["ports"]
        with open(os.path.join(state, "ports.json"), "w") as p:
            json.dump(ports, p)
    status = {"state": "connected" if ports else "connecting", "tunnel_id": "abc123def4",
              "ports": [{"port": p, "connected": "pending" not in token} for p in ports]}
    f.write(json.dumps({"type": "status", "status": status}) + "\n")
    f.flush()
    conn.close()
"#;

/// The longest `sun_path` an AF_UNIX socket can bind (108 bytes with the NUL).
const MAX_SOCKET_PATH: usize = 107;
/// A production sandbox id is a 24-character cuid2; the tests' are shorter.
const LONGEST_TEST_SANDBOX_ID: usize = 24;

#[test]
fn non_dumpable_daemon_offers_preview_tunnels() {
    const CHILD: &str = "WSSP_TEST_NON_DUMPABLE_TUNNEL";
    if std::env::var_os(CHILD).is_some() {
        crate::tunnel_client_exec::remember_exec_security();
        crate::sandbox_relay::credentials::harden_process().unwrap();
        assert!(!nix::sys::prctl::get_dumpable().unwrap());
        if rustix::process::geteuid().as_raw() != 0 {
            assert_eq!(
                std::fs::read("/proc/self/auxv").unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
        }
        let client = std::env::current_exe().unwrap();
        let client_sha256 = file_sha256(&client).unwrap();
        let state_dir = tempfile::tempdir().unwrap();
        let manager = TunnelManager::start(
            Some(TunnelSettings {
                client,
                client_sha256: client_sha256.clone(),
                max_tunnels: 1,
                allow_for_others: false,
            }),
            Arc::new(FakeRuntime::new()),
            state_dir.path(),
            Arc::new(|_: &str| LeaseHere::Unknown),
        )
        .expect("a hardened daemon should advertise its verified tunnel client");
        assert_eq!(manager.capability().client_sha256, client_sha256);
        return;
    }
    let runtime_dir = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/dev/shm")
        .unwrap();
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "sandbox_relay::tunnel::tests::non_dumpable_daemon_offers_preview_tunnels",
        ])
        .env(CHILD, "1")
        .env("XDG_RUNTIME_DIR", runtime_dir.path())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    assert!(
        result.status.success() && stdout.contains("1 passed"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

struct Fixture {
    _dir: tempfile::TempDir,
    _run: tempfile::TempDir,
    key: String,
    base: PathBuf,
    /// Sandboxes whose lease here has lapsed.
    lapsed: Arc<Mutex<std::collections::HashSet<String>>>,
    /// Sandboxes with no lease row here at all.
    absent: Arc<Mutex<std::collections::HashSet<String>>>,
    runtime: Arc<FakeRuntime>,
    manager: Arc<TunnelManager>,
}

/// Threads that fork and exec `true` without pause until dropped (also when
/// the test panics).
struct Forkers {
    stop: Arc<std::sync::atomic::AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Drop for Forkers {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// Forced race for `install_executable`: other threads fork and exec without
/// pause while stand-ins are installed and executed at once, as the parallel
/// tunnel tests do. A stand-in written by this process (`std::fs::write`, as
/// this fixture did) fails here with ETXTBSY.
#[test]
fn a_stand_in_executes_at_once_while_other_threads_fork() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let forks = Arc::new(AtomicUsize::new(0));
    let started = Arc::new(std::sync::Barrier::new(3));
    let mut forkers = Forkers {
        stop: Arc::new(AtomicBool::new(false)),
        threads: Vec::new(),
    };
    for _ in 0..2 {
        let (stop, forks, started) = (forkers.stop.clone(), forks.clone(), started.clone());
        forkers.threads.push(std::thread::spawn(move || {
            started.wait();
            while !stop.load(Ordering::Relaxed) {
                if std::process::Command::new("true").status().is_ok() {
                    forks.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }
    started.wait();
    let dir = tempfile::tempdir().unwrap();
    let mut failures = Vec::new();
    // The race is a precondition, not a throughput assertion: stand-ins are
    // installed until at least 200 ran AND at least 50 of them overlapped a
    // concurrent fork (the fork counter moved between that install and its
    // exec finishing); a loaded host only takes longer. Bounded, so forkers
    // that never overlap fail clearly instead of hanging.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(300);
    let (mut i, mut raced) = (0, 0);
    while i < 200 || raced < 50 {
        assert!(
            std::time::Instant::now() < deadline,
            "only {raced} of {i} installs overlapped a concurrent fork"
        );
        let forked = forks.load(Ordering::SeqCst);
        let path = dir.path().join(format!("stand-in-{i}"));
        install_executable(&path, "#!/bin/sh\nexit 0\n", 0o555);
        match std::process::Command::new(&path).status() {
            Ok(status) if status.success() => {}
            other => failures.push(format!("{i}: {other:?}")),
        }
        if forks.load(Ordering::SeqCst) != forked {
            raced += 1;
        }
        i += 1;
    }
    drop(forkers);
    assert!(
        failures.is_empty(),
        "stand-ins that did not run: {failures:?}"
    );
}

fn fixture(tamper: bool) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let client = dir.path().join("tunnel-client");
    // Installed, never written by this process: a concurrent fork would
    // keep a write descriptor and the client's exec fail with ETXTBSY.
    install_executable(&client, FAKE_CLIENT, 0o555);
    let mut sha = file_sha256(&client).unwrap();
    if tamper {
        sha = "0".repeat(64);
    }
    // Unique per fixture: a sweep never touches another test's clients.
    let key = node_key(dir.path());
    // The stand-in for `$XDG_RUNTIME_DIR` (`/run/user/<uid>` in production):
    // short and private, NOT under `TMPDIR`, because each client's
    // `daemon.sock` lives below it and an AF_UNIX path holds at most 107
    // bytes. Under a long `TMPDIR` (`~/orch/<run>/tmp` on the Halos) the
    // socket could not be bound and the client stayed Connecting.
    let run = tempfile::Builder::new()
        .prefix("wssp-tun-")
        .tempdir_in("/tmp")
        .unwrap();
    let base = node_base(run.path(), &key);
    let longest_socket = base
        .join("x".repeat(LONGEST_TEST_SANDBOX_ID))
        .join(STATE_SUBDIR)
        .join("daemon.sock");
    assert!(
        longest_socket.as_os_str().len() <= MAX_SOCKET_PATH,
        "the fixture's client sockets must fit an AF_UNIX path: {}",
        longest_socket.display()
    );
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&base)
        .unwrap();
    let runtime = Arc::new(FakeRuntime::new());
    let lapsed = Arc::new(Mutex::new(std::collections::HashSet::<String>::new()));
    // Held here: "foreign-*" sandboxes are another user's, "gone-*" (and
    // lapsed ones) are not held by this host; the rest are the owner's.
    let absent = Arc::new(Mutex::new(std::collections::HashSet::<String>::new()));
    let held = lapsed.clone();
    let missing = absent.clone();
    let holder: Holder = Arc::new(move |sandbox_id: &str| {
        if sandbox_id.starts_with("gone-") || missing.lock().unwrap().contains(sandbox_id) {
            LeaseHere::Unknown
        } else if held.lock().unwrap().contains(sandbox_id) {
            LeaseHere::Lapsed
        } else {
            LeaseHere::Live {
                own: !sandbox_id.starts_with("foreign-"),
            }
        }
    });
    let manager = Arc::new(TunnelManager::with_base(
        TunnelSettings {
            client,
            client_sha256: sha,
            max_tunnels: 2,
            allow_for_others: false,
        },
        runtime.clone(),
        holder.clone(),
        base.clone(),
    ));
    Fixture {
        _dir: dir,
        _run: run,
        key,
        base,
        lapsed,
        absent,
        runtime,
        manager,
    }
}

fn apply(sandbox: &str, generation: u64, token: &str, ports: Vec<u16>) -> TunnelApplyV11 {
    TunnelApplyV11 {
        sandbox_id: sandbox.into(),
        generation,
        server: "https://tunnel.example.com".into(),
        token: format!("tntun_{token}"),
        ports,
    }
}

/// The running client's pid (the manager owns it; there is no pid file).
fn client_pid(f: &Fixture, sandbox: &str) -> i32 {
    for _ in 0..50 {
        if let Some(child) = f.manager.entries.lock().unwrap()[sandbox].child.as_ref() {
            return i32::try_from(child.id()).unwrap();
        }
        std::thread::sleep(Duration::from_millis(100));
        f.manager.poll();
    }
    panic!("no running client for {sandbox}");
}

fn wait_for(f: &Fixture, mut done: impl FnMut(&[TunnelStatusV11]) -> bool) -> Vec<TunnelStatusV11> {
    let mut seen = Vec::new();
    for _ in 0..100 {
        f.manager.poll();
        seen.extend(f.manager.drain_events());
        if done(&seen) {
            return seen;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("condition not reached; saw {seen:?}");
}

#[test]
fn apply_without_a_recorded_plan_is_refused() {
    let f = fixture(false);
    f.manager
        .apply(apply("sbx-1", 1, "aaaaaaaaaaaaaaaaaaaa", vec![3000]));
    f.manager.poll();
    let events = f.manager.drain_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].error, Some(TunnelErrorV11::Refused));
    assert!(!f.base.join("sbx-1").exists());
}

#[test]
fn undeclared_ports_are_refused() {
    let f = fixture(false);
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000]);
    f.manager
        .apply(apply("sbx-1", 1, "aaaaaaaaaaaaaaaaaaaa", vec![3000, 4000]));
    f.manager.poll();
    let events = f.manager.drain_events();
    assert_eq!(events[0].error, Some(TunnelErrorV11::Refused));
}

#[test]
fn a_tampered_client_never_runs() {
    let f = fixture(true);
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000]);
    f.manager
        .apply(apply("sbx-1", 1, "aaaaaaaaaaaaaaaaaaaa", vec![3000]));
    f.manager.poll();
    let events = f.manager.drain_events();
    assert_eq!(events[0].error, Some(TunnelErrorV11::Refused));
    assert!(
        !f.base
            .join("sbx-1")
            .join("client")
            .join("seen.json")
            .exists()
    );
}

#[test]
fn client_gets_the_recorded_target_and_token_only_through_its_environment() {
    let f = fixture(false);
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000, 5173]);
    f.manager
        .apply(apply("sbx-1", 1, "secretsecretsecret01", vec![5173]));
    let events = wait_for(&f, |seen| {
        seen.iter()
            .any(|status| status.state == TunnelStateV11::Connected)
    });
    let connected = events
        .iter()
        .find(|status| status.state == TunnelStateV11::Connected)
        .unwrap();
    assert_eq!(connected.generation, 1);
    assert_eq!(connected.tunnel_id.as_deref(), Some("abc123def4"));
    let state = f.base.join("sbx-1").join("client");
    let seen: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(state.join("seen.json")).unwrap()).unwrap();
    assert_eq!(seen["target"], "10.9.8.2");
    assert_eq!(seen["server"], "https://tunnel.example.com");
    assert_eq!(seen["token_set"], true);
    // Nothing is inherited from the daemon: only the fixed PATH and the
    // tunnel variables reach the client (LC_CTYPE is Python's own PEP 538
    // locale coercion in the stand-in, not something the daemon passed).
    let keys: Vec<&str> = seen["env_keys"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|key| key.as_str())
        .filter(|key| *key != "LC_CTYPE")
        .collect();
    assert_eq!(
        keys,
        [
            "PATH",
            "RUST_LOG",
            "TUNNEL_SERVER",
            "TUNNEL_TARGET_HOST",
            "TUNNEL_TOKEN"
        ]
    );
    assert_eq!(seen["path"], "/usr/bin:/bin");
    assert!(
        !seen["argv"].to_string().contains("tntun_"),
        "token must never be in argv"
    );
    let ports: Vec<u16> =
        serde_json::from_str(&std::fs::read_to_string(state.join("ports.json")).unwrap()).unwrap();
    assert_eq!(ports, vec![5173]);
    // A stale or repeated generation changes nothing.
    f.manager
        .apply(apply("sbx-1", 1, "otherotherotherother", vec![3000]));
    f.manager.poll();
    assert!(f.manager.drain_events().is_empty());
    // Clear stops and reaps the client and removes its state.
    f.manager.clear(&TunnelClearV11 {
        sandbox_id: "sbx-1".into(),
        generation: 1,
    });
    f.manager.poll();
    assert!(!f.base.join("sbx-1").exists());
    let events = f.manager.drain_events();
    assert_eq!(events.last().unwrap().state, TunnelStateV11::Stopped);
}

#[test]
fn a_gone_tunnel_is_terminal_and_not_restarted() {
    let f = fixture(false);
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000]);
    f.manager
        .apply(apply("sbx-1", 1, "exitthreeexitthree00", vec![3000]));
    let events = wait_for(&f, |seen| {
        seen.iter()
            .any(|status| status.error == Some(TunnelErrorV11::TunnelGone))
    });
    assert!(
        events
            .iter()
            .all(|status| status.error != Some(TunnelErrorV11::ClientFailed))
    );
    // A newer generation starts again.
    f.manager
        .apply(apply("sbx-1", 2, "secretsecretsecret02", vec![3000]));
    wait_for(&f, |seen| {
        seen.iter()
            .any(|status| status.generation == 2 && status.state == TunnelStateV11::Connected)
    });
    f.manager.stop_all();
}

#[test]
fn teardown_stop_reaps_and_the_node_limit_holds() {
    let f = fixture(false);
    for id in ["sbx-1", "sbx-2", "sbx-3"] {
        f.runtime
            .set_tunnel_target(id, "10.9.8.2".parse().unwrap(), vec![3000]);
        f.manager
            .apply(apply(id, 1, "secretsecretsecret03", vec![3000]));
    }
    f.manager.poll();
    let events = f.manager.drain_events();
    assert!(events.iter().any(
        |status| status.sandbox_id == "sbx-3" && status.error == Some(TunnelErrorV11::Refused)
    ));
    let pid = client_pid(&f, "sbx-1");
    f.manager.stop("sbx-1");
    assert!(!f.base.join("sbx-1").exists());
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "client reaped"
    );
    f.manager.stop_all();
    assert!(!f.base.join("sbx-2").exists());
}

#[test]
fn a_teardown_fences_queued_applies_until_a_new_bridge_exists() {
    let f = fixture(false);
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000]);
    f.manager
        .apply(apply("sbx-1", 1, "secretsecretsecret04", vec![3000]));
    f.manager.poll();
    assert!(f.base.join("sbx-1").exists());
    // An apply queued before the teardown hook ran: the recorded plan still
    // exists, but the network is being torn down.
    f.manager
        .apply(apply("sbx-1", 2, "secretsecretsecret05", vec![3000]));
    f.manager.stop("sbx-1");
    f.manager.poll();
    assert!(!f.base.join("sbx-1").exists(), "no client after teardown");
    let events = f.manager.drain_events();
    assert!(
        events
            .iter()
            .any(|status| status.state == TunnelStateV11::Stopped)
    );
    assert!(
        events
            .iter()
            .any(|status| status.generation == 2 && status.error == Some(TunnelErrorV11::Refused))
    );
    // A new bridge for the sandbox re-admits applies.
    f.manager.network_created("sbx-1");
    f.manager
        .apply(apply("sbx-1", 3, "secretsecretsecret06", vec![3000]));
    f.manager.poll();
    assert!(client_pid(&f, "sbx-1") > 0);
    f.manager.stop_all();
}

#[test]
fn a_new_daemon_sweeps_an_earlier_daemons_clients_whatever_their_binary() {
    let f = fixture(false);
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000]);
    f.manager
        .apply(apply("sbx-1", 1, "secretsecretsecret07", vec![3000]));
    f.manager.poll();
    let pid = client_pid(&f, "sbx-1");
    // An earlier daemon's client has long been running: wait until it is.
    let seen = f.base.join("sbx-1").join("client").join("seen.json");
    for _ in 0..100 {
        if seen.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // Non-dumpable like the real client: its /proc files are root's (the
    // directory too, on some kernels), so only the `Uid:` line identifies
    // the owner.
    let uid = nix::unistd::geteuid().as_raw();
    let proc_owner = std::fs::metadata(format!("/proc/{pid}/status"))
        .unwrap()
        .uid();
    assert!(
        uid == 0 || proc_owner == 0,
        "stand-in client is still dumpable"
    );
    assert_eq!(effective_uid(pid), Some(uid));
    // Found by its argv even when a race already removed its directory
    // (the running client may still be writing into it: retried).
    for _ in 0..50 {
        let _ = std::fs::remove_dir_all(f.base.join("sbx-1"));
        if !f.base.join("sbx-1").exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!f.base.join("sbx-1").exists());
    // A stray directory without a client is removed.
    std::fs::create_dir_all(f.base.join("sbx-2")).unwrap();
    // The earlier daemon "crashed": its manager is gone without stop_all.
    let base = f.base.clone();
    let key = f.key.clone();
    std::mem::forget(f.manager);
    // Found by its node key alone, even without a runtime directory now.
    sweep_leftovers_of(&key, None).unwrap();
    sweep_leftovers_of(&key, Some(&base)).unwrap();
    // Our own child is a zombie until reaped; it must at least be dead.
    let state = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    assert!(
        state.is_empty() || state.contains(") Z "),
        "client still running: {state}"
    );
    assert!(!base.join("sbx-1").exists() && !base.join("sbx-2").exists());
}

/// Alive and not yet a zombie (`/proc/<pid>/stat`).
fn process_alive(pid: i32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rsplit_once(") ")
            .is_none_or(|(_, rest)| !rest.starts_with('Z'))
    })
}

/// A client that obeys SIGTERM may leave a descendant that ignores it. The
/// stop observes the leader's exit without reaping, so the SIGKILL to the
/// group (still pinned by the exited leader) reaches that descendant, and the
/// leader is reaped only after it.
#[test]
fn stopping_a_client_kills_descendants_that_outlive_its_sigterm() {
    use std::io::BufRead;
    let mut child = sandbox_runtime::HostChild::spawn(
        std::process::Command::new("/bin/sh")
            .args([
                "-c",
                "(trap '' TERM; exec sleep 30) & echo $!; trap 'exit 0' TERM; while :; do sleep 0.05; done",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null()),
    )
    .unwrap();
    let mut line = String::new();
    std::io::BufReader::new(child.stdout().take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let descendant: i32 = line.trim().parse().unwrap();
    std::thread::sleep(Duration::from_millis(100));
    stop_children(vec![child]);
    let deadline = Instant::now() + Duration::from_secs(5);
    while process_alive(descendant) {
        assert!(
            Instant::now() < deadline,
            "TERM-ignoring descendant survived the stop"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn only_this_nodes_state_directories_identify_a_client() {
    let key = "0123456789abcdef";
    let argv = |args: &[&str]| args.join("\0").into_bytes();
    let state = |path: &str| argv(&["/opt/tunnel", "--state-dir", path, "daemon"]);
    assert!(runs_client_of(
        &state("/run/user/1000/wssp/tunnels/0123456789abcdef/sbx-1/client"),
        key
    ));
    // Whatever runtime directory the earlier daemon had.
    assert!(runs_client_of(
        &state("/tmp/elsewhere/wssp/tunnels/0123456789abcdef/sbx-1/client"),
        key
    ));
    for bad in [
        argv(&[
            "/opt/tunnel",
            "--state-dir",
            "/run/user/1000/wssp/tunnels/0123456789abcdef/sbx-1/client",
        ]),
        state("/run/user/1000/wssp/tunnels/fedcba9876543210/sbx-1/client"),
        state("/run/user/1000/wssp/tunnels/0123456789abcdef/../client"),
        state("/run/user/1000/wssp/tunnels/0123456789abcdef/sbx-1/client/x"),
        state("relative/wssp/tunnels/0123456789abcdef/sbx-1/client"),
        state("/x/../wssp/tunnels/0123456789abcdef/sbx-1/client"),
    ] {
        assert!(!runs_client_of(&bad, key));
    }
}

#[test]
fn a_clear_fences_every_older_apply() {
    let f = fixture(false);
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000]);
    // The clear for generation 3 overtakes a delayed generation-2 apply.
    f.manager.clear(&TunnelClearV11 {
        sandbox_id: "sbx-1".into(),
        generation: 3,
    });
    f.manager
        .apply(apply("sbx-1", 2, "secretsecretsecret08", vec![3000]));
    f.manager.poll();
    assert!(
        !f.base.join("sbx-1").exists(),
        "no client for a cleared generation"
    );
    // A teardown removes the entry, not the floor.
    f.manager
        .apply(apply("sbx-1", 4, "secretsecretsecret09", vec![3000]));
    f.manager.poll();
    assert!(f.base.join("sbx-1").exists());
    f.manager.stop("sbx-1");
    f.manager.network_created("sbx-1");
    f.manager
        .apply(apply("sbx-1", 4, "secretsecretsecret10", vec![3000]));
    f.manager.poll();
    assert!(
        !f.base.join("sbx-1").exists(),
        "a repeated generation stays stale"
    );
    // Once the network and plan are gone the floor goes with them.
    f.manager.network_removed("sbx-1");
    assert!(f.manager.floors.lock().unwrap().is_empty());
    f.manager.stop_all();
}

#[test]
fn a_clear_below_the_floor_is_confirmed_and_spares_the_newer_client() {
    let f = fixture(false);
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000]);
    f.manager
        .apply(apply("sbx-1", 5, "secretsecretsecret30", vec![3000]));
    f.manager.poll();
    let pid = client_pid(&f, "sbx-1");
    f.manager.drain_events();
    // The control plane re-sends an older generation's clear until it hears
    // the stop confirmed: it is confirmed, and the client applied above it
    // keeps running.
    f.manager.clear(&TunnelClearV11 {
        sandbox_id: "sbx-1".into(),
        generation: 3,
    });
    f.manager.poll();
    let events = f.manager.drain_events();
    assert!(
        events
            .iter()
            .any(|status| status.generation == 3 && status.state == TunnelStateV11::Stopped),
        "{events:?}"
    );
    assert_eq!(f.manager.entries.lock().unwrap()["sbx-1"].generation, 5);
    assert!(
        f.base.join("sbx-1").exists(),
        "the newer client keeps its state"
    );
    assert!(
        std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok(),
        "the newer client still runs"
    );
    assert_eq!(
        f.manager.floors.lock().unwrap()["sbx-1"],
        5,
        "the floor never drops"
    );
    // Its own generation's clear stops it and is confirmed as well.
    f.manager.clear(&TunnelClearV11 {
        sandbox_id: "sbx-1".into(),
        generation: 5,
    });
    f.manager.poll();
    let events = f.manager.drain_events();
    assert!(
        events
            .iter()
            .any(|status| status.generation == 5 && status.state == TunnelStateV11::Stopped)
    );
    assert!(!f.manager.entries.lock().unwrap().contains_key("sbx-1"));
    f.manager.stop_all();
}

#[test]
fn a_full_queue_reports_its_refusal_only_after_the_older_client_stopped() {
    let f = fixture(false);
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000]);
    f.manager
        .apply(apply("sbx-1", 1, "secretsecretsecret31", vec![3000]));
    f.manager.poll();
    let pid = client_pid(&f, "sbx-1");
    f.manager.drain_events();
    // Fill the queue with other sandboxes' clears (one per sandbox).
    for i in 0..MAX_QUEUED {
        f.manager.clear(&TunnelClearV11 {
            sandbox_id: format!("fill-{i}"),
            generation: 1,
        });
    }
    f.manager
        .apply(apply("sbx-1", 2, "secretsecretsecret32", vec![3000]));
    // No report yet: a report at generation 2 would tell the control plane
    // the generation-1 client is gone while it still runs.
    assert!(
        f.manager
            .drain_events()
            .iter()
            .all(|status| status.sandbox_id != "sbx-1"),
    );
    f.manager.poll();
    assert!(
        std::fs::read_to_string(format!("/proc/{pid}/stat")).is_err(),
        "the older client was reaped"
    );
    let mine: Vec<_> = f
        .manager
        .drain_events()
        .into_iter()
        .filter(|status| status.sandbox_id == "sbx-1")
        .collect();
    assert_eq!(mine.len(), 2, "{mine:?}");
    assert_eq!(mine[0].error, Some(TunnelErrorV11::Refused));
    assert_eq!(mine[0].generation, 2);
    assert_eq!(mine[1].state, TunnelStateV11::Stopped);
    assert_eq!(mine[1].generation, 2);
    f.manager.stop_all();
}

#[test]
fn reapplying_an_ended_client_needs_a_free_slot() {
    let f = fixture(false);
    for id in ["sbx-1", "sbx-2", "sbx-3"] {
        f.runtime
            .set_tunnel_target(id, "10.9.8.2".parse().unwrap(), vec![3000]);
    }
    // sbx-1 ends (gone); sbx-2 and sbx-3 then take both slots.
    f.manager
        .apply(apply("sbx-1", 1, "exitthreeexitthree01", vec![3000]));
    wait_for(&f, |seen| {
        seen.iter()
            .any(|status| status.error == Some(TunnelErrorV11::TunnelGone))
    });
    f.manager
        .apply(apply("sbx-2", 1, "secretsecretsecret11", vec![3000]));
    f.manager
        .apply(apply("sbx-3", 1, "secretsecretsecret12", vec![3000]));
    f.manager.poll();
    f.manager.drain_events();
    f.manager
        .apply(apply("sbx-1", 2, "secretsecretsecret13", vec![3000]));
    f.manager.poll();
    let events = f.manager.drain_events();
    assert!(events.iter().any(|status| status.sandbox_id == "sbx-1"
        && status.generation == 2
        && status.error == Some(TunnelErrorV11::Refused)));
    // A live client's replacement needs no extra slot.
    f.manager
        .apply(apply("sbx-2", 2, "secretsecretsecret14", vec![3000]));
    f.manager.poll();
    let events = f.manager.drain_events();
    assert!(events.iter().any(|status| status.sandbox_id == "sbx-2"
        && status.generation == 2
        && status.state == TunnelStateV11::Connecting));
    f.manager.stop_all();
}

#[test]
fn only_a_held_sandbox_and_another_users_only_with_consent() {
    let f = fixture(false);
    for id in ["foreign-1", "gone-1"] {
        f.runtime
            .set_tunnel_target(id, "10.9.8.2".parse().unwrap(), vec![3000]);
        f.manager
            .apply(apply(id, 1, "secretsecretsecret15", vec![3000]));
    }
    f.manager.poll();
    let events = f.manager.drain_events();
    for id in ["foreign-1", "gone-1"] {
        assert!(
            events
                .iter()
                .any(|status| status.sandbox_id == id
                    && status.error == Some(TunnelErrorV11::Refused))
        );
        assert!(!f.base.join(id).exists());
    }
}

#[test]
fn a_refused_generation_stops_the_older_client() {
    let f = fixture(false);
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000]);
    f.manager
        .apply(apply("sbx-1", 1, "secretsecretsecret16", vec![3000]));
    f.manager.poll();
    let pid = client_pid(&f, "sbx-1");
    f.manager
        .apply(apply("sbx-1", 2, "secretsecretsecret17", vec![4000]));
    f.manager.poll();
    assert!(!f.base.join("sbx-1").exists());
    let state = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    assert!(state.is_empty(), "older client reaped: {state}");
}

#[test]
fn a_clear_for_a_sandbox_not_on_the_host_still_fences_its_return() {
    let f = fixture(false);
    // Evicted: no lease row, no network. Clear 10 arrives meanwhile.
    f.absent.lock().unwrap().insert("sbx-9".into());
    f.manager.clear(&TunnelClearV11 {
        sandbox_id: "sbx-9".into(),
        generation: 10,
    });
    f.manager.poll();
    f.manager.poll();
    // Restored onto this host (a new bridge, a live lease): a delayed older
    // apply still starts nothing; a newer one does.
    f.absent.lock().unwrap().remove("sbx-9");
    f.manager.network_created("sbx-9");
    f.runtime
        .set_tunnel_target("sbx-9", "10.9.8.2".parse().unwrap(), vec![3000]);
    f.manager
        .apply(apply("sbx-9", 9, "secretsecretsecret18", vec![3000]));
    f.manager.poll();
    assert!(
        !f.base.join("sbx-9").exists(),
        "a cleared generation started"
    );
    f.manager
        .apply(apply("sbx-9", 11, "secretsecretsecret24", vec![3000]));
    f.manager.poll();
    assert!(f.base.join("sbx-9").exists());
    f.manager.stop_all();
}

#[test]
fn a_clear_fences_even_while_the_plan_cannot_be_read() {
    let f = fixture(false);
    // No readable target yet (e.g. an Incus query failing): still fenced.
    f.manager.clear(&TunnelClearV11 {
        sandbox_id: "sbx-1".into(),
        generation: 10,
    });
    f.manager.poll();
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000]);
    f.manager
        .apply(apply("sbx-1", 9, "secretsecretsecret23", vec![3000]));
    f.manager.poll();
    assert!(!f.base.join("sbx-1").exists());
}

#[test]
fn connected_only_when_every_port_is_declared() {
    let f = fixture(false);
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000]);
    f.manager
        .apply(apply("sbx-1", 1, "pendingpendingpending1", vec![3000]));
    for _ in 0..10 {
        f.manager.poll();
        std::thread::sleep(Duration::from_millis(50));
    }
    let events = f.manager.drain_events();
    assert!(
        events
            .iter()
            .any(|status| status.state == TunnelStateV11::Connecting)
    );
    assert!(
        events
            .iter()
            .all(|status| status.state != TunnelStateV11::Connected)
    );
    f.manager.stop_all();
}

#[test]
fn coalescing_keeps_every_fence() {
    let f = fixture(false);
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000]);
    // A delayed lower clear must not erase a newer one, nor a stale apply
    // replace a newer apply.
    f.manager.clear(&TunnelClearV11 {
        sandbox_id: "sbx-1".into(),
        generation: 10,
    });
    f.manager.clear(&TunnelClearV11 {
        sandbox_id: "sbx-1".into(),
        generation: 9,
    });
    f.manager
        .apply(apply("sbx-1", 10, "secretsecretsecret19", vec![3000]));
    f.manager.poll();
    assert!(
        !f.base.join("sbx-1").exists(),
        "cleared generation 10 resurrected"
    );
    f.manager
        .apply(apply("sbx-1", 12, "secretsecretsecret20", vec![3000]));
    f.manager
        .apply(apply("sbx-1", 11, "secretsecretsecret21", vec![3000]));
    f.manager.poll();
    assert_eq!(f.manager.entries.lock().unwrap()["sbx-1"].generation, 12);
    f.manager.stop_all();
}

#[test]
fn a_lapsed_lease_stops_the_client_for_good() {
    let f = fixture(false);
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000]);
    f.manager
        .apply(apply("sbx-1", 1, "secretsecretsecret22", vec![3000]));
    f.manager.poll();
    let pid = client_pid(&f, "sbx-1");
    f.lapsed.lock().unwrap().insert("sbx-1".into());
    let events = wait_for(&f, |seen| {
        seen.iter()
            .any(|status| status.state == TunnelStateV11::Stopped)
    });
    assert!(events.iter().all(|status| status.generation == 1));
    assert!(!f.base.join("sbx-1").exists());
    let state = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    assert!(state.is_empty(), "client reaped: {state}");
    f.manager.poll();
    assert!(f.manager.entries.lock().unwrap()["sbx-1"].child.is_none());
}

#[test]
fn an_expose_error_reply_is_retried_not_trusted() {
    let f = fixture(false);
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000]);
    f.manager
        .apply(apply("sbx-1", 1, "experrexperrexperr01", vec![3000]));
    for _ in 0..10 {
        f.manager.poll();
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !f.base
            .join("sbx-1")
            .join("client")
            .join("ports.json")
            .exists()
    );
    assert!(
        f.manager
            .drain_events()
            .iter()
            .all(|status| status.state != TunnelStateV11::Connected)
    );
    f.manager.stop_all();
}

#[test]
fn a_port_change_stops_only_a_client_forwarding_an_undeclared_port() {
    let f = fixture(false);
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000, 4000]);
    f.manager
        .apply(apply("sbx-1", 1, "secretsecretsecret16", vec![3000, 4000]));
    f.manager.poll();
    let pid = client_pid(&f, "sbx-1");
    // An add (every forwarded port is still allowed): the client keeps running.
    f.manager.restrict("sbx-1", &[3000, 4000]);
    assert!(f.base.join("sbx-1").exists());
    // A removal of a forwarded port: stopped and reaped before the ACL changes.
    f.manager.restrict("sbx-1", &[4000]);
    assert!(!f.base.join("sbx-1").exists());
    let state = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    assert!(state.is_empty(), "client reaped: {state}");
    let events = f.manager.drain_events();
    assert!(
        events
            .iter()
            .any(|status| status.generation == 1 && status.state == TunnelStateV11::Stopped)
    );
    // A restart never forwards a port the plan no longer declares.
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![4000]);
    f.manager
        .apply(apply("sbx-1", 2, "secretsecretsecret17", vec![3000]));
    f.manager.poll();
    assert!(!f.base.join("sbx-1").exists(), "undeclared port refused");
    f.manager.stop_all();
}

#[cfg(target_os = "linux")]
#[test]
fn full_session_to_update_only_stops_active_client_and_fences_supervision() {
    use crate::sandbox_relay::{
        authority::HostAuthority,
        connect::{SessionServices, ShutdownSignal},
        journal::TransportBindingV11,
        relay_stream::RelayStream,
        supervisor::RelaySupervisor,
        update::{agent::Agent, session::await_welcome},
    };
    use std::net::{TcpListener, TcpStream};
    use tungstenite::{Message, stream::MaybeTlsStream};
    let f = Arc::new(fixture(false));
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000]);
    f.manager.on_full_hello();
    f.manager
        .apply(apply("sbx-1", 1, "aaaaaaaaaaaaaaaaaaaa", vec![3000]));
    wait_for(&f, |events| {
        events.iter().any(|e| e.state == TunnelStateV11::Connected)
    });
    let pid = client_pid(&f, "sbx-1");
    let state = tempfile::tempdir().unwrap();
    let shutdown = ShutdownSignal::default();
    let agent = Agent::local(
        state.path(),
        state.path().join("config.toml"),
        shutdown.clone(),
    )
    .unwrap();
    let binding = TransportBindingV11 {
        server: "wss://example".into(),
        host_owner_id: "owner".into(),
        host_id: "host".into(),
    };
    let journal = Arc::new(
        crate::sandbox_relay::test_support::open_ready_journal(state.path(), &binding).unwrap(),
    );
    let relay = RelaySupervisor::start(f.runtime.clone(), journal, HostAuthority::default(), None);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let inspected = f.clone();
    let server = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut wire = tungstenite::accept(tcp).unwrap();
        wire.send(Message::Text(serde_json::json!({"type":"hello.update_only","protocolVersion":"1.0","updateChannel":1,"serverVersion":"2.0.0","connectionEpoch":1}).to_string().into())).unwrap();
        loop {
            if let Message::Text(text) = wire.read().unwrap()
                && text.contains("host.update.state")
            {
                break;
            }
        }
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "compatibility entry must reap the active client"
        );
        // A valid live lease and a due restart cannot defeat the mode latch.
        for generation in 2..=5 {
            inspected.manager.apply(apply(
                "sbx-1",
                generation,
                "bbbbbbbbbbbbbbbbbbbb",
                vec![3000],
            ));
            inspected.manager.poll();
            assert!(
                inspected
                    .manager
                    .entries
                    .lock()
                    .unwrap()
                    .get("sbx-1")
                    .is_none(),
                "update-only entry must not take an apply, not even a refused start"
            );
            assert!(!inspected.base.join("sbx-1").exists());
        }
        wire.close(None).unwrap();
    });
    let tcp = TcpStream::connect(address).unwrap();
    tcp.set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let (mut wire, _) = tungstenite::client(
        format!("ws://{address}/"),
        MaybeTlsStream::Plain(RelayStream::from(tcp)),
    )
    .unwrap();
    assert!(
        await_welcome(
            &mut wire,
            Some(&agent),
            &shutdown,
            Duration::from_millis(20),
            |_, _| Ok(false),
            || {
                SessionServices::disconnect_with_tunnels(&relay, true, Some(&f.manager));
            }
        )
        .is_err()
    );
    server.join().unwrap();
    SessionServices::disconnect_with_tunnels(&relay, false, Some(&f.manager));
    f.manager.poll();
    assert!(
        f.manager.entries.lock().unwrap().is_empty(),
        "ordinary disconnect must not resume"
    );
    f.manager.drain_events();
    f.manager.on_full_hello();
    f.manager.report_all();
    for _ in 0..3 {
        f.manager.poll();
    }
    assert!(f.manager.entries.lock().unwrap().is_empty());
    assert!(
        f.manager.drain_events().is_empty(),
        "no stale stopped snapshot"
    );
    assert!(
        !f.base.join("sbx-1").exists(),
        "no stale restart after FULL"
    );
    // Only a fresh server apply recreates the client.
    f.manager
        .apply(apply("sbx-1", 6, "cccccccccccccccccccc", vec![3000]));
    wait_for(&f, |events| {
        events.iter().any(|e| e.state == TunnelStateV11::Connected)
    });
    assert_ne!(client_pid(&f, "sbx-1"), pid);
    f.manager.drain_events();
    f.manager.report_all();
    f.manager.poll();
    assert!(
        f.manager
            .drain_events()
            .iter()
            .all(|e| e.generation == 6 && e.state != TunnelStateV11::Stopped)
    );
    f.manager.stop_all();
}

#[test]
fn update_only_executes_queued_clears_and_overflow_refusals() {
    let f = fixture(false);
    f.manager.clear(&TunnelClearV11 {
        sandbox_id: "clear".into(),
        generation: 4,
    });
    // Exercise the production overflow path: excess applies become refused clears.
    for n in 0..MAX_QUEUED + 1 {
        f.manager.apply(apply(
            &format!("queued-{n}"),
            1,
            "aaaaaaaaaaaaaaaaaaaa",
            vec![3000],
        ));
    }
    f.manager.on_update_only();
    let events = f.manager.drain_events();
    assert!(events.iter().any(|e| e.sandbox_id == "clear"
        && e.generation == 4
        && e.state == TunnelStateV11::Stopped));
    let refused = events
        .iter()
        .find(|e| e.error == Some(TunnelErrorV11::Refused))
        .unwrap();
    assert!(events.iter().any(|e| e.sandbox_id == refused.sandbox_id
        && e.generation == refused.generation
        && e.state == TunnelStateV11::Stopped));
    assert_eq!(f.manager.floors.lock().unwrap()["clear"], 4);
    f.manager.on_full_hello();
    f.manager.poll();
    assert!(f.manager.entries.lock().unwrap().is_empty());
    f.manager.stop_all();
}

#[test]
fn update_only_drops_stale_connected_and_connecting_events_before_next_full_session() {
    let f = fixture(false);
    f.manager.push(TunnelStatusV11 {
        sandbox_id: "sbx-stale".into(),
        generation: 3,
        state: TunnelStateV11::Connecting,
        error: None,
        tunnel_id: None,
    });
    f.manager.push(TunnelStatusV11 {
        sandbox_id: "sbx-stale".into(),
        generation: 3,
        state: TunnelStateV11::Connected,
        error: None,
        tunnel_id: Some("tun_stale".into()),
    });
    f.manager.clear(&TunnelClearV11 {
        sandbox_id: "sbx-clear".into(),
        generation: 5,
    });
    f.manager.on_update_only();
    f.manager.on_full_hello();
    let events = f.manager.drain_events();
    assert!(
        events
            .iter()
            .all(|e| e.state != TunnelStateV11::Connected && e.state != TunnelStateV11::Connecting),
        "stale active-client statuses must not survive on_update_only: {events:?}"
    );
    assert!(events.iter().any(|e| e.sandbox_id == "sbx-clear"
        && e.generation == 5
        && e.state == TunnelStateV11::Stopped));
    f.manager.stop_all();
}

/// A client's death signal follows the thread that forked it, so no other
/// thread starts one.
#[test]
fn only_the_manager_thread_starts_a_client() {
    let f = fixture(false);
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000]);
    let mut entry = Entry {
        generation: 1,
        server: "https://tunnel.example.com".into(),
        token: zeroize::Zeroizing::new("tntun_secretsecretsecret08".into()),
        ports: vec![3000],
        target: "10.9.8.2".parse().unwrap(),
        child: None,
        restarts: 0,
        restart_at: None,
        reported: None,
        terminal: false,
    };
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let refused = f.manager.spawn("sbx-1", &mut entry).unwrap_err();
            assert!(
                refused.to_string().contains("manager's thread"),
                "{refused}"
            );
        });
    });
    assert!(entry.child.is_none());
    // The manager's own thread starts clients.
    f.manager
        .apply(apply("sbx-1", 1, "secretsecretsecret08", vec![3000]));
    f.manager.poll();
    client_pid(&f, "sbx-1");
    f.manager.stop_all();
}

/// The daemon crashes (no graceful stop): its clients die with the thread
/// that started them, and the next daemon's sweep finds nothing to kill.
#[test]
fn a_crashed_managers_clients_die_with_it() {
    // The "daemon": a thread that builds the manager (its spawner) and
    // starts the client, then ends without stop_all (a crash: the manager
    // never signals or reaps the client). The fixture's files outlive it.
    let (f, pid) = std::thread::spawn(|| {
        let f = fixture(false);
        f.runtime
            .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000]);
        f.manager
            .apply(apply("sbx-1", 1, "secretsecretsecret09", vec![3000]));
        f.manager.poll();
        let pid = client_pid(&f, "sbx-1");
        // Running and serving: the stand-in binds its socket last.
        let socket = f.base.join("sbx-1").join("client").join("daemon.sock");
        let deadline = Instant::now() + Duration::from_secs(20);
        while !socket.exists() {
            assert!(Instant::now() < deadline, "the client never served");
            std::thread::sleep(Duration::from_millis(20));
        }
        std::mem::forget(f.manager.clone());
        (f, pid)
    })
    .join()
    .unwrap();
    let pinned = rustix::process::pidfd_open(
        rustix::process::Pid::from_raw(pid).unwrap(),
        rustix::process::PidfdFlags::empty(),
    )
    .unwrap();
    assert!(
        pidfd_exited_by(&pinned, Instant::now() + Duration::from_secs(10)).unwrap(),
        "the client outlived the thread that started it"
    );
    // Its zombie is no client any more (its argv is gone): nothing to kill.
    let found: Vec<i32> = std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter(|pid: &i32| {
            runs_client_of(
                &std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default(),
                &f.key,
            )
        })
        .collect();
    assert!(found.is_empty(), "leftover clients: {found:?}");
    sweep_leftovers_of(&f.key, Some(&f.base)).unwrap();
}

/// The production hand-off: `supervise` gives the spawner role to its own
/// thread, which then starts the clients and is their parent.
#[test]
fn the_supervising_thread_starts_clients_and_is_their_parent() {
    let f = fixture(false);
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000]);
    f.manager.supervise().unwrap();
    f.manager
        .apply(apply("sbx-1", 1, "secretsecretsecret10", vec![3000]));
    // Not polled here: this (test) thread is no longer the spawner.
    let deadline = Instant::now() + Duration::from_secs(20);
    let pid = loop {
        let child = f
            .manager
            .entries
            .lock()
            .unwrap()
            .get("sbx-1")
            .and_then(|entry| entry.child.as_ref().map(|child| child.id()));
        if let Some(pid) = child {
            break pid;
        }
        assert!(Instant::now() < deadline, "no client started");
        std::thread::sleep(Duration::from_millis(20));
    };
    let parent_thread = std::fs::read_dir("/proc/self/task")
        .unwrap()
        .flatten()
        .find(|task| {
            std::fs::read_to_string(task.path().join("children"))
                .unwrap_or_default()
                .split_whitespace()
                .any(|child| child == pid.to_string())
        })
        .map(|task| std::fs::read_to_string(task.path().join("comm")).unwrap());
    assert_eq!(
        parent_thread.as_deref().map(str::trim),
        Some("wssp-tunnels")
    );
    assert!(f.manager.drain_events().iter().all(|e| e.error.is_none()));
    f.manager.stop_all();
}

/// A client that cannot run (here: not executable) is refused when its
/// start is planned, at once, not through the launch entry and restarts.
#[test]
fn a_client_that_cannot_start_is_refused_at_once() {
    let f = fixture(false);
    f.runtime
        .set_tunnel_target("sbx-1", "10.9.8.2".parse().unwrap(), vec![3000]);
    std::fs::set_permissions(
        &f.manager.settings.client,
        std::fs::Permissions::from_mode(0o444),
    )
    .unwrap();
    f.manager
        .apply(apply("sbx-1", 1, "secretsecretsecret11", vec![3000]));
    f.manager.poll();
    let events = f.manager.drain_events();
    assert!(
        events
            .iter()
            .any(|e| e.error == Some(TunnelErrorV11::Refused)),
        "{events:?}"
    );
    let entries = f.manager.entries.lock().unwrap();
    assert!(entries["sbx-1"].terminal && entries["sbx-1"].child.is_none());
}

/// The backstop sweep's kill: pinned first, re-verified under the pin,
/// signalled only through the pidfd.
#[test]
fn a_leftover_is_killed_only_through_its_verified_pin() {
    use crate::managed_child::ManagedChild;
    let spawn_sleeper =
        || ManagedChild::spawn(std::process::Command::new("sleep").arg("60")).unwrap();
    // Not the client once pinned: nothing is sent.
    let mut other = spawn_sleeper();
    let pid = i32::try_from(other.id()).unwrap();
    assert!(kill_leftover(pid, &|_| false).unwrap().is_none());
    assert!(
        other.try_wait().unwrap().is_none(),
        "a non-client was signalled"
    );
    // A verified client is killed through the pin.
    let pinned = kill_leftover(pid, &|candidate| candidate == pid)
        .unwrap()
        .expect("a live client is pinned and killed");
    assert!(pidfd_exited_by(&pinned, Instant::now() + Duration::from_secs(10)).unwrap());
    assert!(other.wait().unwrap().code().is_none());
    // Exited (a zombie, number not yet reusable): nothing to kill.
    let mut done = ManagedChild::spawn(&mut std::process::Command::new("true")).unwrap();
    let pid = i32::try_from(done.id()).unwrap();
    let watch = rustix::process::pidfd_open(
        rustix::process::Pid::from_raw(pid).unwrap(),
        rustix::process::PidfdFlags::empty(),
    )
    .unwrap();
    assert!(pidfd_exited_by(&watch, Instant::now() + Duration::from_secs(10)).unwrap());
    assert!(kill_leftover(pid, &|_| true).unwrap().is_none());
    done.wait().unwrap();
    // Gone or impossible numbers: nothing to pin.
    for pid in [i32::MAX, 0, -1] {
        assert!(kill_leftover(pid, &|_| true).unwrap().is_none());
    }
    // A live process stays unexited until the deadline.
    let mut alive = spawn_sleeper();
    let watch = rustix::process::pidfd_open(
        rustix::process::Pid::from_raw(i32::try_from(alive.id()).unwrap()).unwrap(),
        rustix::process::PidfdFlags::empty(),
    )
    .unwrap();
    assert!(!pidfd_exited_by(&watch, Instant::now() + Duration::from_millis(100)).unwrap());
    alive.kill().unwrap();
    alive.wait().unwrap();
}
