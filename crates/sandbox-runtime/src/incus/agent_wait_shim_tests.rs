//! Readiness timing, fencing and child ownership against executable shims only.
use super::client::{BoundInstance, IncusClient};
use super::network::test_plan;
use super::shim_tests::{client_for_project, create_req};
use crate::{RuntimeError, RuntimePermit};
use sandbox_protocol::{ReadinessFailureReason, SandboxErrorCode};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const INSTANCE: &str = "wssp-sbx-sbx-1";
const FIRST_FAIL: &str = r#"
if [ ! -f "$1/probe-first" ]; then
  touch "$1/probe-first"
  exit 1
fi
exit 0
"#;

struct Rig {
    client: IncusClient,
    bound: BoundInstance,
    log: PathBuf,
}
impl Rig {
    fn new(project: &str, fenced: bool) -> Self {
        let (mut client, log) = client_for_project("running", project);
        client.agent_timeout = Duration::from_secs(60);
        if fenced {
            client.apply_sandbox_network(&test_plan("sbx-1")).unwrap();
        }
        let bound = client
            .bind_instance(INSTANCE, "sbx-1", &create_req().template_digest, None)
            .unwrap();
        fs::write(&log, "").unwrap();
        let rig = Self { client, bound, log };
        rig.control("agent-probe-script", FIRST_FAIL);
        rig
    }
    fn dir(&self) -> &Path {
        self.log.parent().unwrap()
    }
    fn control(&self, name: &str, text: &str) {
        fs::write(self.dir().join(name), text).unwrap();
    }
    fn monitor(&self, body: &str) {
        // The shim passes the state directory and actual --project explicitly.
        self.control("monitor-script", &format!("d=$1\np=$2\n{body}\n"));
    }
    fn wrap_cli(&mut self, body: &str) {
        let quote = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
        let wrapper = self.dir().join("agent-wait-cli");
        // Installed by `cp`: a write descriptor held by a child another
        // test thread forks would make exec fail with ETXTBSY.
        super::shim_tests::install_executable(
            &wrapper,
            &format!(
                "#!/bin/sh\nd={}\noriginal={}\n{body}\nexec \"$original\" \"$@\"\n",
                quote(self.dir().to_str().unwrap()),
                quote(&self.client.binary),
            ),
            0o700,
        );
        self.client.binary = wrapper.to_str().unwrap().to_owned();
        // A binding includes the client binary. Rebind before arming faults,
        // and exclude this fixture setup from readiness command evidence.
        self.bound = self
            .client
            .bind_instance(INSTANCE, "sbx-1", &create_req().template_digest, None)
            .unwrap();
        fs::write(&self.log, "").unwrap();
        if self.dir().join("agent-wait-trace").exists() {
            self.control("agent-wait-trace", "");
        }
    }
    fn wait(&self, fenced: bool) -> Result<(), RuntimeError> {
        let mut wait = self.client.agent_wait();
        if fenced {
            self.client.wait_for_agent_fenced(&self.bound, &mut wait)
        } else {
            self.client.wait_for_agent(&self.bound)
        }
    }
    fn lines(&self) -> Vec<String> {
        fs::read_to_string(&self.log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }
    fn probes(&self) -> usize {
        self.lines()
            .iter()
            .filter(|l| l.starts_with("exec ") && l.ends_with(" -- true"))
            .count()
    }
    fn no_loss(&self) {
        assert!(
            !self
                .dir()
                .join("host-state/enforcement-losses/sbx-1.json")
                .exists()
        );
    }
    fn reaped(&self) {
        let pid = fs::read_to_string(self.dir().join("monitor-pid")).unwrap();
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "monitor {pid} still exists"
        );
        assert!(
            self.client.host_children.is_empty(),
            "HostChildren leaked a registration"
        );
    }
}

fn event(source: &str) -> String {
    serde_json::json!({"type":"lifecycle", "metadata":{"action":"instance-agent-started", "source":source}}).to_string()
}
fn emit(source: &str) -> String {
    format!("printf '%s\\n' '{}'", event(source))
}
fn wake_script() -> String {
    format!(
        "sleep 0.1\n{}\nprintf '# event\\n' >> \"$d/incus.log\"\nsleep 60",
        emit(&format!("/1.0/instances/{INSTANCE}"))
    )
}
fn wait_file(path: &Path) {
    let until = Instant::now() + Duration::from_secs(10);
    while !path.exists() {
        assert!(Instant::now() < until, "missing {path:?}");
        std::thread::sleep(Duration::from_millis(5));
    }
}
fn trace(rig: &Rig) -> Vec<(u128, String)> {
    fs::read_to_string(rig.dir().join("agent-wait-trace"))
        .unwrap()
        .lines()
        .map(|line| {
            let (time, command) = line.split_once(' ').unwrap();
            (time.parse().unwrap(), command.to_owned())
        })
        .collect()
}

fn watch_stalled_probe_exit(dir: PathBuf) -> u128 {
    use std::io::Write;
    wait_file(&dir.join("stalled-probe-pid"));
    let pid = fs::read_to_string(dir.join("stalled-probe-pid")).unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        let stat = fs::read_to_string(format!("/proc/{}/stat", pid.trim()));
        let exited = stat.as_ref().map_or(true, |text| {
            text.rsplit_once(')').unwrap().1.split_whitespace().next() == Some("Z")
        });
        if exited {
            break;
        }
        assert!(Instant::now() < until, "stalled probe never terminated");
        std::thread::sleep(Duration::from_millis(2));
    }
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    writeln!(
        fs::OpenOptions::new()
            .append(true)
            .open(dir.join("agent-wait-trace"))
            .unwrap(),
        "{time} # stalled-probe-exited"
    )
    .unwrap();
    time
}

fn agent_timeout(error: &RuntimeError) {
    assert_eq!(error.code, SandboxErrorCode::GuestUnavailable, "{error:?}");
    assert_eq!(
        error.readiness_reason(),
        Some(ReadinessFailureReason::AgentTimeout),
        "{error:?}"
    );
    assert!(!error.is_enforcement_inconclusive());
}

// These tests enter the real readiness loop, then rendezvous immediately
// before a selected registry acquisition. The holder keeps closed=false.
fn expired_state_registry_admission(state: bool, observed: bool) {
    for fenced in [false, true] {
        if observed && !fenced {
            continue; // Only the fenced API accepts a pass retained across re-entry.
        }
        let mut rig = Rig::new("default", fenced);
        rig.client.agent_timeout = Duration::from_millis(700);
        rig.control("agent-wait-trace", "");
        let mut wait = rig.client.agent_wait();
        if observed {
            // Establish Running through a real successful wait; do not forge
            // the classifier's state. The next wait's INITIAL read then stalls.
            rig.control("agent-probe-script", "exit 0");
            rig.client
                .wait_for_agent_fenced(&rig.bound, &mut wait)
                .unwrap();
            rig.control("incus.log", "");
            rig.control("agent-wait-trace", "");
        }
        let needle = if state {
            "/state?"
        } else {
            "/1.0/instances/wssp-sbx-sbx-1?"
        };
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        let start = Instant::now();
        let result = std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                super::client::admission_test_gate::arm(needle, 0, entered_tx, resume_rx);
                if fenced {
                    rig.client.wait_for_agent_fenced(&rig.bound, &mut wait)
                } else {
                    rig.wait(false)
                }
            });
            let supplied = entered_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            rig.client.host_children.with_registry_locked_for_test(|| {
                resume_tx.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(900));
            });
            let result = worker.join().unwrap();
            eprintln!(
                "r3 expired state={state} fenced={fenced} observed={observed}: deadline={supplied:?}, elapsed={:?}, trace={:?}",
                start.elapsed(),
                trace(&rig)
            );
            result
        });
        let error = result.unwrap_err();
        if observed {
            agent_timeout(&error);
        } else {
            unobserved_state_timeout(&error);
        }
        let calls = trace(&rig);
        assert_eq!(calls.len(), usize::from(state), "late dispatch: {calls:?}");
        if state {
            assert!(calls[0].1.contains("/1.0/instances/wssp-sbx-sbx-1?"));
        }
        assert_eq!(rig.probes(), 0);
        assert!(!rig.lines().iter().any(|line| line.starts_with("monitor ")));
        rig.no_loss();
        assert!(rig.client.host_children.is_empty());
    }
}

#[test]
fn r3_initial_state_binding_registry_expiry_dispatches_nothing() {
    expired_state_registry_admission(false, false);
}

#[test]
fn r3_state_registry_expiry_dispatches_only_prior_binding() {
    expired_state_registry_admission(true, false);
}

#[test]
fn r3_observed_pass_initial_binding_expiry_is_agent_timeout() {
    expired_state_registry_admission(false, true);
}

#[test]
fn r3_observed_pass_state_expiry_is_agent_timeout() {
    expired_state_registry_admission(true, true);
}

fn unobserved_state_timeout(error: &RuntimeError) {
    // Existing contract: no Running/Starting fact means host-query Timeout,
    // not a claim that an observed guest's agent failed to become ready.
    assert_eq!(error.code, SandboxErrorCode::Timeout, "{error:?}");
    assert_eq!(error.readiness_reason(), None, "{error:?}");
    assert!(!error.is_enforcement_inconclusive());
}

fn observe_stalled_read_exit(dir: &Path) -> Instant {
    wait_file(&dir.join("stalled-probe-pid"));
    let pid = fs::read_to_string(dir.join("stalled-probe-pid")).unwrap();
    let until = Instant::now() + Duration::from_secs(8);
    loop {
        let stat = fs::read_to_string(format!("/proc/{}/stat", pid.trim()));
        if stat.as_ref().map_or(true, |text| {
            text.rsplit_once(')').unwrap().1.split_whitespace().next() == Some("Z")
        }) {
            return Instant::now();
        }
        assert!(Instant::now() < until, "stalled read {pid} survived");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn partial_read_registry_admission(needle: &str, skip: usize, prior_calls: usize) {
    let mut rig = Rig::new("default", true);
    rig.client.agent_timeout = Duration::from_secs(2);
    rig.control("agent-wait-trace", "");
    rig.wrap_cli(
        r#"
if [ -f "$d/admission-stall" ]; then
  printf '%s' "$$" > "$d/stalled-probe-pid"
  sleep 60
  exit 0
fi
"#,
    );
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    let start = Instant::now();
    let (result, finished, killed, deadline) = std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            super::client::admission_test_gate::arm(needle, skip, entered_tx, resume_rx);
            let result = rig.wait(true);
            (result, Instant::now())
        });
        let supplied = entered_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        // A state helper without an absolute deadline would supply None:
        // then compare against the same original readiness budget.
        let deadline = supplied.unwrap_or(start + rig.client.agent_timeout);
        rig.client.host_children.with_registry_locked_for_test(|| {
            resume_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(1200));
            rig.control("admission-stall", "");
            assert!(Instant::now() < deadline - Duration::from_millis(300));
        });
        let observer = scope.spawn(|| observe_stalled_read_exit(rig.dir()));
        let (result, finished) = worker.join().unwrap();
        (result, finished, observer.join().unwrap(), deadline)
    });
    let overrun = killed.saturating_duration_since(deadline);
    let reap_slack = finished.saturating_duration_since(killed);
    eprintln!(
        "r3 partial {needle} skip={skip}: admission=1200ms, total={:?}, kill overrun={overrun:?}, exit->return={reap_slack:?}, trace={:?}",
        finished.duration_since(start),
        trace(&rig)
    );
    let error = result.unwrap_err();
    if prior_calls < 2 {
        unobserved_state_timeout(&error);
    } else {
        agent_timeout(&error);
    }
    assert!(
        killed >= deadline - Duration::from_millis(100),
        "premature kill"
    );
    assert!(
        overrun < Duration::from_millis(350),
        "renewed child wait: {overrun:?}"
    );
    assert!(
        reap_slack < Duration::from_millis(350),
        "reap slack: {reap_slack:?}"
    );
    assert_eq!(trace(&rig).len(), prior_calls, "unexpected later dispatch");
    assert_eq!(rig.probes(), 0);
    let pid = fs::read_to_string(rig.dir().join("stalled-probe-pid")).unwrap();
    assert!(!Path::new(&format!("/proc/{pid}")).exists(), "not reaped");
    rig.no_loss();
    assert!(rig.client.host_children.is_empty());
}

macro_rules! partial_admission_case {
    ($name:ident, $needle:literal, $skip:literal, $prior:literal) => {
        #[test]
        fn $name() {
            partial_read_registry_admission($needle, $skip, $prior);
        }
    };
}

// Complete observation inventory: two state reads, all three fence reads,
// and the probe binding. Metadata ordinals distinguish their shared URL.
partial_admission_case!(
    r3_partial_initial_binding_keeps_deadline,
    "/1.0/instances/wssp-sbx-sbx-1?",
    0,
    0
);
partial_admission_case!(r3_partial_state_keeps_deadline, "/state?", 0, 1);
partial_admission_case!(
    r3_partial_network_fence_keeps_deadline,
    "/1.0/networks/",
    0,
    2
);
partial_admission_case!(
    r3_partial_acl_fence_keeps_deadline,
    "/1.0/network-acls/",
    0,
    3
);
partial_admission_case!(
    r3_partial_devices_fence_keeps_deadline,
    "/1.0/instances/wssp-sbx-sbx-1?",
    1,
    4
);
partial_admission_case!(
    r3_partial_probe_binding_keeps_deadline,
    "/1.0/instances/wssp-sbx-sbx-1?",
    2,
    5
);

#[test]
fn r3_lock_lookup_and_contention_share_read_deadline() {
    let mut rig = Rig::new("default", true);
    rig.client.agent_timeout = Duration::from_millis(1600);
    let lock = rig.client.sandbox_lock("sbx-1");
    let guard = lock.lock().unwrap();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    let (error, finished, deadline) = std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            super::client::admission_test_gate::arm("sandbox-lock", 0, entered_tx, resume_rx);
            let error = rig.wait(true).unwrap_err();
            (error, Instant::now())
        });
        // The scoped prober exists now. Delay its real lock lookup, then
        // let it contend on the real sandbox lock with only the remainder.
        let deadline = entered_rx
            .recv_timeout(Duration::from_secs(3))
            .unwrap()
            .unwrap();
        let registry = rig.client.sandbox_locks.lock().unwrap();
        resume_tx.send(()).unwrap();
        std::thread::sleep(Duration::from_millis(900));
        drop(registry);
        let (error, finished) = worker.join().unwrap();
        (error, finished, deadline)
    });
    drop(guard);
    let overrun = finished.saturating_duration_since(deadline);
    eprintln!("r3 lock lookup=900ms then contention: deadline overrun={overrun:?}: {error:?}");
    agent_timeout(&error);
    assert!(finished >= deadline, "premature lock timeout");
    assert!(
        overrun < Duration::from_millis(300),
        "lock budget renewed after lookup: {overrun:?}"
    );
    assert!(
        !rig.lines()
            .iter()
            .any(|line| line.contains("/1.0/networks/"))
    );
    assert_eq!(rig.probes(), 0);
    rig.no_loss();
    assert!(rig.client.host_children.is_empty());
}

#[test]
fn r3_lock_wait_spends_prior_state_read_time() {
    let mut rig = Rig::new("default", true);
    rig.client.agent_timeout = Duration::from_millis(1600);
    rig.control("agent-wait-state-script", "sleep 0.9");
    let lock = rig.client.sandbox_lock("sbx-1");
    let guard = lock.lock().unwrap();
    let start = Instant::now();
    let error = rig.wait(true).unwrap_err();
    let elapsed = start.elapsed();
    drop(guard);
    eprintln!("r3 state + contended sandbox lock = {elapsed:?}: {error:?}");
    agent_timeout(&error);
    assert!(elapsed >= Duration::from_millis(1500));
    assert!(
        elapsed < Duration::from_millis(1950),
        "renewed lock wait: {elapsed:?}"
    );
    assert!(
        !rig.lines()
            .iter()
            .any(|line| line.contains("/1.0/networks/"))
    );
    assert_eq!(rig.probes(), 0);
    rig.no_loss();
    assert!(rig.client.host_children.is_empty());
}

fn drift(error: &RuntimeError, rig: &Rig) {
    assert_eq!(error.code, SandboxErrorCode::GuestUnavailable, "{error:?}");
    assert_ne!(
        error.readiness_reason(),
        Some(ReadinessFailureReason::AgentTimeout)
    );
    assert!(!error.is_enforcement_inconclusive());
    let loss = rig.dir().join("host-state/enforcement-losses/sbx-1.json");
    let value: serde_json::Value = serde_json::from_slice(&fs::read(loss).unwrap()).unwrap();
    assert!(value.is_object());
}

#[test]
fn monitor_wake_runs_fence_before_probe_and_reaps_on_ready() {
    let rig = Rig::new("default", true);
    rig.monitor(&wake_script());
    let start = Instant::now();
    rig.wait(true).unwrap();
    assert!(
        start.elapsed() < Duration::from_millis(1500),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(rig.probes(), 2);
    let lines = rig.lines();
    let marker = lines.iter().position(|l| l == "# event").unwrap();
    let after = &lines[marker + 1..];
    let find = |needle: &str| after.iter().position(|l| l.contains(needle)).unwrap();
    let network = find("/1.0/networks/");
    let acl = find("/1.0/network-acls/");
    let exec = after.iter().position(|l| l.starts_with("exec ")).unwrap();
    assert!(network < acl && acl < exec, "{after:?}");
    assert!(
        after[acl + 1..exec]
            .iter()
            .any(|l| l.contains(&format!("/1.0/instances/{INSTANCE}?"))),
        "devices fence missing: {after:?}"
    );
    rig.no_loss();
    rig.reaped();
}

#[test]
fn monitor_wake_still_fences_and_catches_pre_event_drift() {
    let rig = Rig::new("default", true);
    rig.monitor(&format!(
        "printf 'eth0,network=foreign' > \"$d/device-eth0\"\n{}",
        wake_script()
    ));
    drift(&rig.wait(true).unwrap_err(), &rig);
    assert_eq!(rig.probes(), 1, "drift must refuse the next probe");
    rig.reaped();
}

#[test]
fn r2_stalled_probe_and_late_event_is_agent_timeout() {
    let mut rig = Rig::new("default", true);
    rig.client.agent_timeout = Duration::from_millis(900);
    let clock = Arc::new(Mutex::new(Instant::now()));
    rig.client.readiness_clock = Some(clock.clone());
    rig.control("agent-wait-trace", "");
    rig.control(
        "agent-probe-script",
        r#"
if [ ! -f "$1/probe-first" ]; then touch "$1/probe-first"; exit 1; fi
touch "$1/probe-stalled"
sleep 60
"#,
    );
    rig.monitor(&format!("sleep 0.1\n{}\nwhile [ ! -f \"$d/budget-spent\" ]; do sleep 0.005; done\n{}\ntouch \"$d/late-event\"\nsleep 60", emit(&format!("/1.0/instances/{INSTANCE}")), emit(&format!("/1.0/instances/{INSTANCE}"))));
    let dir = rig.dir().to_owned();
    let spender = std::thread::spawn(move || {
        wait_file(&dir.join("probe-stalled"));
        *clock.lock().unwrap() += Duration::from_secs(1);
        let spent = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        fs::write(dir.join("budget-spent"), "").unwrap();
        spent
    });
    agent_timeout(&rig.wait(true).unwrap_err());
    let spent = spender.join().unwrap();
    assert!(
        rig.dir().join("late-event").exists(),
        "a matching event arrived after budget exhaustion"
    );
    let trace = fs::read_to_string(rig.dir().join("agent-wait-trace")).unwrap();
    assert!(
        trace
            .lines()
            .all(|l| l.split_once(' ').unwrap().0.parse::<u128>().unwrap() <= spent),
        "post-deadline Incus call: {trace}"
    );
    assert_eq!(rig.probes(), 2);
    rig.no_loss();
    rig.reaped();
}

#[test]
fn r2_fence_timeout_at_spent_budget_is_agent_timeout() {
    let mut rig = Rig::new("default", true);
    rig.client.agent_timeout = Duration::from_millis(600);
    rig.control("barrier-acl-read", "0");
    rig.control("agent-wait-trace", "");
    let start = Instant::now();
    let deadline = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        + rig.client.agent_timeout.as_nanos();
    agent_timeout(&rig.wait(true).unwrap_err());
    assert!(start.elapsed() < Duration::from_millis(1500));
    let trace = fs::read_to_string(rig.dir().join("agent-wait-trace")).unwrap();
    assert!(
        trace.contains("/1.0/network-acls/"),
        "fence must actually time out: {trace}"
    );
    assert!(
        trace
            .lines()
            .all(|l| l.split_once(' ').unwrap().0.parse::<u128>().unwrap() < deadline),
        "{trace}"
    );
    assert_eq!(rig.probes(), 0);
    rig.no_loss();
    assert!(rig.client.host_children.is_empty());
}

#[test]
fn sequential_fence_reads_borrow_one_budget_and_never_start_devices_late() {
    let mut rig = Rig::new("default", true);
    rig.client.agent_timeout = Duration::from_millis(1000);
    rig.control("agent-wait-trace", "");
    // Each answer is valid, but each costs ~60% of the original remaining
    // budget. The ACL must be cut by the shared deadline, before devices.
    rig.wrap_cli(
        r#"
case "$*" in
  *'/1.0/networks/'*|*'/1.0/network-acls/'*)
    "$original" "$@" > "$d/fence-response" || exit $?
    sleep 0.6
    cat "$d/fence-response"
    exit 0
    ;;
esac
"#,
    );
    let start = Instant::now();
    let deadline = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
        + rig.client.agent_timeout.as_nanos();
    agent_timeout(&rig.wait(true).unwrap_err());
    assert!(start.elapsed() >= Duration::from_millis(950));
    assert!(
        start.elapsed() < Duration::from_millis(1300),
        "borrowed budget overrun: {:?}",
        start.elapsed()
    );
    let trace = fs::read_to_string(rig.dir().join("agent-wait-trace")).unwrap();
    assert!(
        trace.contains("/1.0/networks/") && trace.contains("/1.0/network-acls/"),
        "both reads must start: {trace}"
    );
    assert!(
        trace
            .lines()
            .all(|line| line.split_once(' ').unwrap().0.parse::<u128>().unwrap() < deadline),
        "late command: {trace}"
    );
    // The sole metadata GET was the initial state binding, before the fence.
    assert_eq!(
        trace
            .lines()
            .filter(|l| l.contains(&format!("/1.0/instances/{INSTANCE}?")))
            .count(),
        1,
        "devices were dispatched: {trace}"
    );
    assert_eq!(rig.probes(), 0);
    rig.no_loss();
    assert!(rig.client.host_children.is_empty());
}

const FENCE_BARRIER: &str = r#"
case "$*" in
  *'/1.0/networks/'*)
    touch "$d/fence-entered"
    while [ ! -f "$d/fence-release" ]; do sleep 0.005; done
    ACTION
    ;;
esac
"#;

#[test]
fn spent_readiness_budget_preserves_closed_permit_and_non_timeout_fence_errors() {
    for overflow in [false, true] {
        let mut rig = Rig::new("default", true);
        rig.client.agent_timeout = Duration::from_millis(700);
        let clock = Arc::new(Mutex::new(Instant::now()));
        rig.client.readiness_clock = Some(clock.clone());
        let permit = Arc::new(RuntimePermit::default());
        rig.client.cancelled = Some(permit.clone());
        rig.wrap_cli(&FENCE_BARRIER.replace(
            "ACTION",
            if overflow {
                "head -c 9000000 /dev/zero; sleep 60; exit 0"
            } else {
                "sleep 60; exit 0"
            },
        ));
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| rig.wait(true));
            wait_file(&rig.dir().join("fence-entered"));
            *clock.lock().unwrap() += Duration::from_secs(1);
            if !overflow {
                permit.close();
            }
            rig.control("fence-release", "");
            let error = worker.join().unwrap().unwrap_err();
            assert_eq!(error.code, SandboxErrorCode::UnknownOutcome, "{error:?}");
            assert_ne!(
                error.readiness_reason(),
                Some(ReadinessFailureReason::AgentTimeout)
            );
            if overflow {
                assert!(error.message.contains("output exceeds limit"), "{error:?}");
                assert!(error.is_enforcement_inconclusive());
            } else {
                assert!(!error.is_enforcement_inconclusive());
            }
        });
        assert_eq!(rig.probes(), 0);
        rig.no_loss();
        assert!(rig.client.host_children.is_empty());
    }
}

#[test]
fn spent_readiness_budget_preserves_revocation_during_stalled_probe() {
    let mut rig = Rig::new("default", true);
    let clock = Arc::new(Mutex::new(Instant::now()));
    rig.client.readiness_clock = Some(clock.clone());
    let permit = Arc::new(RuntimePermit::default());
    rig.client.cancelled = Some(permit.clone());
    rig.control("agent-probe-script", "touch \"$1/probe-stalled\"\nsleep 60");
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| rig.wait(true));
        wait_file(&rig.dir().join("probe-stalled"));
        *clock.lock().unwrap() += Duration::from_secs(61);
        permit.revoke();
        let error = worker.join().unwrap().unwrap_err();
        assert_eq!(error.code, SandboxErrorCode::UnknownOutcome, "{error:?}");
        assert_ne!(
            error.readiness_reason(),
            Some(ReadinessFailureReason::AgentTimeout)
        );
        assert!(!error.is_enforcement_inconclusive());
    });
    assert_eq!(rig.probes(), 1);
    rig.no_loss();
    assert!(rig.client.host_children.is_empty());
}

#[test]
fn spent_readiness_budget_preserves_confirmed_drift_and_loss_record() {
    let mut rig = Rig::new("default", true);
    let clock = Arc::new(Mutex::new(Instant::now()));
    rig.client.readiness_clock = Some(clock.clone());
    rig.wrap_cli(&FENCE_BARRIER.replace("ACTION", ":"));
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| rig.wait(true));
        wait_file(&rig.dir().join("fence-entered"));
        rig.control("device-eth0", "eth0,network=foreign");
        *clock.lock().unwrap() += Duration::from_secs(61);
        rig.control("fence-release", "");
        drift(&worker.join().unwrap().unwrap_err(), &rig);
    });
    assert_eq!(rig.probes(), 0);
    assert!(rig.client.host_children.is_empty());
}

#[test]
fn held_dns_transition_ends_at_readiness_deadline_without_drift() {
    let mut rig = Rig::new("default", true);
    rig.client.agent_timeout = Duration::from_millis(700);
    let transition = rig.client.begin_dns_transition("sbx-1");
    let start = Instant::now();
    agent_timeout(&rig.wait(true).unwrap_err());
    assert!(start.elapsed() >= Duration::from_millis(650));
    assert!(
        start.elapsed() < Duration::from_millis(1100),
        "coherence loop outlived readiness: {:?}",
        start.elapsed()
    );
    drop(transition);
    assert_eq!(rig.probes(), 0);
    rig.no_loss();
    assert!(rig.client.host_children.is_empty());
    // A completed legitimate transition still allows the same fenced wait.
    rig.client.agent_timeout = Duration::from_secs(5);
    rig.control("agent-probe-script", "exit 0");
    rig.wait(true).unwrap();
    assert_eq!(rig.probes(), 1);
}

#[test]
fn fence_lock_wait_distinguishes_readiness_deadline_from_call_bound() {
    for spent_readiness in [true, false] {
        let mut rig = Rig::new("default", true);
        rig.client.agent_timeout = if spent_readiness {
            Duration::from_millis(700)
        } else {
            Duration::from_secs(60)
        };
        let mut wait = rig.client.agent_wait();
        // The AgentWait retains its own budget; host calls use the shorter one.
        if !spent_readiness {
            rig.client.agent_timeout = Duration::from_millis(350);
        }
        let lock = rig.client.sandbox_lock("sbx-1");
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                let _guard = lock.lock().unwrap();
                locked_tx.send(()).unwrap();
                // A panic in the test must not leave a scoped holder blocked.
                let _ = release_rx.recv_timeout(Duration::from_secs(3));
            });
            locked_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            let start = Instant::now();
            let error = rig
                .client
                .wait_for_agent_fenced(&rig.bound, &mut wait)
                .unwrap_err();
            release_tx.send(()).unwrap();
            assert!(start.elapsed() < Duration::from_millis(1100));
            if spent_readiness {
                agent_timeout(&error);
            } else {
                assert!(error.is_enforcement_inconclusive(), "{error:?}");
                assert_ne!(
                    error.readiness_reason(),
                    Some(ReadinessFailureReason::AgentTimeout)
                );
                assert!(!wait.remaining().is_zero());
            }
        });
        assert_eq!(rig.probes(), 0);
        assert!(!rig.lines().iter().any(|l| l.contains("/1.0/networks/")));
        rig.no_loss();
        assert!(rig.client.host_children.is_empty());
    }
}

#[test]
fn r4_cached_refusal_healed_ready() {
    let rig = Rig::new("default", true);
    rig.client
        .policy_refusals
        .lock()
        .unwrap()
        .insert("sbx-1".into());
    rig.control("agent-probe-script", "exit 0");
    rig.wait(true).unwrap();
    assert!(!rig.client.policy_refusals.lock().unwrap().contains("sbx-1"));
    assert_eq!(rig.probes(), 1);
    assert!(rig.lines().iter().any(|l| l.contains("/1.0/network-acls/")));
    assert!(
        !rig.lines().iter().any(|l| l.starts_with("monitor ")),
        "first probe answered: no monitor"
    );
}

#[test]
fn r4_cached_refusal_unhealed_inconclusive_zero_probes() {
    let rig = Rig::new("default", true);
    rig.client
        .policy_refusals
        .lock()
        .unwrap()
        .insert("sbx-1".into());
    rig.control("fail-acl-read", "1000");
    let error = rig.wait(true).unwrap_err();
    assert!(error.is_enforcement_inconclusive(), "{error:?}");
    assert_ne!(error.code, SandboxErrorCode::GuestUnavailable);
    assert!(rig.client.policy_refusals.lock().unwrap().contains("sbx-1"));
    assert!(rig.lines().iter().any(|l| l.contains("/1.0/network-acls/")));
    assert_eq!(rig.probes(), 0);
    rig.no_loss();
}

#[test]
fn r4_cached_refusal_budget_exhausted_agent_timeout_without_fence() {
    let mut rig = Rig::new("default", true);
    rig.client
        .policy_refusals
        .lock()
        .unwrap()
        .insert("sbx-1".into());
    let clock = Arc::new(Mutex::new(Instant::now()));
    rig.client.readiness_clock = Some(clock.clone());
    let mut wait = rig.client.agent_wait();
    rig.control(
        "agent-wait-state-script",
        "touch \"$1/state-entered\"\nwhile [ ! -f \"$1/state-release\" ]; do sleep 0.005; done",
    );
    let dir = rig.dir().to_owned();
    let spender = std::thread::spawn(move || {
        wait_file(&dir.join("state-entered"));
        *clock.lock().unwrap() += Duration::from_secs(61);
        fs::write(dir.join("state-release"), "").unwrap();
    });
    agent_timeout(
        &rig.client
            .wait_for_agent_fenced(&rig.bound, &mut wait)
            .unwrap_err(),
    );
    spender.join().unwrap();
    assert!(
        !rig.lines().iter().any(|l| l.contains("/1.0/networks/")
            || l.contains("/1.0/network-acls/")
            || l.starts_with("exec ")
            || l.starts_with("monitor ")),
        "spent budget must issue no fence, probe or monitor"
    );
    rig.no_loss();
}

#[test]
fn r5_stalled_probe_killed_at_probe_timeout_then_drift_detected() {
    let rig = Rig::new("default", true);
    rig.monitor(&wake_script());
    rig.control("agent-wait-trace", "");
    rig.control(
        "agent-probe-script",
        r#"
if [ ! -f "$1/probe-first" ]; then touch "$1/probe-first"; exit 1; fi
printf 'eth0,network=foreign' > "$1/device-eth0"
echo $$ > "$1/stalled-probe-pid"
sleep 60
"#,
    );
    let dir = rig.dir().to_owned();
    let observer = std::thread::spawn(move || watch_stalled_probe_exit(dir));
    let start = Instant::now();
    drift(&rig.wait(true).unwrap_err(), &rig);
    let exited = observer.join().unwrap();
    let trace = trace(&rig);
    let issued = trace
        .iter()
        .filter(|(_, cmd)| cmd.starts_with("exec ") && cmd.ends_with(" -- true"))
        .nth(1)
        .unwrap()
        .0;
    let next_fence = trace
        .iter()
        .find(|(time, cmd)| *time > issued && cmd.contains("/1.0/networks/"))
        .unwrap()
        .0;
    let probe_lifetime = Duration::from_nanos((exited - issued).try_into().unwrap());
    let resume = Duration::from_nanos(next_fence.saturating_sub(exited).try_into().unwrap());
    assert!(
        (Duration::from_millis(4700)..Duration::from_millis(5800)).contains(&probe_lifetime),
        "5 s probe cap: {probe_lifetime:?}; trace={trace:?}"
    );
    assert!(
        resume < Duration::from_secs(1),
        "post-kill fence pause: {resume:?}; trace={trace:?}"
    );
    eprintln!(
        "r5 overall={:?}; issue->exit={probe_lifetime:?}; exit->fence={resume:?}",
        start.elapsed()
    );
    assert_eq!(rig.probes(), 2);
    rig.reaped();
}

fn fallback(body: Option<&str>) {
    let rig = Rig::new("default", false);
    if let Some(body) = body {
        rig.monitor(body);
    }
    let start = Instant::now();
    rig.wait(false).unwrap();
    assert!(
        start.elapsed() >= Duration::from_millis(1900),
        "{:?}",
        start.elapsed()
    );
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(rig.probes(), 2);
    assert_eq!(
        rig.lines()
            .iter()
            .filter(|l| l.starts_with("monitor "))
            .count(),
        1
    );
    rig.reaped();
}
#[test]
fn monitor_unsupported_falls_back_to_poll() {
    fallback(None);
}
#[test]
fn monitor_eof_mid_wait_falls_back() {
    fallback(Some("sleep 0.1\nexit 0"));
}
#[test]
fn monitor_overlong_line_falls_back_and_reaps() {
    fallback(Some("head -c 65537 /dev/zero | tr '\\000' x\nsleep 60"));
}

#[test]
fn refused_monitor_reader_reaps_and_preserves_two_second_polling() {
    let mut rig = Rig::new("default", true);
    rig.client.monitor_reader_refused = true;
    rig.monitor("sleep 60");
    let start = Instant::now();
    rig.wait(true).unwrap();
    assert!(start.elapsed() >= Duration::from_millis(1900));
    assert!(start.elapsed() < Duration::from_secs(4));
    assert_eq!(rig.probes(), 2);
    assert!(rig.client.host_children.is_empty());
    // Reader refusal may kill the spawned shell before its first statement.
    // If it got far enough to record the PID, require its /proc entry gone.
    if rig.dir().join("monitor-pid").exists() {
        rig.reaped();
    }
    rig.client.shutdown_local_children().unwrap();
    rig.no_loss();
}

/// Even on assertion unwind the test must close the escaped pipe holder.

#[test]
fn monitor_escaped_stdout_holder_does_not_delay_or_leak_the_wait() {
    for exit in [false, true] {
        let rig = Rig::new("default", false);
        rig.control("agent-probe-script", "if [ ! -f \"$1/probe-first\" ]; then touch \"$1/probe-first\"; exit 1; fi\ntouch \"$1/ready-probe\"\nwhile [ ! -f \"$1/release-probe\" ]; do sleep 0.005; done\nexit 0");
        // The escaped sleeper publishes its own identity (pid and kernel
        // start time) before it sleeps.
        rig.control(
            "escape.sh",
            &format!(
                "wssp_pid=$$ wssp_at=\"$1/escaped-pid\"\n{}\nexec sleep 60\n",
                crate::managed_child::PUBLISH_IDENTITY
            ),
        );
        rig.monitor(&format!(
            "setsid /bin/sh \"$d/escape.sh\" \"$d\" < /dev/null 2>/dev/null &\nwhile [ ! -f \"$d/escaped-pid\" ]; do sleep 0.005; done\n{}",
            if exit { "exit 0" } else { "exec sleep 60" }
        ));
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| rig.wait(false));
            // The escaped `setsid` sleeper (not our child): killed at the end
            // of this iteration through a pidfd verified against the
            // identity it published.
            let (pid, start) =
                crate::managed_child::published_identity(&rig.dir().join("escaped-pid"));
            let _escaped = crate::managed_child::Pinned::new(pid, start);
            wait_file(&rig.dir().join("ready-probe"));
            // Start timing only when readiness is about to return: the
            // ordinary two-second poll is outside the reader cleanup bound.
            let start = Instant::now();
            rig.control("release-probe", "");
            worker.join().unwrap().unwrap();
            assert!(
                start.elapsed() < Duration::from_millis(1500),
                "monitor cleanup exceeded REAP_BOUND + slack: {:?}",
                start.elapsed()
            );
            rig.reaped();
            rig.client.shutdown_local_children().unwrap();
        });
    }
}

#[test]
fn nondefault_project_exact_source_and_malformed_lines() {
    for (source, wakes) in [
        (
            format!("/1.0/instances/{INSTANCE}?x=1&project=tenant-a&z=2"),
            true,
        ),
        (format!("/1.0/instances/{INSTANCE}?project=foreign"), false),
        (
            "/1.0/instances/wssp-sbx-sbx-10?project=tenant-a".into(),
            false,
        ),
        ("/1.0/instances/another?project=tenant-a".into(), false),
    ] {
        let rig = Rig::new("tenant-a", false);
        rig.monitor(&format!(
            "printf '%s\\n' '{{broken' '[]'\nsleep 0.1\n{}\nsleep 60",
            emit(&source)
        ));
        let start = Instant::now();
        rig.wait(false).unwrap();
        let elapsed = start.elapsed();
        if wakes {
            assert!(
                elapsed < Duration::from_millis(1500),
                "{source}: {elapsed:?}"
            );
        } else {
            assert!(
                elapsed >= Duration::from_millis(1900),
                "{source}: {elapsed:?}"
            );
        }
        assert_eq!(
            fs::read_to_string(rig.dir().join("monitor-project")).unwrap(),
            "tenant-a"
        );
        assert_eq!(rig.probes(), 2);
        rig.reaped();
    }
}

#[test]
fn monitor_reaped_on_agent_timeout() {
    let mut rig = Rig::new("default", false);
    rig.client.agent_timeout = Duration::from_millis(600);
    rig.control("agent-probe-script", "exit 1");
    rig.monitor("sleep 60");
    agent_timeout(&rig.wait(false).unwrap_err());
    rig.reaped();
    rig.no_loss();
}

#[test]
fn monitor_reaped_on_permit_revocation_mid_sleep() {
    let mut rig = Rig::new("default", false);
    let permit = Arc::new(RuntimePermit::default());
    rig.client.cancelled = Some(permit.clone());
    rig.monitor("sleep 60");
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| rig.wait(false));
        wait_file(&rig.dir().join("monitor-pid"));
        permit.revoke();
        let start = Instant::now();
        let error = worker.join().unwrap().unwrap_err();
        assert_eq!(error.code, SandboxErrorCode::UnknownOutcome);
        assert!(!error.is_enforcement_inconclusive());
        assert!(start.elapsed() < Duration::from_secs(2));
    });
    rig.reaped();
}

#[test]
fn monitor_shutdown_during_sleep_reaps_promptly_and_wait_ends() {
    let rig = Rig::new("default", false);
    rig.monitor("sleep 60");
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| rig.wait(false));
        wait_file(&rig.dir().join("monitor-pid"));
        let start = Instant::now();
        rig.client.shutdown_local_children().unwrap();
        let error = worker.join().unwrap().unwrap_err();
        assert_eq!(error.code, SandboxErrorCode::UnknownOutcome);
        assert!(start.elapsed() < Duration::from_millis(500));
    });
    rig.reaped();
}

#[test]
fn monitor_event_flood_is_rate_bounded() {
    let mut rig = Rig::new("default", false);
    // Enough time for several real fenced ticks even on a loaded host;
    // measure the rate at issue boundaries, independently of setup cost.
    rig.client.agent_timeout = Duration::from_secs(8);
    rig.control("agent-wait-trace", "");
    rig.control("agent-probe-script", "exit 1");
    rig.monitor(&format!(
        "while :; do {}; sleep 0.005; done",
        emit(&format!("/1.0/instances/{INSTANCE}"))
    ));
    agent_timeout(&rig.wait(false).unwrap_err());
    let trace = trace(&rig);
    let probes: Vec<_> = trace
        .iter()
        .filter(|(_, cmd)| cmd.starts_with("exec ") && cmd.ends_with(" -- true"))
        .map(|(time, _)| *time)
        .collect();
    assert!(
        probes.len() >= 3,
        "matching flood must wake multiple ticks: {trace:?}"
    );
    for pair in probes.windows(2) {
        assert!(
            pair[1] - pair[0] >= Duration::from_millis(250).as_nanos(),
            "more than one probe in a WAKE_FLOOR window: {trace:?}"
        );
    }
    // A disabled wake hint would retain the 2 s poll. At least one full
    // tick must fit below it; total probe count alone is not a wake proof.
    assert!(
        probes
            .windows(2)
            .any(|p| p[1] - p[0] < Duration::from_secs(1).as_nanos()),
        "flood never shortened polling: {trace:?}"
    );
    rig.reaped();
}

#[test]
fn probe_binding_and_exec_share_one_five_second_deadline() {
    let rig = Rig::new("default", true);
    // State binding and device fence precede the probe's binding refresh.
    rig.control("agent-wait-binding-delay", "2 3");
    rig.control(
        "agent-probe-script",
        "printf 'eth0,network=foreign' > \"$1/device-eth0\"\nsleep 60",
    );
    let start = Instant::now();
    drift(&rig.wait(true).unwrap_err(), &rig);
    assert!(start.elapsed() >= Duration::from_secs(5));
    assert!(
        start.elapsed() < Duration::from_millis(6800),
        "binding + exec reused their timeout: {:?}",
        start.elapsed()
    );
    assert_eq!(rig.probes(), 1);
    rig.reaped();
}

#[test]
fn state_query_never_issues_state_after_binding_spends_the_bound() {
    let rig = Rig::new("default", false);
    rig.control("agent-wait-binding-delay", "0 0.4");
    // Return the successful metadata result AFTER the 350 ms deadline.
    // Without the remaining-time resample, /state would now be dispatched.
    super::client::final_poll_edge::arm();
    let error = rig
        .client
        .bounded(Duration::from_millis(350))
        .query_instance_state(&rig.bound)
        .unwrap_err();
    assert_eq!(error.code, SandboxErrorCode::Timeout);
    assert_eq!(error.message, "instance state read budget exhausted");
    assert_eq!(rig.lines().len(), 1);
    assert!(!rig.lines().iter().any(|l| l.contains("/state?")));
    assert!(rig.client.host_children.is_empty());
}

#[test]
fn state_query_binding_and_state_share_one_deadline() {
    let rig = Rig::new("default", false);
    rig.control("agent-wait-binding-delay", "0 0.3");
    rig.control("slow-instance-state-query", "2");
    let start = Instant::now();
    let error = rig
        .client
        .bounded(Duration::from_millis(500))
        .query_instance_state(&rig.bound)
        .unwrap_err();
    assert_eq!(error.code, SandboxErrorCode::Timeout);
    assert!(
        rig.lines().iter().any(|l| l.contains("/state?")),
        "state read must start with the remaining budget"
    );
    assert!(
        start.elapsed() < Duration::from_millis(700),
        "binding + state reused timeout: {:?}",
        start.elapsed()
    );
    assert!(rig.client.host_children.is_empty());
}

#[test]
fn probe_admission_contention_never_issues_after_deadline() {
    use super::client::TestGuestSpawnHook;
    use std::sync::atomic::{AtomicUsize, Ordering};
    // Both real locks in permit -> policy-refusal -> issue order.
    for hold_permit in [false, true] {
        let mut rig = Rig::new("default", false);
        rig.client.agent_timeout = Duration::from_millis(700);
        let permit = Arc::new(RuntimePermit::default());
        rig.client.cancelled = Some(permit.clone());
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let locked_rx = Mutex::new(locked_rx);
        let issued = Arc::new(AtomicUsize::new(0));
        let observed = issued.clone();
        rig.client.guest_spawn_hook = Some(TestGuestSpawnHook(Arc::new(move |_, admitted| {
            if admitted {
                observed.fetch_add(1, Ordering::SeqCst);
            } else {
                entered_tx.send(()).unwrap();
                locked_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(3))
                    .unwrap();
            }
        })));
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| rig.wait(false));
            entered_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            let refusals = rig.client.policy_refusals.clone();
            let _permit = hold_permit.then(|| permit.admit().unwrap());
            let _refusal = (!hold_permit).then(|| refusals.lock().unwrap());
            locked_tx.send(()).unwrap();
            let start = Instant::now();
            std::thread::sleep(Duration::from_millis(900));
            drop(_refusal);
            drop(_permit);
            agent_timeout(&worker.join().unwrap().unwrap_err());
            // Controlled contention is finite; admission must not start IO
            // after release or spend a fresh host-call budget.
            assert!(start.elapsed() < Duration::from_millis(1200));
        });
        assert_eq!(
            issued.load(Ordering::SeqCst),
            0,
            "late admission: permit={hold_permit}"
        );
        assert_eq!(rig.probes(), 0);
        rig.no_loss();
        assert!(rig.client.host_children.is_empty());
    }
}

#[test]
fn read_admission_contention_refuses_expired_absolute_budget() {
    let mut rig = Rig::new("default", false);
    let permit = Arc::new(RuntimePermit::default());
    rig.client.cancelled = Some(permit.clone());
    let client = rig
        .client
        .until(Instant::now() + Duration::from_millis(700));
    let admission = permit.admit().unwrap();
    std::thread::scope(|scope| {
        let worker =
            scope.spawn(|| client.read_bounded(&["version"], Duration::from_secs(2), 1024));
        let start = Instant::now();
        std::thread::sleep(Duration::from_millis(900));
        drop(admission);
        let error = worker.join().unwrap().unwrap_err();
        assert_eq!(error.code, SandboxErrorCode::Timeout, "{error:?}");
        assert!(start.elapsed() < Duration::from_millis(1200));
    });
    assert!(rig.lines().is_empty(), "expired read was issued");
    rig.no_loss();
    assert!(rig.client.host_children.is_empty());
}

#[test]
fn slow_snapshot_crossing_readiness_and_coherence_deadlines_is_agent_timeout() {
    let mut rig = Rig::new("default", true);
    rig.client.agent_timeout = Duration::from_millis(700);
    rig.client.coherence_budget_override = Some(Duration::from_millis(150));
    rig.control("barrier-acl-read", "0");
    rig.control("agent-wait-trace", "");
    let transition = rig.client.begin_dns_transition("sbx-1");
    let start = Instant::now();
    agent_timeout(&rig.wait(true).unwrap_err());
    assert!(start.elapsed() >= Duration::from_millis(650));
    assert!(start.elapsed() < Duration::from_millis(1200));
    let trace = fs::read_to_string(rig.dir().join("agent-wait-trace")).unwrap();
    assert!(
        trace.contains("/1.0/network-acls/"),
        "slow snapshot not reached: {trace}"
    );
    assert_eq!(rig.probes(), 0);
    rig.no_loss();
    assert!(rig.client.host_children.is_empty());
    drop(transition);
}

#[test]
fn successful_running_read_after_budget_spent_preserves_close_revoke_and_shutdown() {
    for spent in [false, true] {
        for cancellation in ["close", "revoke", "shutdown"] {
            let mut rig = Rig::new("default", true);
            let clock = Arc::new(Mutex::new(Instant::now()));
            rig.client.readiness_clock = Some(clock.clone());
            let permit = Arc::new(RuntimePermit::default());
            rig.client.cancelled = Some(permit.clone());
            rig.control(
            "agent-wait-state-script",
            "touch \"$1/state-entered\"\nwhile [ ! -f \"$1/state-release\" ]; do sleep 0.005; done",
        );
            std::thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    // Binding is wait 0; construct a queued successful /state
                    // response even when revocation wins its next process poll.
                    super::client::final_poll_edge::arm_after(1);
                    rig.wait(true)
                });
                wait_file(&rig.dir().join("state-entered"));
                if spent {
                    *clock.lock().unwrap() += Duration::from_secs(61);
                }
                match cancellation {
                    "close" => permit.close(),
                    "revoke" => permit.revoke(),
                    "shutdown" => rig.client.host_children.publish_closed_for_test(),
                    _ => unreachable!(),
                }
                rig.control("state-release", "");
                let error = worker.join().unwrap().unwrap_err();
                assert_eq!(
                    error.code,
                    SandboxErrorCode::UnknownOutcome,
                    "{cancellation}: {error:?}"
                );
                assert_ne!(
                    error.readiness_reason(),
                    Some(ReadinessFailureReason::AgentTimeout)
                );
                if spent {
                    assert!(!error.is_enforcement_inconclusive());
                }
            });
            assert_eq!(rig.probes(), 0);
            assert!(!rig.lines().iter().any(|l| l.contains("/1.0/networks/")));
            rig.no_loss();
            assert!(rig.client.host_children.is_empty());
        }
    }
}

#[test]
fn refused_monitor_custodian_spawns_nothing_and_falls_back() {
    let mut rig = Rig::new("default", true);
    rig.client.monitor_custodian_refused = true;
    rig.monitor("trap '' TERM\nsleep 60");
    let start = Instant::now();
    rig.wait(true).unwrap();
    assert!(start.elapsed() >= Duration::from_millis(1900));
    assert_eq!(rig.probes(), 2);
    assert!(!rig.lines().iter().any(|l| l.starts_with("monitor ")));
    assert!(!rig.dir().join("monitor-pid").exists());
    assert!(rig.client.host_children.is_empty());
    rig.no_loss();
}

#[test]
fn timeout_boundaries_preserve_cancellation_and_independent_fence_errors() {
    for boundary in ["state", "fence", "probe"] {
        for cancellation in ["close", "revoke", "shutdown"] {
            for spent in [false, true] {
                let mut rig = Rig::new("default", true);
                let clock = Arc::new(Mutex::new(Instant::now()));
                rig.client.readiness_clock = Some(clock.clone());
                let permit = Arc::new(RuntimePermit::default());
                rig.client.cancelled = Some(permit.clone());
                let mut wait = rig.client.agent_wait();
                // Independent call bound expires with logical readiness
                // either intact or explicitly spent at the real IO barrier.
                rig.client.agent_timeout = Duration::from_millis(600);
                let stalled = "touch \"$1/io-entered\"\nsleep 60";
                match boundary {
                    "state" => rig.control("agent-wait-state-script", stalled),
                    "fence" => rig.wrap_cli(&FENCE_BARRIER.replace("ACTION", "sleep 60")),
                    "probe" => rig.control("agent-probe-script", stalled),
                    _ => unreachable!(),
                }
                std::thread::scope(|scope| {
                    let worker =
                        scope.spawn(|| rig.client.wait_for_agent_fenced(&rig.bound, &mut wait));
                    wait_file(&rig.dir().join(if boundary == "fence" {
                        "fence-entered"
                    } else {
                        "io-entered"
                    }));
                    if spent {
                        *clock.lock().unwrap() += Duration::from_secs(61);
                    }
                    match cancellation {
                        "close" => permit.close(),
                        "revoke" => permit.revoke(),
                        "shutdown" => rig.client.host_children.publish_closed_for_test(),
                        _ => unreachable!(),
                    }
                    let error = worker.join().unwrap().unwrap_err();
                    // An unspent fence's concrete Timeout is independent
                    // of readiness exhaustion, so keep its retryable identity.
                    let expected = if boundary == "fence" && !spent && cancellation != "revoke" {
                        SandboxErrorCode::Timeout
                    } else {
                        SandboxErrorCode::UnknownOutcome
                    };
                    assert_eq!(
                        error.code, expected,
                        "{boundary}/{cancellation}/spent={spent}: {error:?}"
                    );
                    assert_ne!(
                        error.readiness_reason(),
                        Some(ReadinessFailureReason::AgentTimeout)
                    );
                });
                assert_eq!(wait.remaining().is_zero(), spent);
                assert_eq!(rig.probes(), usize::from(boundary == "probe"));
                rig.no_loss();
                assert!(rig.client.host_children.is_empty());
            }
        }
    }
}
