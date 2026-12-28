//! Real-clock, executable-shim coverage of the entire create readiness pass.
//! No Incus daemon or replacement exec/wait implementation. Virtual clocks
//! appear only in barrier-driven classification tests, never elapsed-time proofs.
use super::IncusKvmRuntime;
use super::shim_tests::{create_req, install_executable, runtime_for};
use crate::{
    CreateSandboxRequest, GuestPrivilege, RootDisk, RuntimeError, RuntimePermit, SandboxRuntime,
};
use sandbox_protocol::{ReadinessFailureReason, SandboxErrorCode};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// Generous enough to reach the late sites on a loaded runner (the whole
// crate suite runs in parallel in CI); cuts are still exact to the deadline.
const BUDGET: Duration = Duration::from_secs(6);
const SLACK: Duration = Duration::from_millis(1000);

struct Rig {
    runtime: IncusKvmRuntime,
    request: CreateSandboxRequest,
    started: Arc<Mutex<Option<Instant>>>,
    dir: std::path::PathBuf,
    budget: Duration,
}

impl Rig {
    fn new(nested: bool) -> Self {
        Self::with_budget(nested, BUDGET)
    }

    fn with_budget(nested: bool, budget: Duration) -> Self {
        let (mut runtime, log) = runtime_for("fix6_new_ready");
        let dir = log.parent().unwrap().to_path_buf();
        // The fixture's per-argument awk logging forks dozens of processes
        // per exec. Compact ONLY its log serialization so a loaded parallel
        // runner can reach late sites within 2 s; all responses stay original.
        let original = runtime.client().binary.clone();
        let source = fs::read_to_string(&original).unwrap();
        let begin = source.find("  logline=\"$cmd\"\n  for arg").unwrap();
        let end = begin
            + source[begin..]
                .find("  if [ -f \"$statedir/agent-wait-trace\" ]; then")
                .unwrap();
        let source = format!(
            "{}  logline=$(printf '%s %s' \"$cmd\" \"$*\" | tr '\\n' ' ')\n{}",
            &source[..begin],
            &source[end..]
        );
        install_executable(Path::new(&original), &source, 0o700);
        let quote = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
        let wrapper = dir.join("readiness-deadline-cli");
        install_executable(
            &wrapper,
            &format!(
                "#!/bin/sh\nd={}\noriginal={}\n{}",
                quote(dir.to_str().unwrap()),
                quote(&original),
                WRAPPER
            ),
            0o700,
        );
        runtime.client_mut().binary = wrapper.to_string_lossy().into_owned();
        // RootGrowth::for_create needs an explicitly bound root; otherwise
        // both root-grow and SSH readiness are intentionally skipped.
        let root = RootDisk {
            pool: runtime.initialize_storage_pool("default", None).unwrap(),
            disk_gi_b: sandbox_protocol::vm_size_limits()
                .unwrap()
                .disk_gi_b_default,
        };
        runtime = runtime.with_root_disk(&root).unwrap();
        let started = Arc::new(Mutex::new(None));
        runtime.client_mut().readiness_started = Some(started.clone());
        assert!(runtime.client().readiness_clock.is_none());
        let mut request = create_req();
        // A strict grant propagates spec-read failures instead of taking the
        // intentional best-effort revoke fallback.
        request.guest_privilege = GuestPrivilege {
            sudo: true,
            audit: false,
        };
        if nested {
            // A fresh nested create invokes the REAL host kernel preflight
            // (/sys/module/kvm_*/parameters/nested). Use a warm reconnect
            // of a shim VM instead: it reaches the same readiness policy
            // and helper without depending on the runner's KVM settings.
            runtime.client_mut().agent_timeout = Duration::from_secs(60);
            runtime.create_bound(&request).unwrap();
            let config = dir.join("config");
            let spec_path = config.join("user.flycockpit.readiness");
            let mut spec: serde_json::Value =
                serde_json::from_slice(&fs::read(&spec_path).unwrap()).unwrap();
            spec["nested_virt"] = true.into();
            fs::write(spec_path, spec.to_string()).unwrap();
            fs::write(config.join("security.nesting"), "true").unwrap();
            let old_mask = config.join("raw.qemu");
            if old_mask.exists() {
                fs::remove_file(old_mask).unwrap();
            }
            request.nested_virt = true;
            for name in [
                "post-agent",
                "agent-wait-trace",
                "deadline-starts",
                "fence-count",
                "metadata-count",
                "boot-count",
                "identity-count",
            ] {
                let path = dir.join(name);
                if path.exists() {
                    fs::remove_file(path).unwrap();
                }
            }
            *started.lock().unwrap() = None;
        }
        runtime.client_mut().agent_timeout = budget;
        Self {
            runtime,
            request,
            started,
            dir,
            budget,
        }
    }

    fn control(&self, name: &str, value: &str) {
        fs::write(self.dir.join(name), value).unwrap();
    }

    fn fault(&self, borrow: &str, target: &str) {
        self.control("borrow", borrow);
        self.control("target", target);
        // Time left for the target's process to start. A renewed bound (the
        // whole budget again) still overruns SLACK clearly.
        self.control("leave-ms", &(self.budget.as_millis() / 4).to_string());
    }

    fn run(&self) -> (RuntimeError, Duration, u128) {
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let result = if self.request.nested_virt {
                    let request = crate::ReconnectSandboxRequest {
                        vm_size: self.request.vm_size,
                        lease: self.request.lease.clone(),
                        template_fingerprint: self.request.template_digest.clone(),
                        architecture: self.request.architecture.clone(),
                        guest: self.request.guest.clone(),
                        sandbox_id: self.request.sandbox_id.clone(),
                        instance_name: self.request.instance_name.clone(),
                        operation_id: "deadline-reconnect".into(),
                        idempotency_key: "deadline-reconnect".into(),
                        egress_policy: self.request.egress_policy.clone(),
                        egress_policy_hash: self.request.egress_policy_hash.clone(),
                        egress_admission: crate::egress::EgressAdmission::PERMITTED,
                        guest_sudo: true,
                        nested_virt: true,
                    };
                    self.runtime.reconnect_bound(&request).map(|_| ())
                } else {
                    self.runtime.create_bound(&self.request).map(|_| ())
                };
                (result, Instant::now())
            });
            // Publish the REAL deadline to the shim from the existing
            // readiness-start observation. Provisioning and S0 are excluded.
            // No barrier can strand the worker if create refuses before S1.
            let observation_limit = Instant::now() + Duration::from_secs(60);
            let start = loop {
                if let Some(start) = *self.started.lock().unwrap() {
                    break start;
                }
                if worker.is_finished() {
                    let (result, _) = worker.join().unwrap();
                    panic!(
                        "operation failed before readiness: {result:?}\n{}",
                        self.log()
                    );
                }
                assert!(
                    Instant::now() < observation_limit,
                    "create never took its budget"
                );
                std::thread::sleep(Duration::from_millis(1));
            };
            let deadline =
                (epoch_ns() + self.budget.as_nanos()).saturating_sub(start.elapsed().as_nanos());
            self.control("deadline-ns", &deadline.to_string());
            let (result, finished) = worker.join().unwrap();
            (
                result.expect_err("fault must prevent READY").into_error(),
                finished.duration_since(start),
                deadline,
            )
        })
    }

    fn log(&self) -> String {
        fs::read_to_string(self.dir.join("deadline-starts")).unwrap_or_default()
    }

    /// `false`: this run timed out before `target` started, so it proves
    /// nothing about the target.
    fn cut(&self, target: &str) -> bool {
        let (error, elapsed, deadline) = self.run();
        agent_timeout(&error);
        assert!(
            elapsed >= self.budget - Duration::from_millis(20),
            "premature cut: {elapsed:?}"
        );
        assert!(
            elapsed < self.budget + SLACK,
            "renewed budget: {elapsed:?}; {error:?}\n{}",
            self.log()
        );
        self.no_late_starts(deadline);
        assert!(
            !self.dir.join("fault-completed").exists(),
            "stalled command completed past the cut"
        );
        self.no_loss();
        self.reaped();
        fs::read_to_string(self.dir.join("fault-entered")).is_ok_and(|tag| tag == target)
    }

    fn no_late_starts(&self, deadline: u128) {
        // AgentWait is constructed just after readiness_started is recorded;
        // 2 ms covers that observation/epoch conversion, not command slack.
        for file in ["deadline-starts", "agent-wait-trace"] {
            let trace = fs::read_to_string(self.dir.join(file)).unwrap();
            for line in trace.lines() {
                let stamp: u128 = line.split_once(' ').unwrap().0.parse().unwrap();
                assert!(
                    stamp < deadline + Duration::from_millis(2).as_nanos(),
                    "command started after the readiness deadline ({file}): {line}\n{trace}"
                );
            }
        }
    }

    fn no_loss(&self) {
        assert!(
            !self
                .dir
                .join("host-state/enforcement-losses/sbx-1.json")
                .exists()
        );
    }

    fn reaped(&self) {
        assert!(
            self.runtime.client().host_children.is_empty(),
            "HostChildren leaked"
        );
        if let Ok(pid) = fs::read_to_string(self.dir.join("fault-pid")) {
            assert!(
                !Path::new(&format!("/proc/{}", pid.trim())).exists(),
                "fault child not reaped"
            );
        }
    }
}

fn epoch_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

fn agent_timeout(error: &RuntimeError) {
    assert_eq!(error.code, SandboxErrorCode::GuestUnavailable, "{error:?}");
    assert_eq!(
        error.readiness_reason(),
        Some(ReadinessFailureReason::AgentTimeout),
        "{error:?}"
    );
    assert!(!error.is_enforcement_inconclusive(), "{error:?}");
}

// Number fences AFTER the first successful agent probe: 1 Standard,
// 2 root-grow, 3 sudo/nested policy, 4 SSH. Each fence's instance-devices
// GET is metadata N=1. Later GETs in the same phase retain their ordinal.
// The original agent-wait fence cannot match these selectors.
const WRAPPER: &str = r#"
# Arm S0 only AFTER the actual start, excluding provisioning fences.
if [ -f "$d/s0-test" ]; then
  case "$*" in
    *' start wssp-sbx-sbx-1')
      "$original" "$@"
      rc=$?
      [ "$rc" -eq 0 ] && touch "$d/s0-armed"
      exit "$rc" ;;
  esac
  if [ -f "$d/s0-armed" ]; then
    case "$*" in
      *'/1.0/networks/'*)
        printf '%s network\n' "$(date +%s%N)" >> "$d/s0-starts"
        "$original" "$@" > "$d/s0-network-out"
        rc=$?
        [ "$rc" -eq 0 ] || exit "$rc"
        sleep 5.3
        cat "$d/s0-network-out"
        exit 0 ;;
      *'/1.0/network-acls/'*)
        printf '%s acl\n' "$(date +%s%N)" >> "$d/s0-starts"
        printf '%s' "$$" > "$d/fault-pid"
        sleep 20
        touch "$d/fault-completed" ;;
      *'/1.0/instances/wssp-sbx-sbx-1?'*)
        # The bind preceding S0 is permitted; any devices read after
        # the stalled ACL would prove renewal of the fence's bound.
        if [ -f "$d/s0-starts" ]; then
          printf '%s devices\n' "$(date +%s%N)" >> "$d/s0-starts"
        fi ;;
    esac
  fi
fi
case "$*" in
  *' -- true')
    "$original" "$@"
    rc=$?
    if [ "$rc" -eq 0 ]; then
      touch "$d/post-agent" "$d/agent-wait-trace"
    fi
    exit "$rc"
    ;;
esac
if [ ! -f "$d/post-agent" ]; then exec "$original" "$@"; fi
f=$(cat "$d/fence-count" 2>/dev/null || echo 0)
m=$(cat "$d/metadata-count" 2>/dev/null || echo 0)
tag=other
case "$*" in
  *'/1.0/networks/'*)
    f=$((f + 1)); m=0
    printf '%s' "$f" > "$d/fence-count"
    printf '%s' "$m" > "$d/metadata-count"
    tag=network-$f ;;
  *'/1.0/network-acls/'*) tag=acl-$f ;;
  *'/1.0/instances/wssp-sbx-sbx-1/state?'*) tag=validate-state ;;
  *'/1.0/instances/wssp-sbx-sbx-1?'*)
    m=$((m + 1)); printf '%s' "$m" > "$d/metadata-count"
    tag=metadata-$f-$m ;;
  *' wssp-boot '*)
    n=$(cat "$d/boot-count" 2>/dev/null || echo 0); n=$((n + 1))
    printf '%s' "$n" > "$d/boot-count"; tag=boot-$n ;;
  *' wssp-readiness '*)
    n=$(cat "$d/identity-count" 2>/dev/null || echo 0); n=$((n + 1))
    printf '%s' "$n" > "$d/identity-count"; tag=identity-$n ;;
  *' ensure-dir '*) tag=repo ;;
  *'wssp root-grow-helper'*) tag=root-helper ;;
  *'wssp guest-sudo-helper'*) tag=sudo-helper ;;
  *'wssp ssh-ready-helper'*) tag=ssh-helper ;;
  *'WSSP_KVM'*) tag=nested-helper ;;
  *' wssp-network '*) tag=guest-network ;;
esac
printf '%s %s\n' "$(date +%s%N)" "$tag" >> "$d/deadline-starts"
borrow=$(cat "$d/borrow" 2>/dev/null || echo none)
target=$(cat "$d/target" 2>/dev/null || echo none)
if [ "$tag" = "$borrow" ]; then
  # These selectors are reads or noninteractive checks, never the repo
  # mutation whose commit-ready stdout must reach the host immediately.
  "$original" "$@" > "$d/borrow-out" 2> "$d/borrow-err"
  rc=$?
  [ "$rc" -eq 0 ] || { cat "$d/borrow-err" >&2; exit "$rc"; }
  while [ ! -f "$d/deadline-ns" ]; do sleep 0.001; done
  deadline=$(cat "$d/deadline-ns")
  left=$(cat "$d/leave-ms")
  now=$(date +%s%N)
  ns=$((deadline - now - left * 1000000))
  if [ "$ns" -gt 0 ]; then
    delay=$(awk -v ns="$ns" 'BEGIN { printf "%.9f", ns / 1000000000 }')
    sleep "$delay"
  fi
  printf '%s' "$tag" > "$d/borrow-returned"
  cat "$d/borrow-out"; cat "$d/borrow-err" >&2
  exit 0
fi
barrier=$(cat "$d/barrier-target" 2>/dev/null || echo none)
if [ "$tag" = "$barrier" ]; then
  printf '%s' "$tag" > "$d/barrier-entered"
  while [ ! -f "$d/barrier-release" ]; do sleep 0.005; done
  if [ -f "$d/barrier-overflow" ]; then
    head -c 9000000 /dev/zero
    sleep 60
    exit 0
  fi
  # A spec read failure is deliberately swallowed in the revoke direction.
  exit 1
fi
if [ "$tag" = "$target" ]; then
  printf '%s' "$tag" > "$d/fault-entered"
  printf '%s' "$$" > "$d/fault-pid"
  sleep 20
  touch "$d/fault-completed"
fi
if [ "$tag" = guest-network ] && [ -f "$d/no-route" ]; then exit 3; fi
if [ "$tag" = network-1 ] && [ -f "$d/drift" ]; then
  printf 'eth0,network=foreign' > "$d/device-eth0"
fi
if [ "$tag" = nested-helper ]; then
  # The shared shim has no nested-helper response. Never execute that
  # guest-only /dev/kvm action on the host: synthesize its nonce-bound
  # reply exactly as the shim does for root/sudo/SSH helpers.
  next=false
  for arg do
    if [ "$next" = true ]; then printf 'WSSP_KVM %s ready\n' "$arg" >&2; exit 0; fi
    case "$arg" in *WSSP_KVM*) next=true ;; esac
  done
  exit 2
fi
exec "$original" "$@"
"#;

/// `target` must be cut at the deadline after `borrow` used up the budget. A
/// loaded runner can spend the whole budget before `target` starts; only such
/// a run is repeated, with twice the budget.
fn assert_cut(nested: bool, borrow: &str, target: &str) {
    let mut trace = String::new();
    for budget in [BUDGET, BUDGET * 2, BUDGET * 4] {
        let rig = Rig::with_budget(nested, budget);
        rig.fault(borrow, target);
        if rig.cut(target) {
            return;
        }
        trace = rig.log();
    }
    panic!("selected site {target} was never dispatched:\n{trace}");
}

macro_rules! cut_case {
    ($name:ident, $borrow:literal, $target:literal) => {
        #[test]
        fn $name() {
            assert_cut(false, $borrow, $target);
        }
    };
}

// Each test is independently schedulable. Borrowing consumes the SAME
// step's relative snapshot on main, so renewing a call bound is observable.
cut_case!(
    record_pass_boot_exec_shares_binding_deadline,
    "metadata-0-1",
    "boot-1"
);
cut_case!(
    standard_network_fence_cut_is_agent_timeout,
    "boot-1",
    "network-1"
);
cut_case!(
    standard_acl_fence_shares_network_deadline,
    "network-1",
    "acl-1"
);
cut_case!(
    standard_devices_fence_shares_acl_deadline,
    "acl-1",
    "metadata-1-1"
);
cut_case!(
    identity_binding_refresh_shares_architecture_deadline,
    "metadata-1-2",
    "metadata-1-3"
);
cut_case!(
    identity_ready_exec_shares_binding_deadline,
    "metadata-1-3",
    "identity-1"
);
cut_case!(
    repo_mutation_wait_shares_binding_deadline,
    "metadata-1-4",
    "repo"
);
cut_case!(
    verify_guest_binding_shares_architecture_deadline,
    "metadata-1-5",
    "metadata-1-6"
);
cut_case!(
    verify_guest_ready_exec_shares_binding_deadline,
    "metadata-1-6",
    "identity-2"
);
cut_case!(
    root_grow_fence_cut_is_agent_timeout,
    "identity-2",
    "network-2"
);
cut_case!(
    root_grow_acl_fence_shares_network_deadline,
    "network-2",
    "acl-2"
);
cut_case!(
    root_grow_devices_fence_shares_acl_deadline,
    "acl-2",
    "metadata-2-1"
);
cut_case!(
    sudo_network_fence_cut_is_agent_timeout,
    "root-helper",
    "network-3"
);
cut_case!(sudo_acl_fence_shares_network_deadline, "network-3", "acl-3");
cut_case!(
    sudo_devices_fence_shares_acl_deadline,
    "acl-3",
    "metadata-3-1"
);
cut_case!(
    sudo_spec_binding_shares_fence_deadline,
    "metadata-3-1",
    "metadata-3-2"
);
cut_case!(
    sudo_spec_read_shares_refresh_deadline,
    "metadata-3-2",
    "metadata-3-3"
);
cut_case!(
    guest_network_binding_is_cut_at_readiness_deadline,
    "sudo-helper",
    "metadata-3-7"
);
// D2: the network's own cap (host_call_timeout + GUEST_NETWORK_TRIES)
// must NOT renew the remaining readiness snapshot after its binding GET.
cut_case!(
    guest_network_own_cap_is_clamped_after_binding,
    "metadata-3-7",
    "guest-network"
);
cut_case!(ssh_fence_cut_is_agent_timeout, "guest-network", "network-4");
cut_case!(ssh_acl_fence_shares_network_deadline, "network-4", "acl-4");
cut_case!(
    ssh_devices_fence_shares_acl_deadline,
    "acl-4",
    "metadata-4-1"
);
cut_case!(
    validate_pass_boot_exec_shares_binding_deadline,
    "metadata-4-4",
    "boot-2"
);

// Existing absolute boundaries: baseline-positive controls complement the
// new admission regressions below, rather than claiming an old failure.
cut_case!(
    root_grow_helper_execution_keeps_shared_budget,
    "metadata-2-2",
    "root-helper"
);
cut_case!(
    sudo_helper_execution_keeps_shared_budget,
    "metadata-3-6",
    "sudo-helper"
);
cut_case!(
    ssh_helper_execution_keeps_shared_budget,
    "metadata-4-2",
    "ssh-helper"
);
cut_case!(
    validate_pass_state_keeps_shared_budget,
    "metadata-4-3",
    "validate-state"
);

#[test]
#[cfg(target_arch = "x86_64")]
fn nested_policy_metadata_keeps_shared_budget() {
    assert_cut(true, "metadata-2-4", "metadata-2-5");
}

#[test]
#[cfg(target_arch = "x86_64")]
fn nested_helper_execution_keeps_shared_budget() {
    assert_cut(true, "metadata-2-6", "nested-helper");
}

#[test]
fn almost_spent_identity_budget_never_renews_exec() {
    let rig = Rig::new(false);
    rig.fault("metadata-1-3", "identity-1");
    rig.control("leave-ms", "30");
    let (error, elapsed, deadline) = rig.run();
    agent_timeout(&error);
    assert!(
        elapsed < BUDGET + SLACK,
        "nearly spent bound renewed: {elapsed:?}"
    );
    // A loaded runner may spend those final 30 ms before spawn. Either
    // omission or execution killed at the original deadline is correct.
    assert_eq!(
        fs::read_to_string(rig.dir.join("borrow-returned")).unwrap(),
        "metadata-1-3",
        "the binding that consumed the budget must actually have answered"
    );
    rig.no_late_starts(deadline);
    assert!(!rig.dir.join("fault-completed").exists());
    rig.no_loss();
    rig.reaped();
}

// Exercise the actual spawn admission after exec_deadline was sampled.
// The real-clock hook consumes its last margin. Main uses an unbounded
// helper receiver here and calls admitted=true; the deadline client must
// refuse before that callback and issue no child.
fn expired_helper_admission(source: &'static str, tag: &str, nested: bool) {
    let budgets = [BUDGET, BUDGET * 2, BUDGET * 4];
    assert!(
        budgets
            .into_iter()
            .any(|budget| helper_refused_after(budget, source, tag, nested)),
        "helper admission never reached"
    );
}

/// `false`: the budget was spent before the helper's admission.
fn helper_refused_after(budget: Duration, source: &'static str, tag: &str, nested: bool) -> bool {
    use super::client::TestGuestSpawnHook;
    let mut rig = Rig::with_budget(nested, budget);
    let reached = Arc::new(AtomicBool::new(false));
    let admitted_late = Arc::new(AtomicBool::new(false));
    rig.runtime.client_mut().guest_spawn_hook = Some(TestGuestSpawnHook(Arc::new({
        let started = rig.started.clone();
        let reached = reached.clone();
        let admitted_late = admitted_late.clone();
        move |command, admitted| {
            if !command.get_args().any(|arg| arg == source) {
                return;
            }
            if admitted {
                admitted_late.store(true, Ordering::SeqCst);
                return;
            }
            reached.store(true, Ordering::SeqCst);
            let deadline = started.lock().unwrap().unwrap() + budget + Duration::from_millis(30);
            std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
        }
    })));
    let (error, elapsed, deadline) = rig.run();
    agent_timeout(&error);
    assert!(
        !admitted_late.load(Ordering::SeqCst),
        "helper admitted after spent budget"
    );
    assert!(elapsed < budget + SLACK, "{elapsed:?}");
    assert!(
        !rig.log()
            .lines()
            .any(|line| line.split_whitespace().nth(1) == Some(tag))
    );
    rig.no_late_starts(deadline);
    rig.no_loss();
    rig.reaped();
    reached.load(Ordering::SeqCst)
}

#[test]
fn root_helper_is_not_admitted_after_budget_spent() {
    expired_helper_admission(super::root_grow::ROOT_GROW_HELPER, "root-helper", false);
}

#[test]
fn sudo_helper_is_not_admitted_after_budget_spent() {
    expired_helper_admission(super::guest_sudo::GUEST_SUDO_HELPER, "sudo-helper", false);
}

#[test]
fn ssh_helper_is_not_admitted_after_budget_spent() {
    expired_helper_admission(super::ssh_ready::SSH_READY_HELPER, "ssh-helper", false);
}

#[test]
#[cfg(target_arch = "x86_64")]
fn nested_helper_is_not_admitted_after_budget_spent() {
    expired_helper_admission(include_str!("nested-virt-helper.py"), "nested-helper", true);
}

#[test]
#[cfg(target_arch = "x86_64")]
fn nested_policy_registry_expiry_never_issues_metadata_read() {
    use super::client::{TestRootHelperPrepHook, admission_test_gate};
    let mut rig = Rig::new(true);
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    let gate = Mutex::new(Some((entered_tx, resume_rx)));
    // Arm on the worker between the two policy reads, after all preceding
    // create/agent/fence metadata reads have completed. No global ordinal.
    rig.runtime.client_mut().nested_virt_policy_hook =
        Some(TestRootHelperPrepHook(Arc::new(move || {
            let (entered, resume) = gate.lock().unwrap().take().unwrap();
            admission_test_gate::arm("/1.0/instances/wssp-sbx-sbx-1?", 0, entered, resume);
            Ok(())
        })));
    let ((error, elapsed, wall_deadline), supplied) = std::thread::scope(|scope| {
        let rig_ref = &rig;
        let controller = scope.spawn(move || {
            let supplied = entered_rx.recv_timeout(Duration::from_secs(60)).unwrap();
            let deadline = rig_ref.started.lock().unwrap().unwrap() + BUDGET;
            std::thread::sleep(
                (deadline + Duration::from_millis(30)).saturating_duration_since(Instant::now()),
            );
            resume_tx.send(()).unwrap();
            supplied
        });
        (rig.run(), controller.join().unwrap())
    });
    assert!(
        supplied.is_some(),
        "policy read did not carry the absolute deadline"
    );
    agent_timeout(&error);
    assert!(elapsed < BUDGET + SLACK, "{elapsed:?}");
    assert!(
        !rig.log()
            .lines()
            .any(|line| line.ends_with(" metadata-2-5")),
        "expired registry admission dispatched metadata"
    );
    rig.no_late_starts(wall_deadline);
    rig.no_loss();
    rig.reaped();
}

fn spent_prep_preserves_permit(revoke: bool) {
    use super::client::TestGuestSudoPrepHook;
    let mut rig = Rig::new(false);
    let permit = Arc::new(RuntimePermit::default());
    rig.runtime.client_mut().cancelled = Some(permit.clone());
    let reached = Arc::new(AtomicBool::new(false));
    rig.runtime.client_mut().guest_sudo_prep_hook = Some(TestGuestSudoPrepHook(Arc::new({
        let started = rig.started.clone();
        let reached = reached.clone();
        move || {
            reached.store(true, Ordering::SeqCst);
            let deadline = started.lock().unwrap().unwrap() + BUDGET + Duration::from_millis(30);
            std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
            if revoke {
                permit.revoke();
            } else {
                permit.close();
            }
            Ok(())
        }
    })));
    let (error, elapsed, deadline) = rig.run();
    assert!(
        reached.load(Ordering::SeqCst),
        "post-agent sudo prep was not reached"
    );
    assert_eq!(error.code, SandboxErrorCode::UnknownOutcome, "{error:?}");
    assert_ne!(
        error.readiness_reason(),
        Some(ReadinessFailureReason::AgentTimeout),
        "{error:?}"
    );
    assert!(!error.is_enforcement_inconclusive());
    assert!(elapsed < BUDGET + SLACK, "{elapsed:?}");
    rig.no_late_starts(deadline);
    rig.no_loss();
    rig.reaped();
}

#[test]
fn closed_permit_at_spent_post_agent_prep_keeps_cancellation() {
    spent_prep_preserves_permit(false);
}

#[test]
fn revoked_permit_at_spent_post_agent_prep_keeps_cancellation() {
    spent_prep_preserves_permit(true);
}

#[test]
fn real_no_route_verdict_with_budget_left_keeps_network_unavailable() {
    let rig = Rig::with_budget(false, BUDGET * 4);
    rig.control("no-route", "");
    let (error, elapsed, _) = rig.run();
    assert!(
        rig.log()
            .lines()
            .any(|line| line.ends_with(" guest-network"))
    );
    assert_eq!(
        error.code,
        SandboxErrorCode::GuestNetworkUnavailable,
        "{error:?}"
    );
    assert_ne!(
        error.readiness_reason(),
        Some(ReadinessFailureReason::AgentTimeout)
    );
    assert!(
        elapsed < rig.budget,
        "inverse requires budget left: {elapsed:?}"
    );
    rig.no_loss();
    rig.reaped();
}

#[test]
fn confirmed_post_agent_fence_drift_with_budget_left_keeps_loss_record() {
    let rig = Rig::with_budget(false, BUDGET * 4);
    rig.control("drift", "");
    let (error, elapsed, _) = rig.run();
    assert!(rig.log().lines().any(|line| line.ends_with(" network-1")));
    assert_eq!(error.code, SandboxErrorCode::GuestUnavailable, "{error:?}");
    assert_ne!(
        error.readiness_reason(),
        Some(ReadinessFailureReason::AgentTimeout)
    );
    assert!(!error.is_enforcement_inconclusive());
    assert!(
        elapsed < rig.budget,
        "inverse requires budget left: {elapsed:?}"
    );
    let loss: serde_json::Value = serde_json::from_slice(
        &fs::read(rig.dir.join("host-state/enforcement-losses/sbx-1.json")).unwrap(),
    )
    .unwrap();
    assert!(loss.is_object());
    rig.reaped();
}

/// BuildBootstrap's real create budget is at least 300 s. Exercise its
/// unchanged settle API under a short outer deadline instead of pretending
/// a virtual clock can measure a real process stall. The full create's
/// AgentTimeout classification is deliberately not claimed by this test.
#[test]
fn bootstrap_boot_settle_exec_cannot_renew_binding_budget() {
    use super::client::BootSettle;
    use super::shim_tests::client_for_project;
    let (mut client, log) = client_for_project("running", "default");
    let dir = log.parent().unwrap();
    let original = client.binary.clone();
    let quote = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
    let wrapper = dir.join("bootstrap-deadline-cli");
    install_executable(
        &wrapper,
        &format!(
            r#"#!/bin/sh
d={}
original={}
if [ -f "$d/settle-armed" ]; then
  case "$*" in
    *'/1.0/instances/wssp-sbx-sbx-1?'*)
      "$original" "$@" > "$d/settle-binding"
      rc=$?
      [ "$rc" -eq 0 ] || exit "$rc"
      sleep 5.3
      cat "$d/settle-binding"
      exit 0 ;;
    *'systemctl is-system-running --wait'*)
      printf '%s settle\n' "$(date +%s%N)" > "$d/settle-start"
      printf '%s' "$$" > "$d/settle-pid"
      sleep 20
      touch "$d/settle-completed" ;;
  esac
fi
exec "$original" "$@"
"#,
            quote(dir.to_str().unwrap()),
            quote(&original),
        ),
        0o700,
    );
    client.binary = wrapper.to_string_lossy().into_owned();
    let request = create_req();
    let bound = client
        .bind_instance(
            &request.instance_name,
            &request.sandbox_id,
            &request.template_digest,
            None,
        )
        .unwrap();
    fs::write(dir.join("settle-armed"), "").unwrap();
    fs::write(dir.join("agent-wait-trace"), "").unwrap();
    let start = Instant::now();
    let wall_deadline = epoch_ns() + BUDGET.as_nanos();
    let settled = client
        .until(start + BUDGET)
        .guest_boot_settle(&bound, BUDGET)
        .unwrap();
    let elapsed = start.elapsed();
    assert_eq!(settled, BootSettle::Unsettled);
    let trace = fs::read_to_string(dir.join("settle-start")).expect("settle exec must start");
    let issued: u128 = trace.split_whitespace().next().unwrap().parse().unwrap();
    assert!(issued < wall_deadline, "settle issued late: {trace}");
    assert!(
        elapsed >= BUDGET - Duration::from_millis(20),
        "premature settle cut: {elapsed:?}"
    );
    assert!(
        elapsed < BUDGET + SLACK,
        "settle renewed its exec wait after binding: {elapsed:?}"
    );
    assert!(!dir.join("settle-completed").exists());
    assert!(
        !dir.join("host-state/enforcement-losses/sbx-1.json")
            .exists()
    );
    let pid = fs::read_to_string(dir.join("settle-pid")).unwrap();
    assert!(!Path::new(&format!("/proc/{}", pid.trim())).exists());
    assert!(client.host_children.is_empty());
}

// Classification edges spend the logical budget only AFTER the real IO
// barrier is entered. The live read still has 60 s: a real timeout cannot
// supply the tested error (D11).
fn spent_post_agent_barrier(target: &str, overflow: bool, sudo: bool) {
    let mut rig = Rig::new(false);
    let clock = Arc::new(Mutex::new(Instant::now()));
    rig.runtime.client_mut().agent_timeout = Duration::from_secs(60);
    rig.runtime.client_mut().readiness_clock = Some(clock.clone());
    rig.request.guest_privilege.sudo = sudo;
    rig.control("barrier-target", target);
    if overflow {
        rig.control("barrier-overflow", "");
    }
    let error = std::thread::scope(|scope| {
        let worker = scope.spawn(|| rig.runtime.create_bound(&rig.request));
        let limit = Instant::now() + Duration::from_secs(30);
        while !rig.dir.join("barrier-entered").exists() {
            assert!(
                !worker.is_finished(),
                "failed before barrier: {}",
                rig.log()
            );
            assert!(Instant::now() < limit, "barrier not reached: {}", rig.log());
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            fs::read_to_string(rig.dir.join("barrier-entered")).unwrap(),
            target
        );
        let at_barrier = rig.log();
        *clock.lock().unwrap() += Duration::from_secs(61);
        rig.control("barrier-release", "");
        let error = worker
            .join()
            .unwrap()
            .expect_err("spent pass cannot be READY")
            .into_error();
        // Neither path may start another Incus read/helper after release.
        assert_eq!(
            rig.log(),
            at_barrier,
            "Incus dispatched after logical expiry"
        );
        error
    });
    if overflow {
        assert_eq!(error.code, SandboxErrorCode::UnknownOutcome, "{error:?}");
        assert!(error.message.contains("output exceeds limit"), "{error:?}");
        assert!(error.is_enforcement_inconclusive(), "{error:?}");
        assert_ne!(
            error.readiness_reason(),
            Some(ReadinessFailureReason::AgentTimeout)
        );
    } else {
        agent_timeout(&error);
    }
    rig.no_loss();
    rig.reaped();
}

// Pre-A's widened classifier loses this independent UnknownOutcome.
#[test]
fn spent_post_agent_fence_overflow_keeps_unknown_and_inconclusive() {
    spent_post_agent_barrier("network-1", true, true);
}

// Control for the accepted revoke fallback: its swallowed spec error must
// reach the NEXT readiness_step before nested policy or sudo can dispatch.
// Expected to pass pre-A/B/D too; the old relative helper path also checked
// the logical budget at entry. This is coverage, not historical fix evidence.
#[test]
fn revoke_sudo_spent_spec_read_stops_at_next_readiness_step() {
    spent_post_agent_barrier("metadata-3-3", false, false);
}

// S0 precedes AgentWait: its own absolute cut must stay retryable. On base
// the network's 5.3 s is renewed for the ACL's 6 s, exceeding this bound.
#[test]
fn initial_fence_shares_one_bound_and_keeps_retryable_timeout() {
    let rig = Rig::new(false);
    rig.control("s0-test", "");
    let error = rig
        .runtime
        .create_bound(&rig.request)
        .unwrap_err()
        .into_error();
    let finished = epoch_ns();
    assert_eq!(error.code, SandboxErrorCode::Timeout, "{error:?}");
    assert!(error.is_enforcement_inconclusive(), "{error:?}");
    assert_ne!(
        error.readiness_reason(),
        Some(ReadinessFailureReason::AgentTimeout)
    );
    assert!(
        rig.started.lock().unwrap().is_none(),
        "AgentWait must not start"
    );
    let trace = fs::read_to_string(rig.dir.join("s0-starts")).unwrap();
    let entries: Vec<_> = trace
        .lines()
        .map(|line| line.split_once(' ').unwrap())
        .collect();
    assert_eq!(
        entries.iter().map(|(_, tag)| *tag).collect::<Vec<_>>(),
        ["network", "acl"],
        "{trace}"
    );
    let first: u128 = entries[0].0.parse().unwrap();
    assert!(
        finished.saturating_sub(first) < (BUDGET + SLACK).as_nanos(),
        "S0 renewed its bound: {trace}; {error:?}"
    );
    for (stamp, _) in entries {
        assert!(
            stamp.parse::<u128>().unwrap() < first + BUDGET.as_nanos(),
            "late fence read: {trace}"
        );
    }
    assert!(!rig.dir.join("fault-completed").exists());
    assert!(!rig.dir.join("post-agent").exists());
    rig.no_loss();
    rig.reaped();
}

// No real stall: the prep hook spends the logical budget and publishes
// shutdown before the next helper budget check. Pre-N3 could report
// AgentTimeout directly; pre-A/B/D with N3 is a positive control.
#[test]
fn shutdown_at_spent_post_agent_prep_keeps_shutdown_error() {
    use super::client::TestGuestSudoPrepHook;
    let mut rig = Rig::new(false);
    let clock = Arc::new(Mutex::new(Instant::now()));
    rig.runtime.client_mut().agent_timeout = Duration::from_secs(60);
    rig.runtime.client_mut().readiness_clock = Some(clock.clone());
    let children = rig.runtime.client().host_children.clone();
    let reached = Arc::new(AtomicBool::new(false));
    rig.runtime.client_mut().guest_sudo_prep_hook = Some(TestGuestSudoPrepHook(Arc::new({
        let reached = reached.clone();
        move || {
            reached.store(true, Ordering::SeqCst);
            *clock.lock().unwrap() += Duration::from_secs(61);
            children.publish_closed_for_test();
            Ok(())
        }
    })));
    let error = rig
        .runtime
        .create_bound(&rig.request)
        .unwrap_err()
        .into_error();
    assert!(reached.load(Ordering::SeqCst), "sudo prep was not reached");
    assert_eq!(error.code, SandboxErrorCode::UnknownOutcome, "{error:?}");
    assert_eq!(error.message, "host runtime is shutting down", "{error:?}");
    assert_ne!(
        error.readiness_reason(),
        Some(ReadinessFailureReason::AgentTimeout)
    );
    assert!(!error.is_enforcement_inconclusive());
    assert!(!rig.log().lines().any(|line| line.ends_with(" sudo-helper")));
    rig.no_loss();
    rig.reaped();
}

// Pre-D renews a 500 ms retry pause beyond the 800 ms outer deadline.
#[test]
fn boot_settle_starting_retries_cut_the_retry_pause_at_read_deadline() {
    use super::client::BootSettle;
    let (mut client, log) = super::shim_tests::client_for_project("running", "default");
    let request = create_req();
    let dir = log.parent().unwrap();
    let original = client.binary.clone();
    let wrapper = dir.join("settle-starting-cli");
    let quote = |s: &str| format!("'{}'", s.replace('\'', "'\"'\"'"));
    install_executable(
        &wrapper,
        &format!(
            r#"#!/bin/sh
d={}
original={}
case "$*" in
  *'systemctl is-system-running --wait'*)
    printf '%s starting\n' "$(date +%s%N)" >> "$d/starting-replies"
    printf 'starting\n'
    exit 1 ;;
esac
exec "$original" "$@"
"#,
            quote(dir.to_str().unwrap()),
            quote(&original)
        ),
        0o700,
    );
    client.binary = wrapper.to_string_lossy().into_owned();
    let bound = client
        .bind_instance(
            &request.instance_name,
            &request.sandbox_id,
            &request.template_digest,
            None,
        )
        .unwrap();
    let start = Instant::now();
    // Just after the third reply (about 0, 0.5, 1.0 s): pre-D pauses ~0.5 s past it.
    let bound_for = Duration::from_millis(1050);
    let wall_deadline = epoch_ns() + bound_for.as_nanos();
    let result = client
        .until(start + bound_for)
        .guest_boot_settle(&bound, Duration::from_secs(5))
        .unwrap();
    let elapsed = start.elapsed();
    assert_eq!(result, BootSettle::Unsettled);
    let trace = fs::read_to_string(dir.join("starting-replies")).unwrap();
    assert!(
        trace.lines().count() >= 2,
        "retry branch not reached: {trace}"
    );
    assert!(
        elapsed >= bound_for - Duration::from_millis(20),
        "early settle exit: {elapsed:?}"
    );
    assert!(
        elapsed < bound_for + Duration::from_millis(300),
        "retry pause overran read deadline: {elapsed:?}"
    );
    for line in trace.lines() {
        assert!(
            line.split_once(' ').unwrap().0.parse::<u128>().unwrap() < wall_deadline,
            "late systemctl: {trace}"
        );
    }
    assert!(client.host_children.is_empty());
}
