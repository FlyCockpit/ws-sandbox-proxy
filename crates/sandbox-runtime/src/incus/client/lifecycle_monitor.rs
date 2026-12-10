//! The agent wait's wake-up hint: one `incus monitor --type=lifecycle`
//! child per [`IncusClient::wait_for_agent_inner`] call, started only
//! before its first sleep.
//!
//! Invariant (owner decision 12-09): a monitor event is UNTRUSTED. Its only
//! effect is to end a readiness sleep early, never sooner than
//! [`WAKE_FLOOR`] after the sleep began and never for an event older than
//! the tick that precedes the sleep. It never yields readiness, never skips
//! or shortens an enforcement fence and never changes an error: the next
//! tick runs the unchanged state query -> `with_verified_enforcement` ->
//! `exec true` path. Any monitor failure (spawn refused, a thread
//! unavailable, unsupported subcommand, exit, EOF, an overlong line) leaves
//! the wake sequence still, and the wait is exactly the 2 s fenced poll.
//!
//! Child custody: a custodian thread exists BEFORE the child is spawned and
//! is its only owner (child + [`super::HostChildren`] registration). It
//! alone signals the group (always before its own reap, so never a recycled
//! pid) and reaps it, and it drops the registration only after the reap.
//! Everyone else (the stdout reader at EOF/overlong, the guard's drop, a
//! failed reader start) only REQUESTS the kill. The guard's drop then waits
//! a bounded time for the reap; a child that outlives that (uninterruptible)
//! stays owned and registered by its custodian until it is reaped. Shutdown's
//! own registry-wide kill is the shared `HostChildren` mechanism (unchanged).

use std::io::{BufRead, BufReader, Read};
use std::os::unix::process::CommandExt;
use std::process::{ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use super::{IncusClient, OwnedHostChild, pre, untranslated};
use crate::HostChild;
use crate::RuntimeError;
use crate::incus::cli_contract::{ImageCli, parse_lifecycle_event};
use sandbox_protocol::SandboxErrorCode;

/// A wake never ends a sleep sooner than this after it began, so a flood of
/// events cannot turn the wait into a spawn loop (at most one fenced tick
/// per floor).
pub(super) const WAKE_FLOOR: Duration = Duration::from_millis(250);
/// A monitor line (without its newline) longer than this ends the hint.
const MAX_LINE: usize = 64 * 1024;
/// How long the guard's drop waits for the custodian's reap.
const REAP_BOUND: Duration = Duration::from_millis(750);
/// The custodian's reap poll.
const CUSTODY_POLL: Duration = Duration::from_millis(10);
/// The custodian's retry after an exit observation that failed.
const CUSTODY_RETRY: Duration = Duration::from_secs(1);
/// The lifecycle actions that can change whether the agent answers.
const WAKE_ACTIONS: &[&str] = &[
    "instance-agent-started",
    "instance-started",
    "instance-restarted",
    "instance-stopped",
    "instance-shutdown",
];

/// Does this untrusted monitor line hint that `instance` in `project` may
/// have changed readiness? Only a lifecycle event whose source is exactly
/// this instance, in this project (an event naming no project is the
/// `default` project's), with a [`WAKE_ACTIONS`] action.
pub(super) fn lifecycle_wake(line: &str, instance: &str, project: &str) -> bool {
    parse_lifecycle_event(line).is_some_and(|event| {
        event.instance == instance
            && event.project.as_deref().unwrap_or("default") == project
            && WAKE_ACTIONS.contains(&event.action.as_str())
    })
}

#[derive(Default)]
struct Custody {
    kill: bool,
    reaped: bool,
}

#[derive(Default)]
struct Shared {
    /// Matching events seen so far (wake hints).
    seq: AtomicU64,
    custody: Mutex<Custody>,
    changed: Condvar,
    #[cfg(test)]
    kill_hook: Option<fn(u32)>,
}

impl Shared {
    fn custody(&self) -> std::sync::MutexGuard<'_, Custody> {
        self.custody.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Ask the custodian to kill the group (idempotent).
    fn request_kill(&self) {
        self.custody().kill = true;
        self.changed.notify_all();
    }

    /// Wait up to `bound` for the custodian's reap.
    fn wait_reaped(&self, bound: Duration) -> bool {
        let custody = self.custody();
        let (custody, _) = self
            .changed
            .wait_timeout_while(custody, bound, |custody| !custody.reaped)
            .unwrap_or_else(|e| e.into_inner());
        custody.reaped
    }

    /// The custodian: sole owner of the child. Kills on request (the child
    /// is unreaped then: only this thread reaps), reaps, and drops the
    /// registration after the reap.
    fn custodian(&self, mut child: HostChild, registration: OwnedHostChild) {
        let mut killed = false;
        loop {
            if !killed && self.custody().kill {
                // Slot-checked group signal (`owned_child`): never a reaped
                // child's recycled pid.
                #[cfg(test)]
                match self.kill_hook {
                    Some(hook) => hook(child.id()),
                    None => {
                        child.kill_group();
                    }
                }
                #[cfg(not(test))]
                child.kill_group();
                killed = true;
            }
            // Custody ends only on a confirmed reap, or when the kernel no
            // longer knows the child (ECHILD: `owned_child` emptied the slot).
            // Any other observation error proves nothing: keep the child and
            // its registration (shutdown still sees it) and look again later.
            let poll = match child.try_reap() {
                Ok(Some(_)) => break,
                Err(err) if err.raw_os_error() == Some(libc::ECHILD) => break,
                Ok(None) => CUSTODY_POLL,
                Err(_) => CUSTODY_RETRY,
            };
            let custody = self.custody();
            let _ = self
                .changed
                .wait_timeout_while(custody, poll, |custody| killed || !custody.kill)
                .unwrap_or_else(|e| e.into_inner());
        }
        drop(registration);
        self.custody().reaped = true;
        self.changed.notify_all();
    }

    /// Read until EOF/error/overlong line, counting wake hints; then ask
    /// for the kill (the custodian reaps).
    fn read(&self, stdout: ChildStdout, instance: &str, project: &str) {
        let mut lines = BufReader::new(stdout);
        let mut line = Vec::new();
        loop {
            line.clear();
            // At most MAX_LINE payload bytes plus the newline are read: the
            // first payload byte past the cap ends the hint at once, without
            // waiting for another byte, a newline or EOF.
            match lines
                .by_ref()
                .take(MAX_LINE as u64 + 1)
                .read_until(b'\n', &mut line)
            {
                Ok(0) | Err(_) => break,
                Ok(_) if line.last() != Some(&b'\n') && line.len() > MAX_LINE => break,
                Ok(_) => {}
            }
            if let Ok(text) = std::str::from_utf8(&line)
                && lifecycle_wake(text, instance, project)
            {
                self.seq.fetch_add(1, Ordering::Release);
            }
        }
        self.request_kill();
    }
}

pub(super) struct LifecycleMonitor {
    shared: Arc<Shared>,
}

impl LifecycleMonitor {
    /// The wake sequence now: a sleep wakes only on a later event.
    pub(super) fn seq(&self) -> u64 {
        self.shared.seq.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(super) fn reaped(&self) -> bool {
        self.shared.custody().reaped
    }
}

impl Drop for LifecycleMonitor {
    fn drop(&mut self) {
        self.shared.request_kill();
        // Normally milliseconds after SIGKILL. Past the bound the custodian
        // keeps the child and its registration until it is reaped; the
        // detached reader owns only the pipe.
        let _ = self.shared.wait_reaped(REAP_BOUND);
    }
}

impl IncusClient {
    /// Start the wake-up hint for `instance`; `None` (plain polling) when
    /// it is refused (permit, shutdown) or cannot be started.
    pub(super) fn lifecycle_monitor(
        &self,
        instance: &str,
        deadline: Instant,
    ) -> Option<LifecycleMonitor> {
        super::validate_incus_identifier(&self.project, "project").ok()?;
        let mut command =
            crate::host_child::command(&self.binary, crate::host_child::Environment::Incus);
        command.args(["--project", &self.project]);
        untranslated(&mut command);
        command
            .args(ImageCli::LifecycleMonitor.argv())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0);
        self.spawn_monitor(command, instance, deadline).ok()
    }

    fn spawn_monitor(
        &self,
        mut command: Command,
        instance: &str,
        deadline: Instant,
    ) -> Result<LifecycleMonitor, RuntimeError> {
        #[cfg(test)]
        if self.monitor_custodian_refused {
            return Err(thread_unavailable(
                "custodian",
                &std::io::Error::other("refused"),
            ));
        }
        let shared = Arc::new(Shared {
            #[cfg(test)]
            kill_hook: self.monitor_kill_hook,
            ..Shared::default()
        });
        // The custodian exists before the child: no child is ever spawned
        // without its owner. Its handoff channel closing (spawn failed)
        // ends it.
        let (handoff, custody) = mpsc::sync_channel::<(HostChild, OwnedHostChild)>(1);
        let custodian_shared = shared.clone();
        thread::Builder::new()
            .name("wssp-incus-monitor-custody".into())
            .spawn(move || {
                if let Ok((child, registration)) = custody.recv() {
                    custodian_shared.custodian(child, registration);
                }
            })
            .map_err(|err| thread_unavailable("custodian", &err))?;
        let (mut child, registration) = pre::phase(
            |before| {
                let guard = self.host_permit().map(|p| p.admit()).transpose()?;
                // Never admitted past the pause it is meant to shorten.
                let child = self
                    .host_children
                    .spawn(before, &mut command, Some(deadline));
                drop(guard);
                child
            },
            Ok,
        )
        .map_err(crate::EffectError::into_error)?;
        let stdout = child.stdout().take();
        // Capacity 1 and a live receiver: this never blocks or fails while
        // the custodian runs; if it ever did, the child comes back here.
        if let Err(mpsc::SendError((child, registration))) = handoff.send((child, registration)) {
            let fallback = Shared::default();
            fallback.request_kill();
            fallback.custodian(child, registration);
            return Err(RuntimeError::new(
                SandboxErrorCode::Internal,
                "incus monitor custodian unavailable",
            ));
        }
        let monitor = LifecycleMonitor { shared };
        let Some(stdout) = stdout else {
            return Err(RuntimeError::new(
                SandboxErrorCode::Internal,
                "incus monitor stdout unavailable",
            ));
        };
        let reader_shared = monitor.shared.clone();
        let instance = instance.to_owned();
        let project = self.project.clone();
        // Test seam: refuse the reader thread as thread exhaustion would.
        #[cfg(test)]
        let refused = self.monitor_reader_refused;
        #[cfg(not(test))]
        let refused = false;
        #[cfg(test)]
        if let Some(barrier) = &self.monitor_reader_barrier {
            barrier.wait();
        }
        let reader = if refused {
            Err(std::io::Error::other("reader thread refused"))
        } else {
            thread::Builder::new()
                .name("wssp-incus-monitor".into())
                .spawn(move || reader_shared.read(stdout, &instance, &project))
        };
        // No reader: dropping `monitor` asks the custodian for the kill and
        // waits (bounded) for its reap; the wait falls back to polling.
        reader
            .map(|_| monitor)
            .map_err(|err| thread_unavailable("reader", &err))
    }

    /// Sleep `duration` (10 ms slices). A revoked/closed permit or daemon
    /// shutdown ends it with an error within one slice; no permit is held
    /// while sleeping. With a monitor, an event later than `since` (see
    /// [`LifecycleMonitor::seq`]) ends it early, never before [`WAKE_FLOOR`]
    /// and never past `duration`.
    pub(super) fn wait_readiness_poll_or_wake(
        &self,
        duration: Duration,
        monitor: Option<(&LifecycleMonitor, u64)>,
    ) -> Result<(), RuntimeError> {
        let start = Instant::now();
        let until = start + duration;
        let floor = start + WAKE_FLOOR;
        loop {
            if self.host_children.is_closed() {
                return Err(RuntimeError::new(
                    SandboxErrorCode::UnknownOutcome,
                    "host runtime is shutting down",
                ));
            }
            if let Some(permit) = &self.cancelled {
                drop(permit.admit()?);
            }
            let now = Instant::now();
            if now >= until
                || (now >= floor && monitor.is_some_and(|(monitor, since)| monitor.seq() != since))
            {
                return Ok(());
            }
            thread::sleep(
                until
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(10)),
            );
        }
    }
}

fn thread_unavailable(which: &str, err: &std::io::Error) -> RuntimeError {
    RuntimeError::new(
        SandboxErrorCode::Internal,
        format!("incus monitor {which} thread unavailable: {err}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::incus::shim_tests::client_for_with_log;
    use serde_json::json;
    use std::fs;
    use std::path::Path;

    fn pause_spends_monitor_admission(expired: bool, reader_refused: bool) {
        let (mut client, log) = client_for_with_log("running");
        client.monitor_reader_refused = reader_refused;
        let dir = log.parent().unwrap();
        fs::write(&log, "").unwrap();
        fs::write(dir.join("monitor-script"), "sleep 60\n").unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let pause = Duration::from_millis(1000);
        let hold = Duration::from_millis(if expired { 1200 } else { 600 });
        let start = Instant::now();
        let (elapsed, admitted) = thread::scope(|scope| {
            let worker = scope.spawn(|| {
                super::super::admission_test_gate::arm("monitor", 0, entered_tx, resume_rx);
                let mut monitor = super::super::AgentWaitMonitor::default();
                monitor.pause(&client, "wssp-sbx-sbx-1", pause).unwrap();
                let elapsed = start.elapsed();
                let admitted = monitor.monitor.is_some();
                drop(monitor);
                (elapsed, admitted)
            });
            let supplied = entered_rx.recv_timeout(Duration::from_secs(3)).unwrap();
            client.host_children.with_registry_locked_for_test(|| {
                resume_tx.send(()).unwrap();
                thread::sleep(hold);
            });
            let result = worker.join().unwrap();
            eprintln!(
                "r3 monitor expired={expired}, reader_refused={reader_refused}: pause={pause:?}, hold={hold:?}, elapsed={:?}, admission deadline={supplied:?}",
                result.0
            );
            result
        });
        assert!(
            elapsed >= pause,
            "startup shortened plain pause: {elapsed:?}"
        );
        assert!(
            elapsed < pause.max(hold) + Duration::from_millis(300),
            "startup renewed pause: {elapsed:?}"
        );
        let lines = fs::read_to_string(&log).unwrap();
        if expired {
            assert!(
                !lines.lines().any(|line| line.starts_with("monitor ")),
                "late monitor: {lines}"
            );
            assert!(!dir.join("monitor-pid").exists());
        }
        assert_eq!(admitted, !expired && !reader_refused);
        if let Ok(pid) = fs::read_to_string(dir.join("monitor-pid")) {
            assert!(!Path::new(&format!("/proc/{pid}")).exists());
        }
        assert!(client.host_children.is_empty());
    }

    #[test]
    fn r3_monitor_registry_expiry_refuses_late_start() {
        pause_spends_monitor_admission(true, false);
    }

    #[test]
    fn r3_monitor_partial_admission_does_not_renew_pause() {
        pause_spends_monitor_admission(false, false);
    }

    #[test]
    fn r3_monitor_registry_expiry_with_reader_refusal() {
        pause_spends_monitor_admission(true, true);
    }

    #[test]
    fn r3_monitor_partial_admission_reader_refusal_keeps_pause() {
        pause_spends_monitor_admission(false, true);
    }

    #[test]
    fn lifecycle_wake_table() {
        let event = |source: &str, action: &str| json!({"type":"lifecycle","metadata":{"source":source,"action":action}});
        let cases = [
            (
                event("/1.0/instances/wssp-sbx-a", "instance-agent-started"),
                "default",
                true,
            ),
            (
                event("/1.0/instances/wssp-sbx-a", "instance-agent-started"),
                "tenant",
                false,
            ),
            (
                event(
                    "/1.0/instances/wssp-sbx-a?project=tenant",
                    "instance-started",
                ),
                "tenant",
                true,
            ),
            (
                event(
                    "/1.0/instances/wssp-sbx-a?x=1&project=tenant&y=2",
                    "instance-restarted",
                ),
                "tenant",
                true,
            ),
            (
                event(
                    "/1.0/instances/wssp-sbx-a?project=foreign",
                    "instance-agent-started",
                ),
                "tenant",
                false,
            ),
            (
                event(
                    "/1.0/instances/wssp-sbx-ab?project=tenant",
                    "instance-agent-started",
                ),
                "tenant",
                false,
            ),
            (
                event("/1.0/instances/wssp-sbx-a/state", "instance-agent-started"),
                "default",
                false,
            ),
            (
                event("/1.0/instances/", "instance-agent-started"),
                "default",
                false,
            ),
            (
                event(
                    "/1.0/instances/wssp-sbx-a?project=tenant&project=tenant",
                    "instance-started",
                ),
                "tenant",
                false,
            ),
            (
                event("/1.0/instances/wssp-sbx-a", "instance-updated"),
                "default",
                false,
            ),
            (
                json!({"type":"logging","metadata":{"source":"/1.0/instances/wssp-sbx-a","action":"instance-started"}}),
                "default",
                false,
            ),
            (json!([]), "default", false),
            (json!(null), "default", false),
            (json!({"type":"lifecycle","metadata":{}}), "default", false),
            (
                json!({"type":"lifecycle","project":"tenant","metadata":{"source":"/1.0/instances/wssp-sbx-a?project=tenant","action":"instance-stopped"}}),
                "tenant",
                true,
            ),
            (
                json!({"type":"lifecycle","project":"foreign","metadata":{"source":"/1.0/instances/wssp-sbx-a?project=tenant","action":"instance-started"}}),
                "tenant",
                false,
            ),
            (
                json!({"type":"lifecycle","project":"tenant","metadata":{"source":"/1.0/instances/wssp-sbx-a","action":"instance-shutdown"}}),
                "tenant",
                true,
            ),
        ];
        for (value, project, expected) in cases {
            assert_eq!(
                lifecycle_wake(&value.to_string(), "wssp-sbx-a", project),
                expected,
                "{project}: {value}"
            );
        }
        assert!(!lifecycle_wake("{broken", "wssp-sbx-a", "default"));
        for action in WAKE_ACTIONS {
            assert!(lifecycle_wake(
                &event("/1.0/instances/wssp-sbx-a", action).to_string(),
                "wssp-sbx-a",
                "default"
            ));
        }
    }

    #[test]
    fn exact_limit_line_with_newline_wakes_and_keeps_reading() {
        let (client, log) = client_for_with_log("running");
        let dir = log.parent().unwrap();
        let event = json!({"type":"lifecycle","metadata":{"action":"instance-agent-started","source":"/1.0/instances/wssp-sbx-sbx-1"}}).to_string();
        let padded = format!("{event}{}", " ".repeat(MAX_LINE - event.len()));
        assert_eq!(padded.len(), MAX_LINE);
        std::fs::write(dir.join("limit-line"), format!("{padded}\n")).unwrap();
        std::fs::write(
            dir.join("monitor-script"),
            format!("cat \"$1/limit-line\"\nprintf '%s\\n' '{event}'\nsleep 60\n"),
        )
        .unwrap();
        let monitor = client
            .lifecycle_monitor("wssp-sbx-sbx-1", Instant::now() + Duration::from_secs(60))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while monitor.seq() < 2 {
            assert!(
                Instant::now() < deadline,
                "exact-limit line must wake and preserve the next event"
            );
            thread::sleep(Duration::from_millis(5));
        }
        assert!(!monitor.reaped());
        drop(monitor);
        assert!(client.host_children.is_empty());
        client.shutdown_local_children().unwrap();
    }

    #[test]
    fn over_limit_line_with_newline_ends_the_hint() {
        let (client, log) = client_for_with_log("running");
        std::fs::write(
            log.parent().unwrap().join("monitor-script"),
            "head -c 65537 /dev/zero | tr '\\000' x\nprintf '\\n'\nsleep 60\n",
        )
        .unwrap();
        let monitor = client
            .lifecycle_monitor("wssp-sbx-sbx-1", Instant::now() + Duration::from_secs(60))
            .unwrap();
        assert_reader_reaped(&client, &monitor);
        assert_eq!(monitor.seq(), 0);
    }

    #[test]
    fn short_unterminated_eof_ends_the_hint() {
        let (client, log) = client_for_with_log("running");
        std::fs::write(
            log.parent().unwrap().join("monitor-script"),
            "printf 'short unterminated line'\n",
        )
        .unwrap();
        let monitor = client
            .lifecycle_monitor("wssp-sbx-sbx-1", Instant::now() + Duration::from_secs(60))
            .unwrap();
        assert_reader_reaped(&client, &monitor);
        assert_eq!(monitor.seq(), 0);
    }

    fn assert_reader_reaped(client: &IncusClient, monitor: &LifecycleMonitor) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while !monitor.reaped() {
            assert!(
                Instant::now() < deadline,
                "custodian must reap its producer before guard Drop"
            );
            thread::sleep(Duration::from_millis(5));
        }
        assert!(client.host_children.is_empty());
        client.shutdown_local_children().unwrap();
    }

    #[test]
    fn overlong_reader_reaps_while_guard_is_still_alive_and_shutdown_registry_is_empty() {
        let (client, log) = client_for_with_log("running");
        std::fs::write(
            log.parent().unwrap().join("monitor-script"),
            "head -c 65537 /dev/zero | tr '\\000' x\nsleep 60\n",
        )
        .unwrap();
        let monitor = client
            .lifecycle_monitor("wssp-sbx-sbx-1", Instant::now() + Duration::from_secs(60))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !monitor.reaped() {
            assert!(
                Instant::now() < deadline,
                "overlong line must stop and reap its producer before Drop"
            );
            thread::sleep(Duration::from_millis(5));
        }
        assert!(client.host_children.is_empty());
        client.shutdown_local_children().unwrap();
        assert!(
            client
                .lifecycle_monitor("wssp-sbx-sbx-1", Instant::now() + Duration::from_secs(60))
                .is_none(),
            "closed registry refuses monitors"
        );
    }

    #[test]
    fn a_consumed_wake_sequence_does_not_shorten_the_next_pause() {
        let (client, log) = client_for_with_log("running");
        std::fs::write(log.parent().unwrap().join("monitor-script"), r#"printf '%s\n' '{"type":"lifecycle","metadata":{"action":"instance-agent-started","source":"/1.0/instances/wssp-sbx-sbx-1"}}'
sleep 60
"#).unwrap();
        let monitor = client
            .lifecycle_monitor("wssp-sbx-sbx-1", Instant::now() + Duration::from_secs(60))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while monitor.seq() == 0 {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(5));
        }
        let since = monitor.seq();
        let start = Instant::now();
        client
            .wait_readiness_poll_or_wake(Duration::from_millis(400), Some((&monitor, since)))
            .unwrap();
        assert!(start.elapsed() >= Duration::from_millis(390));
        drop(monitor);
        assert!(client.host_children.is_empty());
    }

    #[test]
    fn closed_registry_lock_never_blocks_sliced_sleep_even_at_zero() {
        for with_monitor in [false, true] {
            for duration in [Duration::ZERO, Duration::from_secs(2)] {
                let (client, log) = client_for_with_log("running");
                std::fs::write(log.parent().unwrap().join("monitor-script"), "sleep 60\n").unwrap();
                let monitor = with_monitor.then(|| {
                    client
                        .lifecycle_monitor(
                            "wssp-sbx-sbx-1",
                            Instant::now() + Duration::from_secs(60),
                        )
                        .unwrap()
                });
                // Model shutdown's signal phase: publish while holding the
                // actual registry mutex, then keep it held across observation.
                let children = client.host_children.clone();
                let mut registry = children.0.lock().unwrap();
                registry.closed = true;
                children.1.store(true, Ordering::Release);
                let (tx, rx) = mpsc::channel();
                thread::scope(|scope| {
                    scope.spawn(|| {
                        let start = Instant::now();
                        let result = if with_monitor {
                            client.wait_readiness_poll_or_wake(
                                duration,
                                monitor.as_ref().map(|m| (m, m.seq())),
                            )
                        } else {
                            client.wait_readiness_poll(duration)
                        };
                        tx.send((start.elapsed(), result)).unwrap();
                    });
                    let observed = rx.recv_timeout(Duration::from_millis(100));
                    // Release even on regression, so the test fails rather
                    // than deadlocking the scoped worker or monitor Drop.
                    drop(registry);
                    let (elapsed, result) =
                        observed.expect("sleep blocked on shutdown's registry lock");
                    assert!(elapsed < Duration::from_millis(100));
                    let error = result.unwrap_err();
                    assert_eq!(error.code, SandboxErrorCode::UnknownOutcome);
                    assert!(!error.is_enforcement_inconclusive());
                });
                drop(monitor);
                assert!(client.host_children.is_empty());
                assert!(client.clone().host_children.is_closed());
                assert!(
                    client
                        .lifecycle_monitor(
                            "wssp-sbx-sbx-1",
                            Instant::now() + Duration::from_secs(60)
                        )
                        .is_none()
                );
            }
        }
    }
    fn monitor_script(dir: &std::path::Path, body: &str) {
        std::fs::write(dir.join("monitor-script"), format!("d=$1\n{body}\n")).unwrap();
    }

    fn terminate_monitor_late(pid: u32) {
        // Test-only signal substitution: SIGKILL cannot be delayed by a shell
        // trap. TERM exercises the same custodian with an actually late reap.
        assert!(
            std::process::Command::new("kill")
                .args(["-TERM", "--", &format!("-{pid}")])
                .status()
                .unwrap()
                .success()
        );
    }

    #[test]
    fn realtime_signal_death_never_releases_custody_before_the_pid_is_gone() {
        // R5-C1: a monitor killed by a real-time signal. Whatever the shared
        // exit observer reports, the registration (and `reaped`) may only be
        // released once the pid is really gone: never a registered-free zombie.
        let (client, log) = client_for_with_log("running");
        let dir = log.parent().unwrap();
        monitor_script(
            dir,
            "touch \"$d/monitor-ready\"\nwhile :; do sleep 60; done",
        );
        let monitor = client
            .lifecycle_monitor("wssp-sbx-sbx-1", Instant::now() + Duration::from_secs(60))
            .unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        while !dir.join("monitor-ready").exists() {
            assert!(Instant::now() < until, "monitor script never became ready");
            thread::sleep(Duration::from_millis(5));
        }
        let pid = fs::read_to_string(dir.join("monitor-pid")).unwrap();
        let pid = pid.trim();
        let status = std::process::Command::new("kill")
            .args(["-s", "RTMIN+2", pid])
            .status()
            .unwrap();
        assert!(status.success());
        let proc_dir = format!("/proc/{pid}");
        let until = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < until {
            let released = client.host_children.is_empty() || monitor.reaped();
            if released {
                assert!(
                    !Path::new(&proc_dir).exists(),
                    "custody released while the monitor pid still exists"
                );
            }
            thread::sleep(Duration::from_millis(5));
        }
        drop(monitor);
        if client.host_children.is_empty() {
            assert!(!Path::new(&proc_dir).exists());
        }
    }

    #[test]
    fn reader_refusal_retains_custody_until_normal_or_delayed_reap() {
        for delayed in [false, true] {
            let (mut client, log) = client_for_with_log("running");
            let dir = log.parent().unwrap();
            client.monitor_reader_refused = true;
            let barrier = Arc::new(std::sync::Barrier::new(2));
            client.monitor_reader_barrier = Some(barrier.clone());
            if delayed {
                client.monitor_kill_hook = Some(terminate_monitor_late);
                // A trapped signal interrupts wait; the trap's subshell makes
                // termination genuinely late, rather than just holding stdout.
                monitor_script(
                    dir,
                    "trap '(sleep 1.5); exit 0' TERM\ntouch \"$d/monitor-ready\"\nwhile :; do sleep 60 & wait $!; done",
                );
            } else {
                monitor_script(
                    dir,
                    "trap '' TERM\ntouch \"$d/monitor-ready\"\nwhile :; do sleep 60; done",
                );
            }
            std::thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    client.lifecycle_monitor(
                        "wssp-sbx-sbx-1",
                        Instant::now() + Duration::from_secs(60),
                    )
                });
                let until = Instant::now() + Duration::from_secs(5);
                while !dir.join("monitor-ready").exists() {
                    assert!(Instant::now() < until, "monitor script never became ready");
                    thread::sleep(Duration::from_millis(5));
                }
                if !delayed {
                    terminate_monitor_late(
                        fs::read_to_string(dir.join("monitor-pid"))
                            .unwrap()
                            .parse()
                            .unwrap(),
                    );
                    thread::sleep(Duration::from_millis(20));
                    assert!(
                        !client.host_children.is_empty(),
                        "TERM-ignoring monitor must require KILL"
                    );
                }
                assert!(!client.host_children.is_empty());
                let start = Instant::now();
                barrier.wait();
                assert!(
                    worker.join().unwrap().is_none(),
                    "reader refusal must fall back"
                );
                assert!(
                    start.elapsed() < Duration::from_millis(1050),
                    "cleanup bound: {:?}",
                    start.elapsed()
                );
                if delayed {
                    assert!(start.elapsed() >= Duration::from_millis(700));
                    assert!(
                        !client.host_children.is_empty(),
                        "late child lost its custodian registration"
                    );
                    let pid = fs::read_to_string(dir.join("monitor-pid")).unwrap();
                    assert!(Path::new(&format!("/proc/{pid}")).exists());
                }
            });
            let until = Instant::now() + Duration::from_secs(3);
            while !client.host_children.is_empty() {
                assert!(Instant::now() < until, "custodian failed to reap");
                std::thread::sleep(Duration::from_millis(5));
            }
            let pid = fs::read_to_string(dir.join("monitor-pid")).unwrap();
            assert!(!Path::new(&format!("/proc/{pid}")).exists());
            client.shutdown_local_children().unwrap();
        }
    }

    #[test]
    fn boot_settle_observes_shutdown_while_signal_registry_lock_is_held() {
        use std::os::unix::fs::PermissionsExt;
        let (mut client, log) = client_for_with_log("running");
        let dir = log.parent().unwrap();
        let wrapper = dir.join("settle-cli");
        let quote = |text: &str| format!("'{}'", text.replace('\'', "'\\''"));
        fs::write(
            &wrapper,
            format!(
                r#"#!/bin/sh
d={}
case "$*" in
  *systemctl*)
    touch "$d/settle-answered"
    while [ ! -f "$d/settle-release" ]; do sleep 0.005; done
    echo maintenance
    exit 1 ;;
esac
exec {} "$@"
"#,
                quote(dir.to_str().unwrap()),
                quote(&client.binary)
            ),
        )
        .unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).unwrap();
        client.binary = wrapper.to_str().unwrap().to_owned();
        let bound = client
            .bind_instance(
                "wssp-sbx-sbx-1",
                "sbx-1",
                &crate::incus::shim_tests::create_req().template_digest,
                None,
            )
            .unwrap();
        let (tx, rx) = mpsc::channel();
        thread::scope(|scope| {
            scope.spawn(|| {
                tx.send(client.guest_boot_settle(&bound, Duration::from_secs(5)))
                    .unwrap();
            });
            let until = Instant::now() + Duration::from_secs(3);
            while !dir.join("settle-answered").exists() {
                assert!(Instant::now() < until);
                thread::sleep(Duration::from_millis(5));
            }
            let mut registry = client.host_children.0.lock().unwrap();
            registry.closed = true;
            client.host_children.1.store(true, Ordering::Release);
            let start = Instant::now();
            fs::write(dir.join("settle-release"), "").unwrap();
            let observed = rx.recv_timeout(Duration::from_millis(100));
            drop(registry);
            let error = observed
                .expect("boot settle blocked behind shutdown signalling")
                .unwrap_err();
            assert_eq!(error.code, SandboxErrorCode::UnknownOutcome);
            assert!(start.elapsed() < Duration::from_millis(100));
        });
        assert!(client.host_children.is_empty());
    }

    #[test]
    fn read_registry_admission_contention_never_dispatches_after_deadline() {
        let (client, log) = client_for_with_log("running");
        let dir = log.parent().unwrap();
        fs::write(dir.join("agent-wait-trace"), "").unwrap();
        let client = client.until(Instant::now() + Duration::from_millis(700));
        let deadline = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            + Duration::from_millis(700).as_nanos();
        let children = client.host_children.clone();
        let registry = children.0.lock().unwrap();
        let (entered_tx, entered_rx) = mpsc::channel();
        let start = Instant::now();
        let result = thread::scope(|scope| {
            let worker = scope.spawn(|| {
                entered_tx.send(()).unwrap();
                client.read_bounded(&["version"], Duration::from_secs(2), 1024)
            });
            entered_rx.recv_timeout(Duration::from_secs(1)).unwrap();
            thread::sleep(Duration::from_millis(900));
            drop(registry);
            worker.join().unwrap()
        });
        let trace = fs::read_to_string(dir.join("agent-wait-trace")).unwrap();
        eprintln!(
            "registry admission elapsed={:?}; result={result:?}; deadline={deadline}; trace={trace}",
            start.elapsed()
        );
        assert!(client.host_children.is_empty());
        assert!(
            !dir.join("host-state/enforcement-losses/sbx-1.json")
                .exists()
        );
        assert!(
            trace
                .lines()
                .all(|line| line.split_once(' ').unwrap().0.parse::<u128>().unwrap() < deadline),
            "host read issued after its absolute deadline: {trace}"
        );
        assert_eq!(result.unwrap_err().code, SandboxErrorCode::Timeout);
        assert!(
            trace.is_empty(),
            "spent admission issued a host read: {trace}"
        );
        assert!(start.elapsed() < Duration::from_millis(1200));
    }
}
