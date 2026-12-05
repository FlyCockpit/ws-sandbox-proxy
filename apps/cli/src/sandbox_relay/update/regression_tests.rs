//! Regression coverage for recovery and compatibility review findings.
use super::{deadman::*, install::*, state::Phase, test_support::Rig};
use std::sync::atomic::Ordering;

struct NoRestart;
impl Restarter for NoRestart {
    fn restart(&self) -> anyhow::Result<()> {
        panic!("daemon must exit normally, never restart its own unit")
    }
}

#[test]
fn missing_installed_binary_recovers_from_armed_and_swapped() {
    for phase in [Phase::Armed, Phase::Swapped] {
        let r = Rig::new();
        let original = r.live();
        r.run();
        r.agent
            .store
            .change(|s| {
                s.active.as_mut().unwrap().phase = phase;
                Ok(())
            })
            .unwrap();
        std::fs::remove_file(&r.agent.gate.live).unwrap();
        r.clock.0.store(1180, Ordering::SeqCst);
        assert!(
            rollback(
                &r.agent.store,
                &r.offer.update_id,
                r.clock.as_ref(),
                r.timer.as_ref(),
                &r.restart,
                false
            )
            .unwrap()
        );
        assert_eq!(r.live(), original);
        assert_eq!(
            r.agent.store.read().unwrap().active.unwrap().phase,
            Phase::RolledBack
        );
    }
}

#[test]
fn startup_rollbacks_exit_without_restarting_the_daemon_unit() {
    for interrupted in [false, true] {
        let r = Rig::new();
        let original = r.live();
        r.run();
        r.agent
            .store
            .change(|s| {
                let record = s.active.as_mut().unwrap();
                if interrupted {
                    record.phase = Phase::RollingBack;
                } else {
                    record.unconfirmed_starts = 2;
                }
                Ok(())
            })
            .unwrap();
        assert!(
            on_start(
                &r.agent.store,
                &r.agent.gate.live,
                r.clock.as_ref(),
                r.timer.as_ref(),
                &NoRestart
            )
            .unwrap()
        );
        let record = r.agent.store.read().unwrap().active.unwrap();
        assert_eq!(record.phase, Phase::RolledBack);
        assert!(!record.restart_pending);
        assert_eq!(r.live(), original);
        assert!(r.timer.spec.lock().unwrap().is_none());
        assert!(
            !Layout::beside(&r.agent.gate.live, &r.offer.update_id)
                .unwrap()
                .recovery
                .exists()
        );
    }
}

#[test]
fn confirmation_at_deadline_keeps_the_update_recoverable() {
    let r = Rig::new();
    let original = r.live();
    r.run();
    r.clock.0.store(1180, Ordering::SeqCst);
    assert!(!confirm(&r.agent.store, r.timer.as_ref(), r.clock.as_ref()).unwrap());
    assert_eq!(
        r.agent.store.read().unwrap().active.unwrap().phase,
        Phase::Swapped
    );
    assert_eq!(r.timer.disarms.load(Ordering::SeqCst), 0);
    assert!(
        rollback(
            &r.agent.store,
            &r.offer.update_id,
            r.clock.as_ref(),
            r.timer.as_ref(),
            &r.restart,
            false
        )
        .unwrap()
    );
    assert_eq!(r.live(), original);
}

#[test]
fn future_state_fields_and_phase_do_not_block_old_binary_recovery() {
    let r = Rig::new();
    let original = r.live();
    r.run();
    let path = r.agent.store.root.join("state.json");
    let mut state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(state["version"], 1);
    state["future"] = serde_json::json!({"field": true});
    state["active"]["future"] = true.into();
    state["active"]["phase"] = "future_unconfirmed".into();
    state["reports"] = serde_json::json!([{"updateId":r.offer.update_id,"phase":"future_phase"}]);
    std::fs::write(path, serde_json::to_vec(&state).unwrap()).unwrap();
    assert_eq!(
        r.agent.store.read().unwrap().active.unwrap().phase,
        Phase::Unknown
    );
    r.clock.0.store(1180, Ordering::SeqCst);
    assert!(
        rollback(
            &r.agent.store,
            &r.offer.update_id,
            r.clock.as_ref(),
            r.timer.as_ref(),
            &r.restart,
            false
        )
        .unwrap()
    );
    assert_eq!(r.live(), original);
}

#[test]
fn hello_and_refresh_do_not_rewrite_unchanged_state() {
    use std::os::unix::fs::MetadataExt;
    let r = Rig::new();
    r.run();
    let path = r.agent.store.root.join("state.json");
    let before = std::fs::metadata(&path).unwrap();
    for _ in 0..3 {
        r.agent.hello().unwrap();
        r.agent.mode(false).unwrap();
    }
    let after = std::fs::metadata(path).unwrap();
    assert_eq!(
        (before.ino(), before.mtime(), before.mtime_nsec()),
        (after.ino(), after.mtime(), after.mtime_nsec())
    );
}

#[test]
fn state_write_failure_disables_updates_without_panicking_or_shutdown() {
    let r = Rig::new();
    r.agent.store.fail_next_write();
    assert!(r.agent.mode(true).is_err());
    assert!(!r.agent.enabled());
    assert!(!r.drain.restarted.load(Ordering::SeqCst));
}

#[test]
fn successful_rename_followed_by_failed_state_commit_still_restarts_new_binary() {
    let r = Rig::new();
    let original = r.live();
    let store = r.agent.store.clone();
    *r.timer.hook.lock().unwrap() = Some(Box::new(move || store.fail_next_write()));
    r.run();
    assert_ne!(r.live(), original);
    assert!(r.drain.restarted.load(Ordering::SeqCst));
    assert_eq!(
        r.agent.store.read().unwrap().active.unwrap().phase,
        Phase::Armed
    );
    assert!(r.agent.store.read().unwrap().reports.is_empty());
    assert!(r.timer.spec.lock().unwrap().is_some());
}

#[test]
fn arm_failure_and_final_optout_cancel_drain_without_restart() {
    for arm_failure in [true, false] {
        let r = Rig::new();
        let original = r.live();
        if arm_failure {
            r.timer.fail_arm.store(true, Ordering::SeqCst);
        } else {
            let config = r.agent.gate.config.clone();
            *r.timer.hook.lock().unwrap() = Some(Box::new(move || {
                std::fs::write(&config, "remote_updates = \"off\"\n").unwrap()
            }));
        }
        assert!(r.agent.run_offer(&r.offer).is_err());
        assert_eq!(r.live(), original);
        assert_eq!(r.drain.cancels.load(Ordering::SeqCst), 1);
        assert!(!r.drain.restarted.load(Ordering::SeqCst));
        assert!(r.timer.spec.lock().unwrap().is_none());
    }
}

#[test]
fn cancelling_real_update_hold_clears_the_request_and_requests_reconnect() {
    let shutdown = crate::sandbox_relay::connect::ShutdownSignal::default();
    shutdown.quiesce().enable();
    assert!(shutdown.quiesce().hold_update());
    shutdown.quiesce().acknowledge();
    shutdown.quiesce().cancel_update();
    assert!(!shutdown.quiesce().quiescing());
    assert!(!shutdown.quiesce().acked());
    assert!(shutdown.quiesce().take_update_cancelled());
    assert!(!shutdown.quiesce().take_update_cancelled());
    assert!(!shutdown.requested());
    assert!(shutdown.quiesce().hold_update());
}

#[test]
fn owner_reinstall_is_never_overwritten_during_startup_recovery() {
    for phase in [Phase::Armed, Phase::Swapped, Phase::RollingBack] {
        let r = Rig::new();
        r.run();
        r.agent
            .store
            .change(|s| {
                s.active.as_mut().unwrap().phase = phase;
                Ok(())
            })
            .unwrap();
        let manual = r.dir.path().join("manual");
        std::fs::write(&manual, "owner installed this release").unwrap();
        std::fs::rename(manual, &r.agent.gate.live).unwrap();
        assert!(
            !on_start(
                &r.agent.store,
                &r.agent.gate.live,
                r.clock.as_ref(),
                r.timer.as_ref(),
                &NoRestart
            )
            .unwrap()
        );
        assert_eq!(r.live(), b"owner installed this release");
        assert_eq!(
            r.agent.store.read().unwrap().active.unwrap().phase,
            Phase::Failed
        );
        assert!(r.timer.spec.lock().unwrap().is_none());
    }
}

#[test]
fn update_only_closes_classify_revocation_and_restart_like_full_sessions() {
    use crate::sandbox_relay::{connect, relay_stream::RelayStream};
    use std::{
        net::{TcpListener, TcpStream},
        time::Duration,
    };
    use tungstenite::{
        Message,
        protocol::{CloseFrame, frame::coding::CloseCode},
        stream::MaybeTlsStream,
    };
    for (code, reason) in [
        (4003, "credential_revoked"),
        (4003, "owner_unavailable"),
        (1001, "server restarting"),
    ] {
        let r = Rig::new();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            // Drain state before closing so the client sees the server's close frame.
            loop {
                if matches!(socket.read().unwrap(), Message::Text(_)) {
                    break;
                }
            }
            socket
                .close(Some(CloseFrame {
                    code: CloseCode::from(code),
                    reason: reason.into(),
                }))
                .unwrap();
            let _ = socket.read();
        });
        let stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let (mut socket, _) = tungstenite::client(
            format!("ws://{address}/"),
            MaybeTlsStream::Plain(RelayStream::from(stream)),
        )
        .unwrap();
        let error = super::session::update_only(
            &mut socket,
            Some(&r.agent),
            &connect::ShutdownSignal::default(),
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(
            r.agent.enabled(),
            "a transport close must not disable updates"
        );
        let expected = connect::close_during_read(Some(code), Some(reason));
        assert_eq!(
            crate::exit::code_for(&error),
            crate::exit::code_for(&expected)
        );
        assert_eq!(
            error
                .downcast_ref::<crate::sandbox_relay::revocation::AuthorityRevoked>()
                .is_some(),
            code == 4003
        );
        if code == 1001 {
            assert_eq!(error.to_string(), expected.to_string());
        }
        server.join().unwrap();
    }
}

#[test]
fn total_download_budget_is_shared_by_manifest_archive_and_verification() {
    use super::install::Downloader;
    use std::time::{Duration, Instant};
    struct Slow<'a> {
        inner: &'a dyn Downloader,
        deadlines: std::sync::Mutex<Vec<Instant>>,
    }
    impl Downloader for Slow<'_> {
        fn fetch(&self, _: &str, _: &std::path::Path, _: u64) -> anyhow::Result<()> {
            unreachable!()
        }
        fn fetch_until(
            &self,
            url: &str,
            into: &std::path::Path,
            cap: u64,
            deadline: Instant,
        ) -> anyhow::Result<()> {
            self.deadlines.lock().unwrap().push(deadline);
            self.inner.fetch(url, into, cap)?;
            if url.ends_with("sha256.sum") {
                std::thread::sleep(Duration::from_millis(60));
            }
            anyhow::ensure!(Instant::now() < deadline, "shared download budget expired");
            Ok(())
        }
    }
    for expires in [false, true] {
        let r = Rig::new();
        let slow = Slow {
            inner: r.fetch.as_ref(),
            deadlines: std::sync::Mutex::default(),
        };
        let deadline = Instant::now()
            + if expires {
                Duration::from_millis(40)
            } else {
                Duration::from_secs(10)
            };
        let mut phases = Vec::new();
        let result = download_verified_until(
            &slow,
            &r.agent.gate,
            &r.offer,
            |phase| phases.push(phase),
            deadline,
        );
        assert_eq!(result.is_err(), expires);
        assert_eq!(
            *slow.deadlines.lock().unwrap(),
            vec![deadline; if expires { 1 } else { 2 }]
        );
        if !expires {
            assert_eq!(
                phases,
                [
                    sandbox_protocol::UpdatePhase::Downloading,
                    sandbox_protocol::UpdatePhase::Verifying
                ]
            );
        }
        assert!(!r.drain.restarted.load(Ordering::SeqCst));
    }
}

#[test]
fn unsupported_state_path_uses_a_representable_fallback_and_keeps_verified_bytes() {
    use super::agent::{Agent, Services};
    use std::sync::{Arc, atomic::AtomicBool};
    let r = Rig::new();
    *r.guard.0.lock().unwrap() = Some(0);
    let agent = Agent::new(
        r.agent.gate.clone(),
        super::state::Store::new(&r.dir.path().join("space directory")).unwrap(),
        Services {
            downloader: r.fetch.clone(),
            guard: r.guard.clone(),
            scheduler: r.timer.clone(),
            clock: r.clock.clone(),
            drain: r.drain.clone(),
        },
        Arc::new(AtomicBool::new(false)),
    );
    agent.run_offer(&r.offer).unwrap();
    let state = agent.store.read().unwrap();
    let action = state.pending_action.unwrap();
    assert!(action.is_valid());
    assert!(action.binary.contains(".wssp-update-guard/"));
    assert!(std::path::Path::new(&action.binary).exists());
    assert_eq!(
        state.reports[0].reason,
        Some(sandbox_protocol::UpdateReason::GuardUpgradeRequired)
    );
}

#[test]
fn only_latest_pending_guard_binary_survives_and_satisfaction_sweeps_it() {
    let r = Rig::new();
    *r.guard.0.lock().unwrap() = Some(0);
    let guard_dir = r.agent.store.root.join("guard");
    super::state::private_dir(&guard_dir).unwrap();
    std::fs::write(guard_dir.join("wssp-1.0.0"), "obsolete").unwrap();
    r.run();
    assert_eq!(std::fs::read_dir(&guard_dir).unwrap().count(), 1);
    assert!(guard_dir.join("wssp-2.0.0").exists());
    *r.guard.0.lock().unwrap() = Some(1);
    assert!(r.agent.hello().unwrap().pending_action.is_none());
    assert_eq!(std::fs::read_dir(&guard_dir).unwrap().count(), 0);
}

#[test]
fn confirmation_sweeps_obsolete_kept_guard_binaries() {
    let r = Rig::new();
    r.run();
    let guard_dir = r.agent.store.root.join("guard");
    super::state::private_dir(&guard_dir).unwrap();
    std::fs::write(guard_dir.join("wssp-1.0.0"), "obsolete").unwrap();
    assert!(confirm(&r.agent.store, r.timer.as_ref(), r.clock.as_ref()).unwrap());
    assert_eq!(std::fs::read_dir(&guard_dir).unwrap().count(), 0);
}

#[test]
fn unusable_update_directory_is_an_optional_feature_initialization_failure() {
    let r = Rig::new();
    let unavailable = r.dir.path().join("unavailable");
    std::fs::write(&unavailable, "file, not directory").unwrap();
    let optional = super::agent::Agent::local(
        &unavailable,
        r.agent.gate.config.clone(),
        crate::sandbox_relay::connect::ShutdownSignal::default(),
    )
    .ok();
    assert!(optional.is_none());
    // Connect uses the same optional result: no capability is advertised,
    // and the ordinary runtime/service setup remains available.
    assert!(
        optional
            .as_ref()
            .filter(|a| a.enabled())
            .and_then(|a| a.hello().ok())
            .is_none()
    );
}

#[test]
fn slow_loopback_body_cannot_outlive_the_shared_deadline() {
    use super::install::{Downloader, HttpDownloader};
    use std::{
        io::{Read, Write},
        net::TcpListener,
        time::{Duration, Instant},
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = [0; 4096];
        assert!(stream.read(&mut request).unwrap() > 0);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n")
            .unwrap();
        std::thread::sleep(Duration::from_millis(250));
        let _ = stream.write_all(b"x");
    });
    let dir = tempfile::tempdir().unwrap();
    assert!(
        HttpDownloader
            .fetch_until(
                &format!("http://{address}/release"),
                &dir.path().join("download"),
                1,
                Instant::now() + Duration::from_millis(100)
            )
            .is_err()
    );
    server.join().unwrap();
}
