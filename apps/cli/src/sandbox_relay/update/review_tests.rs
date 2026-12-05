//! Second-review regressions exercise durable state and real timer/service effects.
use super::{deadman::*, install::*, state::Phase, test_support::Rig};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};

#[test]
fn failed_startup_rearm_restores_now_without_extending_the_committed_deadline() {
    for running_old_timer in [false, true] {
        let r = Rig::new();
        let original = r.live();
        r.run();
        let old = r.timer.spec.lock().unwrap().clone().unwrap();
        r.clock.0.store(1020, Ordering::SeqCst);
        struct Refusing<'a> {
            timer: &'a super::test_support::Timer,
            path: std::path::PathBuf,
            running: bool,
        }
        impl Scheduler for Refusing<'_> {
            fn arm(&self, _: &Spec) -> anyhow::Result<()> {
                let state: serde_json::Value = serde_json::from_slice(&std::fs::read(&self.path)?)?;
                assert_eq!(state["active"]["deadline"], 1180);
                // A real failed arm leaves the old spec in place.
                assert_eq!(
                    self.timer.spec.lock().unwrap().as_ref().unwrap().deadline,
                    1180
                );
                anyhow::bail!(if self.running {
                    "update rollback is running"
                } else {
                    "timer restart failed"
                })
            }
            fn disarm(&self) -> anyhow::Result<()> {
                self.timer.disarm()
            }
        }
        let timer = Refusing {
            timer: &r.timer,
            path: r.agent.store.root.join("state.json"),
            running: running_old_timer,
        };
        assert!(
            on_start(
                &r.agent.store,
                &r.agent.gate.live,
                r.clock.as_ref(),
                &timer,
                &r.restart
            )
            .unwrap()
        );
        assert_eq!(r.live(), original);
        let record = r.agent.store.read().unwrap().active.unwrap();
        assert_eq!(record.phase, Phase::RolledBack);
        assert_eq!(record.deadline, old.deadline);
        assert_eq!(r.restart.calls.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn concurrent_old_timer_waits_for_timer_then_deadline_commit_and_rearms() {
    let r = Rig::new();
    r.run();
    r.clock.0.store(1020, Ordering::SeqCst);
    let once = Arc::new(AtomicBool::new(false));
    let task = Arc::new(Mutex::new(None));
    let (store, clock, timer) = (r.agent.store.clone(), r.clock.clone(), r.timer.clone());
    let task_out = task.clone();
    *r.timer.hook.lock().unwrap() = Some(Box::new(move || {
        if once.swap(true, Ordering::SeqCst) {
            return;
        }
        let (store, clock, timer) = (store.clone(), clock.clone(), timer.clone());
        let (started, receive) = std::sync::mpsc::channel();
        *task_out.lock().unwrap() = Some(std::thread::spawn(move || {
            started.send(()).unwrap();
            rollback(
                &store,
                "AAAAAAAAAAAAAAAAAAAAAA",
                clock.as_ref(),
                timer.as_ref(),
                &super::test_support::Restart::default(),
                false,
            )
            .unwrap()
        }));
        receive
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
    }));
    assert!(
        !on_start(
            &r.agent.store,
            &r.agent.gate.live,
            r.clock.as_ref(),
            r.timer.as_ref(),
            &r.restart
        )
        .unwrap()
    );
    let handle = task.lock().unwrap().take().unwrap();
    assert!(!handle.join().unwrap());
    assert_eq!(r.agent.store.read().unwrap().active.unwrap().deadline, 1200);
    assert_eq!(
        r.timer.spec.lock().unwrap().as_ref().unwrap().deadline,
        1200
    );
    assert!(r.timer.arms.load(Ordering::SeqCst) >= 3);
}

#[test]
fn early_deadman_recreates_timer_and_failed_recreation_rolls_back() {
    for fail in [false, true] {
        let r = Rig::new();
        let original = r.live();
        r.run();
        r.timer.spec.lock().unwrap().take(); // activation consumed the old timer
        r.timer.fail_arm.store(fail, Ordering::SeqCst);
        assert_eq!(
            rollback(
                &r.agent.store,
                &r.offer.update_id,
                r.clock.as_ref(),
                r.timer.as_ref(),
                &r.restart,
                false
            )
            .unwrap(),
            fail
        );
        if fail {
            assert_eq!(r.live(), original);
        } else {
            assert_eq!(
                r.timer.spec.lock().unwrap().as_ref().unwrap().deadline,
                1180
            );
        }
    }
}

#[test]
fn completed_rollback_cleanup_resumes_after_disarm_or_recovery_removal() {
    for after_sweep in [false, true] {
        let r = Rig::new();
        let original = r.live();
        r.run();
        let layout = Layout::beside(&r.agent.gate.live, &r.offer.update_id).unwrap();
        let record = r.agent.store.read().unwrap().active.unwrap();
        restore(&layout, &record.from_sha256).unwrap();
        r.agent
            .store
            .change(|s| {
                let record = s.active.as_mut().unwrap();
                record.phase = Phase::RolledBack;
                record.restart_pending = true;
                record.cleanup_pending = true;
                Ok(())
            })
            .unwrap();
        r.timer.disarm().unwrap();
        if after_sweep {
            sweep(&layout, true).unwrap();
        }
        for _ in 0..2 {
            assert!(
                !on_start(
                    &r.agent.store,
                    &r.agent.gate.live,
                    r.clock.as_ref(),
                    r.timer.as_ref(),
                    &r.restart
                )
                .unwrap()
            );
            let record = r.agent.store.read().unwrap().active.unwrap();
            assert!(!record.cleanup_pending && !record.restart_pending);
            assert!(!layout.recovery.exists());
            assert_eq!(r.live(), original);
        }
        let mut next = r.offer.clone();
        next.update_id = "BBBBBBBBBBBBBBBBBBBBBQ".into();
        r.agent.run_offer(&next).unwrap(); // cleanup must not leave offers permanently blocked
    }
}

#[test]
fn missing_nonidentity_fields_and_out_of_range_settings_do_not_block_restore() {
    for sparse in [false, true] {
        let r = Rig::new();
        let original = r.live();
        r.run();
        let path = r.agent.store.root.join("state.json");
        let mut state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        if sparse {
            state.as_object_mut().unwrap().retain(|k, _| k == "active");
            state["active"].as_object_mut().unwrap().retain(|k, _| {
                matches!(k.as_str(), "updateId" | "live" | "fromSha256" | "toSha256")
            });
        } else {
            state["active"]["rollbackAfterSecs"] = u32::MAX.into();
            state["active"]["unconfirmedStarts"] = u32::MAX.into();
            state["active"]["deadline"] = u64::MAX.into();
            state["active"]["version"] = "future version representation".into();
        }
        std::fs::write(path, serde_json::to_vec(&state).unwrap()).unwrap();
        assert!(
            rollback(
                &r.agent.store,
                &r.offer.update_id,
                r.clock.as_ref(),
                r.timer.as_ref(),
                &r.restart,
                true
            )
            .unwrap()
        );
        assert_eq!(r.live(), original);
    }
}

#[test]
fn operator_quiesce_survives_cancelled_update_hold() {
    let shutdown = crate::sandbox_relay::connect::ShutdownSignal::default();
    let state = shutdown.quiesce();
    state.enable();
    assert!(state.hold_update());
    assert!(!state.request());
    state.cancel_update();
    assert!(state.quiescing());
    assert!(!state.acked());
    assert!(state.take_update_cancelled());
}

#[test]
fn startup_update_only_suspends_real_proxy_and_checkpoint_services_until_full_hello() {
    use crate::sandbox_relay::{
        connect::ShutdownSignal,
        credentials::{
            proxy::{self, testing::*},
            service::CredentialService,
        },
        relay_stream::RelayStream,
    };
    use sandbox_protocol::*;
    use sandbox_runtime::FakeRuntime;
    use std::{
        net::{TcpListener, TcpStream},
        time::{Duration, Instant},
    };
    use tungstenite::{Message, stream::MaybeTlsStream};
    let r = Rig::new();
    let credentials = CredentialService::start(r.dir.path(), "host-1").unwrap();
    credentials.on_registered("owner"); // registered authority carried over a disconnect
    let upstream = TestUpstream::start(Mode::Fixed);
    let connector = Arc::new(PlainConnector::default());
    connector.route("api.example.test", upstream.addr);
    credentials.enable_proxy(settings(connector));
    let hub = credentials.proxy_hub().unwrap();
    let lease = SpecLeaseV11 {
        lease_id: "lease-1".into(),
        binding_id: Some("binding-1".into()),
        credential_id: "cred-1".into(),
        instance_id: "inst-1".into(),
        definition_digest: "ab".repeat(32),
        max_bytes: 4096,
        delivery: CredentialDelivery::Proxy,
        exclusive: true,
        copy_back: false,
        rotates: CredentialRotates::Unknown,
        kind: CredentialLeaseKind::Workload,
        action: SpecLeaseAction::Inject,
        files: SpecFilesV11::default(),
        env: vec!["KEY".into()],
        proxy: vec![SpecProxyV11 {
            name: "KEY".into(),
            upstream: "https://api.example.test/v1".into(),
            header: "Authorization".into(),
            format: "Bearer {value}".into(),
            base_url_env: "BASE_URL".into(),
            placeholder_env: None,
        }],
        checkpoint_interval_min: None,
    };
    let handles = proxy::new_handles(1).unwrap();
    hub.install(
        "sbx",
        &lease,
        "binding-1",
        &handles,
        Some(&[(
            "KEY".into(),
            crate::sandbox_relay::credentials::SecretBytes::copy_from(b"test-proxy-value"),
        )]),
    )
    .unwrap();
    let addr = hub.listen_addr("sbx").unwrap();
    let request = format!("GET /c/{}/models HTTP/1.1\r\nHost: gw\r\n\r\n", handles[0]).into_bytes();
    assert_eq!(exchange(addr, &request).0, 200);

    // A real eligible journaled guest binding, previously registered and due.
    let mut guest = lease.clone();
    guest.delivery = CredentialDelivery::Guest;
    guest.copy_back = true;
    guest.proxy.clear();
    guest.checkpoint_interval_min = Some(5);
    guest.files.required = vec![".config/tool".into()];
    let record: crate::sandbox_relay::credentials::journal::BindingRecord = serde_json::from_value(serde_json::json!({
        "bindingId":"binding-checkpoint", "leaseId":"lease-checkpoint", "sandboxId":"sbx", "credentialId":"cred-1", "instanceId":"inst-1", "specDigest":"ab".repeat(32),
        "copyBack":true,"exclusive":true,"purpose":"install","phase":"active","scrubbedVerified":false,"spec":guest,
    })).unwrap();
    credentials
        .store()
        .journal()
        .record_binding(record)
        .unwrap();
    let private = ring::agreement::EphemeralPrivateKey::generate(
        &ring::agreement::X25519,
        &ring::rand::SystemRandom::new(),
    )
    .unwrap();
    let public = crate::sandbox_relay::credentials::seal::ReturnPublicKey::from_bytes(
        private
            .compute_public_key()
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    credentials
        .store()
        .install_return_key(&CredentialReturnKeyV11 {
            kid_r: public.kid_r().into(),
            epoch: 1,
            public_key: public.to_base64url(),
            server_origin: "https://wssp.example.test".into(),
        })
        .unwrap();
    let fake = Arc::new(FakeRuntime::default());
    let t0 = Instant::now();
    let targets = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    assert!(
        credentials
            .run_due_checkpoints(fake.as_ref(), t0, &|_| None)
            .is_empty()
    );
    fake.set_guest_file("sbx", ".config/tool", b"test-checkpoint-value");
    fake.hold_credential_op("pack");
    let (pack_service, pack_runtime) = (credentials.clone(), fake.clone());
    let (packed, pack_done) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let outcomes = pack_service.run_due_checkpoints(
            pack_runtime.as_ref(),
            t0 + Duration::from_secs(301),
            &|_| {
                Some(
                    crate::sandbox_relay::credentials::service::CheckpointTarget {
                        guest: sandbox_runtime::CredentialGuest {
                            sandbox_id: "sbx".into(),
                            uid: 1000,
                            gid: 1000,
                            home: "/home/user".into(),
                        },
                        sandbox_owner_id: "owner".into(),
                    },
                )
            },
        );
        packed.send(outcomes).unwrap();
    });
    let pack_wait = Instant::now() + Duration::from_secs(2);
    while !fake.credential_calls().iter().any(|(op, _)| op == "pack") {
        assert!(
            Instant::now() < pack_wait,
            "checkpoint never reached the held pack"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let _timer =
        credentials.start_checkpoints(fake.clone(), Arc::new(|_| None), Duration::from_millis(5));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let shutdown = ShutdownSignal::default();
    let server_shutdown = shutdown.clone();
    let service = credentials.clone();
    let target_calls = targets.clone();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut socket = tungstenite::accept(stream).unwrap();
        socket.send(Message::Text(serde_json::json!({"type":"hello.update_only","protocolVersion":"1.0","updateChannel":1,"serverVersion":"2.0.0","connectionEpoch":1}).to_string().into())).unwrap();
        // State is sent only after the gate applied the real disconnect/suspend.
        loop {
            if let Message::Text(text) = socket.read().unwrap()
                && text.contains("host.update.state")
            {
                break;
            }
        }
        assert_eq!(exchange(addr, &request).0, 503);
        let packed = pack_done
            .recv_timeout(Duration::from_secs(2))
            .expect("update-only must cancel an in-flight checkpoint pack");
        assert!(packed.iter().all(|outcome| matches!(
            outcome,
            crate::sandbox_relay::credentials::service::CheckpointOutcome::Skipped { .. }
        )));
        assert!(
            service
                .run_due_checkpoints(fake.as_ref(), t0 + Duration::from_secs(602), &|_| {
                    target_calls.fetch_add(1, Ordering::SeqCst);
                    None
                })
                .is_empty()
        );
        assert_eq!(target_calls.load(Ordering::SeqCst), 0);
        service.on_disconnect(); // another disconnect cannot resume a suspended service
        assert_eq!(exchange(addr, &request).0, 503);
        service.on_registered("owner"); // the real FULL hello.ok handler's resume
        assert_eq!(exchange(addr, &request).0, 200);
        assert_eq!(
            service
                .run_due_checkpoints(fake.as_ref(), t0 + Duration::from_secs(603), &|_| {
                    target_calls.fetch_add(1, Ordering::SeqCst);
                    None
                })
                .len(),
            1
        );
        assert_eq!(target_calls.load(Ordering::SeqCst), 1);
        server_shutdown.request();
        loop {
            match socket.read() {
                Ok(Message::Close(_)) | Err(_) => break,
                _ => {}
            }
        }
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
    assert!(
        super::session::await_welcome(
            &mut socket,
            Some(&r.agent),
            &shutdown,
            Duration::from_millis(20),
            |_, _| Ok(false),
            || credentials.on_update_only()
        )
        .unwrap()
        .is_none()
    );
    server.join().unwrap();
    assert_eq!(upstream.requests(), 2);
}

#[test]
fn fresh_hello_clears_stale_update_cancelled_without_losing_operator_quiesce() {
    use crate::sandbox_relay::{connect::ShutdownSignal, quiesce::QuiesceLink};
    let shutdown = ShutdownSignal::default();
    shutdown.quiesce().enable();
    assert!(shutdown.quiesce().hold_update());
    shutdown.quiesce().request();
    shutdown.quiesce().cancel_update();
    let hello = QuiesceLink::new(&shutdown);
    assert!(hello.hello_flag());
    assert!(!shutdown.quiesce().take_update_cancelled());
}

#[test]
fn disabled_agent_refuses_offers_and_sends_remote_off_exactly_once() {
    use crate::sandbox_relay::relay_stream::RelayStream;
    use sandbox_protocol::*;
    use std::{
        net::{TcpListener, TcpStream},
        time::Duration,
    };
    use tungstenite::{Message, stream::MaybeTlsStream};
    for failure in ["disabled", "write_failure", "read_failure"] {
        let r = Rig::new();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            let (mut states, mut refusals) = (0, 0);
            loop {
                match socket.read().unwrap() {
                    Message::Text(text) => match parse_daemon_control(&text).unwrap() {
                        DaemonControlMessage::HostUpdateState { update } => {
                            assert_eq!(update.remote, RemoteUpdates::Off);
                            states += 1;
                        }
                        DaemonControlMessage::HostUpdateProgress(p) => {
                            assert_eq!(p.phase, UpdatePhase::Refused);
                            assert_eq!(p.reason, Some(UpdateReason::Internal));
                            assert!(
                                p.detail
                                    .unwrap()
                                    .contains("updates are disabled on this host (see its log)")
                            );
                            refusals += 1;
                        }
                        other => panic!("unexpected frame: {other:?}"),
                    },
                    Message::Ping(_) => break,
                    _ => {}
                }
            }
            assert_eq!((states, refusals), (1, 1));
        });
        let stream = TcpStream::connect(address).unwrap();
        let (mut socket, _) = tungstenite::client(
            format!("ws://{address}/"),
            MaybeTlsStream::Plain(RelayStream::from(stream)),
        )
        .unwrap();
        let mut session = super::session::FullSession::default();
        session.welcomed(&r.agent, &mut socket).unwrap();
        match failure {
            "write_failure" => {
                r.agent.store.fail_next_write();
                assert!(r.agent.mode(true).is_err());
            }
            "read_failure" => {
                std::fs::write(r.agent.store.root.join("state.json"), "invalid json").unwrap();
            }
            _ => r.agent.disable(&anyhow::anyhow!("test failure")),
        }
        r.agent.offer(r.offer.clone()).unwrap();
        for _ in 0..3 {
            session.poll(&r.agent, &mut socket).unwrap();
        }
        socket.send(Message::Ping(Vec::new().into())).unwrap();
        server.join().unwrap();
        assert!(r.fetch.urls.lock().unwrap().is_empty());
    }
}

#[test]
fn acknowledged_rollback_result_cannot_be_resurrected_as_a_failure() {
    use sandbox_protocol::{HostUpdateProgress, UpdatePhase, UpdateReason};
    let r = Rig::new();
    r.run();
    assert!(
        recover_in_process(
            &r.agent.store,
            &r.offer.update_id,
            r.clock.as_ref(),
            r.timer.as_ref()
        )
        .unwrap()
    );
    r.agent.ack(&r.offer.update_id).unwrap();
    r.agent
        .store
        .change(|s| {
            s.report(HostUpdateProgress {
                update_id: r.offer.update_id.clone(),
                phase: UpdatePhase::Failed,
                reason: Some(UpdateReason::Internal),
                detail: None,
            })
        })
        .unwrap();
    assert!(r.agent.store.read().unwrap().reports.is_empty());
}

#[test]
fn cancelled_update_only_session_closes_with_its_actual_reason() {
    use crate::sandbox_relay::{connect::ShutdownSignal, relay_stream::RelayStream};
    use std::{
        net::{TcpListener, TcpStream},
        time::Duration,
    };
    use tungstenite::{Message, stream::MaybeTlsStream};
    let r = Rig::new();
    let shutdown = ShutdownSignal::default();
    shutdown.quiesce().enable();
    let server_shutdown = shutdown.clone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut socket = tungstenite::accept(stream).unwrap();
        loop {
            if let Message::Text(_) = socket.read().unwrap() {
                break;
            }
        }
        assert!(server_shutdown.quiesce().hold_update());
        server_shutdown.quiesce().cancel_update();
        loop {
            if let Message::Close(Some(frame)) = socket.read().unwrap() {
                assert_eq!(u16::from(frame.code), 1001);
                assert_eq!(frame.reason, "update drain cancelled");
                break;
            }
        }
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
        &shutdown,
        Duration::from_millis(20),
    )
    .unwrap_err();
    assert_eq!(error.to_string(), "update drain cancelled");
    server.join().unwrap();
}

#[test]
fn failure_to_commit_rearmed_startup_protection_recovers_in_process() {
    let r = Rig::new();
    let original = r.live();
    r.run();
    r.clock.0.store(1020, Ordering::SeqCst);
    r.agent.store.fail_next_write();
    assert!(
        on_start(
            &r.agent.store,
            &r.agent.gate.live,
            r.clock.as_ref(),
            r.timer.as_ref(),
            &r.restart
        )
        .unwrap()
    );
    assert_eq!(r.live(), original);
    assert_eq!(
        r.agent.store.read().unwrap().active.unwrap().phase,
        Phase::RolledBack
    );
    assert!(r.timer.spec.lock().unwrap().is_none());
}
