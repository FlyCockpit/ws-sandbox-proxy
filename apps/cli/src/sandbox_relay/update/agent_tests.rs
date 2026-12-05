use super::{deadman, install::sha256_file, test_support::Rig};
use sandbox_protocol::{DaemonControlMessage, UpdatePhase, UpdateReason};
use std::sync::{Arc, atomic::Ordering};

#[test]
fn guard_upgrade_keeps_verified_private_executable_and_exact_owner_action() {
    use std::os::unix::fs::PermissionsExt;
    let r = Rig::new();
    let original = r.live();
    *r.guard.0.lock().unwrap() = Some(0);
    r.run();
    assert_eq!(r.live(), original);
    assert!(!r.drain.restarted.load(Ordering::SeqCst));
    let state = r.agent.store.read().unwrap();
    let action = state.pending_action.unwrap();
    let guard = r.agent.store.root.join("guard/wssp-2.0.0");
    assert!(guard.is_absolute());
    assert_eq!(action.binary, guard.to_str().unwrap());
    assert_eq!(action.daemon_user, super::gate::username().unwrap());
    assert_eq!(action.sha256, sha256_file(&guard).unwrap());
    assert!(action.is_valid());
    assert_eq!(
        state.reports.last().unwrap().detail.as_deref(),
        Some(
            super::gate::guard_command(&guard, &action.daemon_user)
                .unwrap()
                .as_str()
        )
    );
    assert_eq!(
        state.reports.last().unwrap().reason,
        Some(UpdateReason::GuardUpgradeRequired)
    );
    assert_eq!(
        std::fs::metadata(guard.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&guard).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(
        sha256_file(&guard).unwrap(),
        sha256_file(
            &r.dir
                .path()
                .join(format!("wssp-{}/wssp", r.agent.gate.target))
        )
        .unwrap()
    );
    assert!(r.agent.hello().unwrap().pending_action.is_some());
    *r.guard.0.lock().unwrap() = Some(1);
    assert!(r.agent.hello().unwrap().pending_action.is_none());
}
#[test]
fn unknown_guard_version_requires_owner_install_too() {
    let r = Rig::new();
    *r.guard.0.lock().unwrap() = None;
    r.run();
    assert!(r.agent.store.read().unwrap().pending_action.is_some());
    assert!(r.agent.store.read().unwrap().active.is_none());
}
#[test]
fn final_report_survives_reconnect_until_ack_and_confirmation_clears_pending() {
    let r = Rig::new();
    r.run();
    r.agent
        .store
        .change(|s| {
            s.pending_action = Some(sandbox_protocol::PendingAction {
                kind: sandbox_protocol::PendingActionKind::GuardInstall,
                binary: "/a/wssp-1.5.0".into(),
                daemon_user: "u".into(),
                sha256: "a".repeat(64),
                version: "1.5.0".into(),
            });
            Ok(())
        })
        .unwrap();
    deadman::confirm(&r.agent.store, r.timer.as_ref(), r.clock.as_ref()).unwrap();
    assert!(r.agent.store.read().unwrap().pending_action.is_none());
    for _ in 0..2 {
        assert!(
            matches!(&r.agent.reports().unwrap()[0],DaemonControlMessage::HostUpdateProgress(p) if p.phase == UpdatePhase::Confirmed)
        );
    }
    r.agent.ack(&r.offer.update_id).unwrap();
    assert!(r.agent.reports().unwrap().is_empty());
    assert!(r.agent.store.read().unwrap().active.unwrap().reported);
}
#[test]
fn concurrent_offer_is_refused_without_starting_another_worker() {
    let r = Rig::new();
    let (started, wait_started) = std::sync::mpsc::channel();
    let (release, wait_release) = std::sync::mpsc::channel();
    let wait_release = Arc::new(std::sync::Mutex::new(wait_release));
    let first = Arc::new(std::sync::atomic::AtomicBool::new(true));
    *r.fetch.hook.lock().unwrap() = Some(Box::new(move || {
        if first.swap(false, Ordering::SeqCst) {
            started.send(()).unwrap();
            wait_release.lock().unwrap().recv().unwrap();
        }
    }));
    let worker = r.agent.spawn_offer(r.offer.clone()).unwrap().unwrap();
    wait_started
        .recv_timeout(std::time::Duration::from_secs(10))
        .unwrap_or_else(|e| {
            panic!(
                "fetch hook not reached: {e}; state: {:?}",
                r.agent.store.read()
            )
        });
    let mut second = r.offer.clone();
    second.update_id = "BBBBBBBBBBBBBBBBBBBBBQ".into();
    assert!(r.agent.spawn_offer(second.clone()).unwrap().is_none());
    assert!(
        r.agent
            .store
            .read()
            .unwrap()
            .reports
            .iter()
            .any(|p| p.update_id == second.update_id && p.reason == Some(UpdateReason::InProgress))
    );
    release.send(()).unwrap();
    r.wait_worker(worker);
    let state = r.agent.store.read().unwrap();
    assert!(
        r.drain.restarted.load(Ordering::SeqCst),
        "first worker failed to restart; state: {state:?}; frames: {:?}",
        r.agent.drain_frames()
    );
    let active = state.active.unwrap();
    assert_eq!(active.update_id, r.offer.update_id);
    assert_eq!(active.phase, super::state::Phase::Swapped);
    assert_eq!(r.timer.arms.load(Ordering::SeqCst), 1);
    assert_eq!(r.fetch.urls.lock().unwrap().len(), 2);
    assert_eq!(state.reports.len(), 1);
    assert_eq!(state.reports[0].update_id, second.update_id);
}
#[test]
fn update_only_frame_allowlist_is_closed_and_mode_is_persistent() {
    let r = Rig::new();
    r.agent.mode(true).unwrap();
    assert!(r.agent.store.read().unwrap().update_only);
    assert!(super::session::allowed_update_only(
        &sandbox_protocol::ServerControlMessage::HostUpdateOffer(r.offer.clone())
    ));
    assert!(super::session::allowed_update_only(
        &sandbox_protocol::ServerControlMessage::HostUpdateAck {
            update_id: r.offer.update_id.clone()
        }
    ));
    assert!(super::session::allowed_update_only(
        &sandbox_protocol::ServerControlMessage::HeartbeatPong {
            id: "hb".into(),
            received_at: "2026-12-04T00:00:00Z".into(),
        }
    ));
    let full = sandbox_protocol::parse_server_control(include_str!(
        "../../../../../crates/sandbox-protocol/fixtures/control_hello_ok_server.json"
    ))
    .unwrap();
    assert!(!super::session::allowed_update_only(&full));
    r.agent.mode(false).unwrap();
    assert!(!r.agent.store.read().unwrap().update_only);
}

#[test]
fn old_process_never_confirms_the_binary_it_just_swapped() {
    let r = Rig::new();
    r.run();
    let now = std::time::Instant::now();
    let mut health = super::agent::Health::at(now);
    health
        .tick_at(&r.agent, now + std::time::Duration::from_secs(31))
        .unwrap();
    assert_eq!(
        r.agent.store.read().unwrap().active.unwrap().phase,
        super::state::Phase::Swapped
    );
    // A newly started build still needs a healthy hello/reconcile and 30 seconds.
    r.agent.confirmation_eligible.store(true, Ordering::Release);
    let mut health = super::agent::Health::at(now);
    health
        .tick_at(&r.agent, now + std::time::Duration::from_secs(29))
        .unwrap();
    assert_eq!(
        r.agent.store.read().unwrap().active.unwrap().phase,
        super::state::Phase::Swapped
    );
    health
        .tick_at(&r.agent, now + std::time::Duration::from_secs(30))
        .unwrap();
    wait_confirmed(&r);
}

#[test]
fn health_tick_only_signals_and_never_calls_scheduler_on_socket_thread() {
    let r = Rig::new();
    r.run();
    let lock = r.timer.spec.lock().unwrap(); // scheduler.disarm blocks the worker here
    r.agent.confirmation_eligible.store(true, Ordering::Release);
    let (returned, receiver) = std::sync::mpsc::channel();
    let agent = r.agent.clone();
    let socket_thread = std::thread::spawn(move || {
        let now = std::time::Instant::now();
        let mut health = super::agent::Health::at(now);
        let result = health.tick_at(&agent, now + std::time::Duration::from_secs(30));
        returned.send(result).unwrap();
    });
    let result = receiver.recv_timeout(std::time::Duration::from_secs(1));
    // Release even on failure so a synchronous implementation fails cleanly.
    drop(lock);
    socket_thread.join().unwrap();
    result.expect("socket tick blocked on scheduler").unwrap();
    wait_confirmed(&r);
}
fn wait_confirmed(r: &Rig) {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let state = r.agent.store.read().unwrap();
        if state
            .active
            .as_ref()
            .is_some_and(|r| r.phase == super::state::Phase::Confirmed && !r.cleanup_pending)
        {
            break;
        }
        assert!(std::time::Instant::now() < until, "{state:?}");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[test]
fn update_only_socket_stays_live_for_heartbeat_then_closes_on_unrelated_frame() {
    use crate::sandbox_relay::{connect::ShutdownSignal, relay_stream::RelayStream};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;
    use tungstenite::{Message, stream::MaybeTlsStream};
    let r = Rig::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut socket = tungstenite::accept(stream).unwrap();
        let mut types = Vec::new();
        loop {
            let Message::Text(text) = socket.read().unwrap() else {
                continue;
            };
            let v: serde_json::Value = serde_json::from_str(&text).unwrap();
            let kind = v["type"].as_str().unwrap().to_owned();
            types.push(kind.clone());
            if kind == "heartbeat" {
                break;
            }
        }
        assert!(
            types
                .iter()
                .all(|t| t == "host.update.state" || t == "heartbeat")
        );
        socket
            .send(Message::Text(
                include_str!(
                    "../../../../../crates/sandbox-protocol/fixtures/control_hello_ok_server.json"
                )
                .into(),
            ))
            .unwrap();
        loop {
            if let Message::Close(Some(frame)) = socket.read().unwrap() {
                assert_eq!(u16::from(frame.code), 1002);
                assert_eq!(frame.reason, "unexpected frame in update-only mode");
                break;
            }
        }
        types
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
    let result = super::session::update_only(
        &mut socket,
        Some(&r.agent),
        &ShutdownSignal::default(),
        Duration::from_millis(30),
    );
    assert!(result.unwrap_err().to_string().contains("update-only"));
    assert!(r.agent.store.read().unwrap().update_only);
    assert!(server.join().unwrap().iter().any(|t| t == "heartbeat"));
}
