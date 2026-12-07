//! Fourth-review regressions use the daemon, config store and offer state machine.
use super::{
    agent::{Agent, Services},
    gate, install,
    state::Store,
    test_support::Rig,
};
use crate::sandbox_relay::{
    connect::{ConnectOptions, ShutdownSignal},
    journal::{HostJournal, TransportBindingV11},
};
use sandbox_protocol::{RemoteUpdates, UpdateMethod, UpdateReason};
use std::{
    path::Path,
    sync::{Arc, Barrier, atomic::Ordering, mpsc},
    time::Duration,
};

fn agent_with(r: &Rig, store: Store, under_service: bool) -> Arc<Agent> {
    Agent::new(
        gate::Gate {
            under_service,
            ..r.agent.gate.clone()
        },
        store,
        Services {
            downloader: r.fetch.clone(),
            guard: r.guard.clone(),
            scheduler: r.timer.clone(),
            clock: r.clock.clone(),
            drain: r.drain.clone(),
        },
        Arc::default(),
    )
}

#[test]
fn duplicate_production_startup_does_not_even_open_update_storage() {
    let r = Rig::new();
    r.run();
    let state = std::fs::read(r.agent.store.root.join("state.json")).unwrap();
    let live = r.live();
    let timer = r.timer.spec.lock().unwrap().clone().unwrap();
    let binding = TransportBindingV11 {
        server: "ws://127.0.0.1:1/ws/sandbox-host".into(),
        host_owner_id: String::new(),
        host_id: "host".into(),
    };
    // The real production connect path must fail at this journal lock before
    // Store::new (which would create this second update directory).
    let daemon_dir = r.dir.path().to_path_buf();
    let _owner = HostJournal::open(&daemon_dir, &binding).unwrap();
    let options = ConnectOptions {
        host_terminal: None,
        server_url: "ws://127.0.0.1:1".into(),
        host_token: "test-only-token".into(),
        host_id: "host".into(),
        label: "test".into(),
        runtime: sandbox_runtime::HostRuntimeKind::Fake,
        incus_project: None,
        state_dir: Some(daemon_dir.clone()),
        heartbeat: Duration::from_millis(50),
        sandbox_memory_mib: None,
        max_sandbox_cpu_count: None,
        sandbox_vcpu_budget: Some(4),
        max_concurrent_commands: 16,
        shutdown: ShutdownSignal::default(),
    };
    let error = crate::sandbox_relay::connect::run_connect_with(&options, |_| {
        panic!("duplicate startup must not initialize the runtime")
    })
    .unwrap_err();
    assert!(format!("{error:#}").contains("lock"));
    // A fresh journal directory also proves that rejected startup cannot even
    // construct the update store before ownership (independent of service mode).
    let empty = r.dir.path().join("second-daemon");
    let _second_owner = HostJournal::open(&empty, &binding).unwrap();
    let second = ConnectOptions {
        state_dir: Some(empty.clone()),
        ..options
    };
    assert!(
        crate::sandbox_relay::connect::run_connect_with(&second, |_| {
            panic!("duplicate startup must not initialize the runtime")
        })
        .is_err()
    );
    assert!(
        !empty.join("update").exists(),
        "recovery constructed before ownership"
    );
    assert_eq!(
        std::fs::read(r.agent.store.root.join("state.json")).unwrap(),
        state
    );
    assert_eq!(r.live(), live);
    assert_eq!(r.timer.arms.load(Ordering::SeqCst), 1);
    assert_eq!(
        r.timer.spec.lock().unwrap().as_ref().unwrap().deadline,
        timer.deadline
    );
}

#[test]
fn manual_start_never_consumes_a_trial_or_rearms_or_rolls_back() {
    let r = Rig::new();
    r.run();
    r.agent
        .store
        .change(|s| {
            s.active.as_mut().unwrap().unconfirmed_starts = 2;
            Ok(())
        })
        .unwrap();
    let agent = agent_with(&r, r.agent.store.clone(), false);
    let before = agent.store.read().unwrap();
    let live = r.live();
    let shutdown = ShutdownSignal::default();
    agent.initialize_start(&shutdown);
    assert_eq!(agent.store.read().unwrap(), before);
    assert_eq!(r.live(), live);
    assert_eq!(r.timer.arms.load(Ordering::SeqCst), 1);
    assert_eq!(r.timer.disarms.load(Ordering::SeqCst), 0);
    assert!(!shutdown.requested());
    assert!(!agent.confirmation_eligible.load(Ordering::Acquire));
}

fn opt_out(r: &Rig) {
    crate::state::AuthStore::at(r.dir.path().into(), r.agent.gate.config.clone(), None)
        .unwrap()
        .update_config(|c| {
            c.remote_updates = RemoteUpdates::Off;
            Ok(())
        })
        .unwrap();
}

#[test]
fn committed_opt_out_before_final_fresh_read_prevents_rename() {
    let r = Rig::new();
    let original = r.live();
    let root = r.dir.path().to_path_buf();
    let config = r.agent.gate.config.clone();
    *r.timer.hook.lock().unwrap() = Some(Box::new(move || {
        // Arming finished its state commit; the real setter wins the update lock
        // before the final check. Its atomic replacement must be opened afresh.
        crate::state::AuthStore::at(root.clone(), config.clone(), None)
            .unwrap()
            .update_config(|c| {
                c.remote_updates = RemoteUpdates::Off;
                Ok(())
            })
            .unwrap();
    }));
    assert_eq!(
        r.agent.run_offer(&r.offer).unwrap_err().0,
        UpdateReason::OptedOut
    );
    assert_eq!(r.live(), original);
    assert!(!r.drain.restarted.load(Ordering::SeqCst));
}

#[test]
fn setter_blocks_between_final_read_and_rename_then_no_swap_follows_success() {
    let r = Rig::new();
    let read = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let (read_worker, release_worker) = (read.clone(), release.clone());
    *r.agent.before_swap.lock().unwrap() = Some(Box::new(move || {
        read_worker.wait();
        release_worker.wait();
    }));
    let agent = r.agent.clone();
    let offer = r.offer.clone();
    let updater = std::thread::spawn(move || agent.run_offer(&offer));
    read.wait();
    let config = r.agent.gate.config.clone();
    let root = r.dir.path().to_path_buf();
    let (entered, entering) = mpsc::channel();
    let (done, completed) = mpsc::channel();
    let setter = std::thread::spawn(move || {
        entered.send(()).unwrap();
        crate::state::AuthStore::at(root, config, None)
            .unwrap()
            .update_config(|c| {
                c.remote_updates = RemoteUpdates::Off;
                Ok(())
            })
            .unwrap();
        done.send(()).unwrap();
    });
    entering.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(
        completed.recv_timeout(Duration::from_millis(100)).is_err(),
        "setter crossed update lock"
    );
    assert_eq!(
        crate::config::Config::read(&r.agent.gate.config)
            .unwrap()
            .remote_updates,
        RemoteUpdates::Allowed
    );
    release.wait();
    updater.join().unwrap().unwrap();
    completed.recv_timeout(Duration::from_secs(5)).unwrap();
    setter.join().unwrap();
    let installed = r.live();
    assert_eq!(
        crate::config::Config::read(&r.agent.gate.config)
            .unwrap()
            .remote_updates,
        RemoteUpdates::Off
    );
    let mut next_offer = r.offer.clone();
    next_offer.update_id = "BBBBBBBBBBBBBBBBBBBBBA".into();
    assert_eq!(
        r.agent.run_offer(&next_offer).unwrap_err().0,
        UpdateReason::OptedOut
    );
    assert_eq!(r.live(), installed);
}

#[test]
fn config_writers_never_take_auth_before_waiting_for_update_lock() {
    let r = Rig::new();
    let lock = r.agent.store.lock().unwrap();
    let root = r.dir.path().to_path_buf();
    let config = r.agent.gate.config.clone();
    let (started, waiting) = mpsc::channel();
    let writer = std::thread::spawn(move || {
        started.send(()).unwrap();
        crate::state::AuthStore::at(root, config, None)
            .unwrap()
            .update_config(|c| {
                c.update_release_base = Some("https://example.test/releases".into());
                Ok(())
            })
            .unwrap();
    });
    waiting.recv_timeout(Duration::from_secs(5)).unwrap();
    let auth = crate::state::open_named_lock_file(r.dir.path(), "auth.lock").unwrap();
    auth.try_lock()
        .expect("auth lock must remain free while update lock is held");
    drop(auth);
    drop(lock);
    writer.join().unwrap();
    opt_out(&r);
}

#[test]
fn unrepresentable_guard_action_is_durable_with_path_hash_and_account() {
    let r = Rig::new();
    *r.guard.0.lock().unwrap() = Some(0);
    let root = r.dir.path().join("state with 'quotes' $and; spaces");
    std::fs::create_dir_all(&root).unwrap();
    let live = root.join("wssp");
    std::fs::copy(&r.agent.gate.live, &live).unwrap();
    let agent = Agent::new(
        gate::Gate {
            live: live.clone(),
            ..r.agent.gate.clone()
        },
        Store::new(&root).unwrap(),
        Services {
            downloader: r.fetch.clone(),
            guard: r.guard.clone(),
            scheduler: r.timer.clone(),
            clock: r.clock.clone(),
            drain: r.drain.clone(),
        },
        Arc::default(),
    );
    agent.run_offer(&r.offer).unwrap();
    let saved = Store::new(&root).unwrap().read().unwrap();
    assert!(saved.pending_action.is_none());
    let action = saved.manual_guard_action.unwrap();
    assert_eq!(action.daemon_user, gate::username().unwrap());
    assert_eq!(
        action.sha256,
        install::sha256_file(Path::new(&action.binary)).unwrap()
    );
    assert!(Path::new(&action.binary).is_file());
    assert_eq!(std::fs::read(&live).unwrap(), b"previous executable bytes");
    let command = gate::guard_command(Path::new(&action.binary), "Host.User").unwrap();
    let parsed = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(format!("set -- {command}; printf '%s\\n' \"$2\" \"$7\""))
        .output()
        .unwrap();
    assert!(parsed.status.success());
    assert_eq!(
        String::from_utf8(parsed.stdout).unwrap(),
        format!("{}\nHost.User\n", action.binary)
    );
    *r.guard.0.lock().unwrap() = Some(1);
    agent.hello().unwrap();
    assert!(agent.store.read().unwrap().manual_guard_action.is_none());
    assert!(!Path::new(&action.binary).exists());
}

#[test]
fn reserved_names_are_unknown_at_the_production_gate_method_check() {
    let r = Rig::new();
    assert_eq!(
        gate::method(&r.agent.gate.live, true, None),
        UpdateMethod::SelfReplace
    );
    for name in [
        "wssp.new",
        "wssp.prev",
        "wssp.failed",
        ".wssp-update-any",
        ".wssp-recovery-any",
    ] {
        let path = r.dir.path().join(name);
        std::fs::write(&path, b"executable").unwrap();
        assert_eq!(
            gate::method(&path, true, Some(&path)),
            UpdateMethod::Unknown,
            "{name}"
        );
    }
}

#[test]
fn broken_update_lock_allows_config_reads_but_refuses_policy_changes() {
    use std::os::unix::fs::PermissionsExt;
    let r = Rig::new();
    std::fs::write(&r.agent.gate.config, "remote_updates = \"allowed\"\n").unwrap();
    let lock = r.agent.store.open_lock().unwrap();
    lock.set_permissions(std::fs::Permissions::from_mode(0o644))
        .unwrap();
    drop(lock);
    let auth = crate::state::AuthStore::at(r.dir.path().into(), r.agent.gate.config.clone(), None)
        .unwrap();
    assert_eq!(
        auth.snapshot().unwrap().0.remote_updates,
        RemoteUpdates::Allowed
    );
    assert!(
        auth.update_config(|c| {
            c.remote_updates = RemoteUpdates::Off;
            Ok(())
        })
        .is_err()
    );
    assert_eq!(
        crate::config::Config::read(&r.agent.gate.config)
            .unwrap()
            .remote_updates,
        RemoteUpdates::Allowed
    );
    drop(auth);
    let shutdown = ShutdownSignal::default();
    let agent = Agent::local(r.dir.path(), r.agent.gate.config.clone(), shutdown.clone()).unwrap();
    let hello = agent.hello().unwrap();
    assert_eq!(hello.remote, RemoteUpdates::Off);
    assert_eq!(hello.disabled, Some(true));
    assert!(hello.is_valid());
    assert!(!shutdown.requested());
}

#[test]
fn update_only_without_agent_stays_connected_and_refuses_offers_with_internal() {
    use crate::sandbox_relay::relay_stream::RelayStream;
    use sandbox_protocol::{
        DaemonControlMessage, HostUpdateOffer, SANDBOX_RELAY_PROTOCOL_VERSION,
        ServerControlMessage, UpdatePhase,
    };
    use std::{
        net::{TcpListener, TcpStream},
        time::Instant,
    };
    use tungstenite::{Message, stream::MaybeTlsStream};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let shutdown = ShutdownSignal::default();
    let server_shutdown = shutdown.clone();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut ws = tungstenite::accept(stream).unwrap();
        let welcome =
            sandbox_protocol::encode_server_control(&ServerControlMessage::HelloUpdateOnly {
                protocol_version: SANDBOX_RELAY_PROTOCOL_VERSION.into(),
                update_channel: sandbox_protocol::UPDATE_CHANNEL_VERSION,
                server_version: "1.2.0".into(),
                connection_epoch: 1,
            })
            .unwrap();
        ws.send(Message::Text(welcome.into())).unwrap();
        let offer = sandbox_protocol::encode_server_control(
            &ServerControlMessage::HostUpdateOffer(HostUpdateOffer {
                update_id: "AAAAAAAAAAAAAAAAAAAAAA".into(),
                version: "1.2.0".into(),
                sha256: "a".repeat(64),
                required_guard_version: 1,
                rollback_after_secs: 180,
            }),
        )
        .unwrap();
        ws.send(Message::Text(offer.into())).unwrap();

        let read_until = |ws: &mut tungstenite::WebSocket<TcpStream>, deadline: Instant| loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            ws.get_ref().set_read_timeout(Some(remaining)).unwrap();
            match ws.read() {
                Ok(frame) => return Some(frame),
                Err(tungstenite::Error::Io(e)) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(tungstenite::Error::Io(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    return None;
                }
                Err(error) => panic!("unexpected server read error: {error}"),
            }
        };

        let mut saw_disabled_state = false;
        let mut saw_refused = false;
        let mut saw_heartbeat = false;
        let exchange_deadline = Instant::now() + Duration::from_secs(5);
        while !(saw_disabled_state && saw_refused && saw_heartbeat) {
            let Some(frame) = read_until(&mut ws, exchange_deadline) else {
                break;
            };
            let Message::Text(text) = frame else {
                continue;
            };
            match sandbox_protocol::parse_update_only_daemon_control(&text).unwrap() {
                DaemonControlMessage::HostUpdateState { update } => {
                    assert_eq!(update.disabled, Some(true));
                    saw_disabled_state = true;
                }
                DaemonControlMessage::HostUpdateProgress(p) => {
                    assert_eq!(p.update_id, "AAAAAAAAAAAAAAAAAAAAAA");
                    assert_eq!(p.phase, UpdatePhase::Refused);
                    assert_eq!(p.reason, Some(UpdateReason::Internal));
                    saw_refused = true;
                }
                DaemonControlMessage::Heartbeat { id, .. } => {
                    saw_heartbeat = true;
                    let pong = sandbox_protocol::encode_server_control(
                        &ServerControlMessage::HeartbeatPong {
                            id,
                            received_at: "2026-12-05T00:00:00Z".into(),
                        },
                    )
                    .unwrap();
                    ws.send(Message::Text(pong.into())).unwrap();
                }
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        assert!(saw_disabled_state && saw_refused && saw_heartbeat);

        // Keep the server socket open until the client observes shutdown and
        // sends its WebSocket close frame; dropping `ws` early closes the TCP
        // stream without a closing handshake while the client may still be in
        // `socket.read()`.
        server_shutdown.request();
        let mut saw_close = false;
        let close_deadline = Instant::now() + Duration::from_secs(5);
        while let Some(frame) = read_until(&mut ws, close_deadline) {
            match frame {
                Message::Close(_) => {
                    saw_close = true;
                    break;
                }
                Message::Text(text) => {
                    let frame = sandbox_protocol::parse_update_only_daemon_control(&text).unwrap();
                    assert!(
                        matches!(frame, DaemonControlMessage::Heartbeat { .. }),
                        "unexpected frame during shutdown: {frame:?}"
                    );
                }
                other => panic!("unexpected frame during shutdown: {other:?}"),
            }
        }
        assert!(saw_close, "client did not send WebSocket close on shutdown");
    });

    let stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let (mut socket, _) = tungstenite::client(
        format!("ws://{address}/"),
        MaybeTlsStream::Plain(RelayStream::from(stream)),
    )
    .unwrap();
    let MaybeTlsStream::Plain(client_stream) = socket.get_ref() else {
        unreachable!("plain test socket");
    };
    client_stream
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let mut disconnected = false;
    let welcome = super::session::await_welcome(
        &mut socket,
        None,
        &shutdown,
        Duration::from_millis(25),
        |_, _| Ok(false),
        || disconnected = true,
    )
    .unwrap();
    assert!(welcome.is_none());
    assert!(disconnected);
    server.join().unwrap();
}

#[test]
fn disarm_treats_missing_or_unloaded_unit_as_already_disarmed() {
    use crate::commands::guard::tools::ToolOutput;

    let out = |success, stderr: &str| ToolOutput {
        success,
        code: Some(if success { 0 } else { 1 }),
        stdout: Vec::new(),
        stderr: stderr.as_bytes().to_vec(),
    };
    for msg in [
        "Failed to disable unit: Unit file wssp-update-deadman.timer does not exist.\n",
        "Unit wssp-update-deadman.timer does not exist, proceeding anyway.\n",
        "Failed to stop wssp-update-deadman.timer: Unit wssp-update-deadman.timer not loaded.\n",
        "Unit wssp-update-deadman.timer could not be found.\n",
    ] {
        super::deadman::check_disarm_output(&out(false, msg))
            .unwrap_or_else(|e| panic!("expected idempotent ok for {msg:?}: {e:#}"));
    }
    super::deadman::check_disarm_output(&out(true, "")).unwrap();
    for msg in [
        "Failed to connect to bus: No such file or directory\n",
        "Failed to connect to user scope bus via local transport: $DBUS_SESSION_BUS_ADDRESS and $XDG_RUNTIME_DIR not defined\n",
        "Failed to disable unit: Access denied\n",
    ] {
        assert!(
            super::deadman::check_disarm_output(&out(false, msg)).is_err(),
            "expected error for {msg:?}"
        );
    }
}

#[test]
fn copy_atomic_writes_executable_without_leaving_temp_files() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("verified");
    let dst = dir.path().join("wssp-1.1.0");
    std::fs::write(&src, b"#!/bin/sh\necho ok\n").unwrap();
    super::install::copy_atomic(&src, &dst).unwrap();
    assert_eq!(std::fs::read(&dst).unwrap(), b"#!/bin/sh\necho ok\n");
    assert_eq!(
        std::fs::metadata(&dst).unwrap().permissions().mode() & 0o777,
        0o755
    );
    let entries: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(!entries.iter().any(|name| name.contains(".tmp.")));
    let missing = dir.path().join("does-not-exist");
    let failed_dst = dir.path().join("wssp-1.2.0");
    assert!(super::install::copy_atomic(&missing, &failed_dst).is_err());
    assert!(!failed_dst.exists());
    let after: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(!after.iter().any(|name| name.contains(".tmp.")));
}
