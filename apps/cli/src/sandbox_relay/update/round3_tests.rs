//! Third-review regressions run offers and relay dispatch through production entry points.
use super::{install::*, test_support::Rig};
use crate::sandbox_relay::{
    connect::{ConnectOptions, ShutdownSignal},
    journal::TransportBindingV11,
    relay_stream::RelayStream,
    test_support,
};
use sandbox_protocol::*;
use std::{
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    time::{Duration, Instant},
};
use tungstenite::{Message, WebSocket};

#[test]
fn reserved_live_names_are_refused_before_any_download_or_cleanup() {
    for name in [
        "wssp.new",
        "wssp.prev",
        "wssp.failed",
        ".wssp-update-AAAAAAAAAAAAAAAAAAAAAA",
        ".wssp-recovery-AAAAAAAAAAAAAAAAAAAAAA",
        ".wssp-update-BBBBBBBBBBBBBBBBBBBBBg",
        ".wssp-recovery-BBBBBBBBBBBBBBBBBBBBBg",
    ] {
        let r = Rig::with_live_name(name);
        let original = r.live();
        r.agent.offer(r.offer.clone()).unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        let report = loop {
            if let Some(report) = r.agent.drain_frames().into_iter().find_map(|f| match f {
                DaemonControlMessage::HostUpdateProgress(p) if p.phase.terminal() => Some(p),
                _ => None,
            }) {
                break report;
            }
            assert!(Instant::now() < until, "no refusal for {name}");
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(report.phase, UpdatePhase::Refused, "{name}");
        assert_eq!(report.reason, Some(UpdateReason::UnsupportedMethod));
        assert!(
            report
                .detail
                .unwrap()
                .contains("reserved update working filename")
        );
        assert_eq!(r.live(), original, "{name}");
        assert!(r.fetch.urls.lock().unwrap().is_empty());
        assert!(r.agent.store.read().unwrap().active.is_none());
        assert_eq!(r.timer.arms.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}

#[test]
fn sweep_rejects_live_path_before_removing_any_working_file() {
    let r = Rig::new();
    let mut layout = Layout::beside(&r.agent.gate.live, &r.offer.update_id).unwrap();
    std::fs::write(&layout.new, b"staged").unwrap();
    layout.failed = layout.live.clone();
    assert!(sweep(&layout, true).is_err());
    assert_eq!(std::fs::read(&layout.new).unwrap(), b"staged");
    assert_eq!(r.live(), b"previous executable bytes");
}

struct RelayHandshake;
impl tungstenite::handshake::server::Callback for RelayHandshake {
    fn on_request(
        self,
        _: &tungstenite::handshake::server::Request,
        mut response: tungstenite::handshake::server::Response,
    ) -> Result<
        tungstenite::handshake::server::Response,
        tungstenite::handshake::server::ErrorResponse,
    > {
        response.headers_mut().insert(
            "Sec-WebSocket-Protocol",
            SANDBOX_RELAY_SUBPROTOCOL.parse().unwrap(),
        );
        Ok(response)
    }
}

struct Daemon {
    dir: tempfile::TempDir,
    wire: WebSocket<RelayStream>,
    shutdown: ShutdownSignal,
    worker: Option<std::thread::JoinHandle<anyhow::Result<()>>>,
    binding: TransportBindingV11,
    frames: Vec<DaemonControlMessage>,
}
impl Daemon {
    fn start(problem: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = super::state::Store::new(dir.path()).unwrap();
        let state = store.root.join("state.json");
        match problem {
            "directory" => {
                std::fs::remove_dir(&store.root).unwrap();
                std::fs::write(&store.root, b"update storage is not a directory").unwrap();
            }
            "corrupt" => {
                std::fs::write(&state, b"{broken JSON").unwrap();
                std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            "mode" => {
                super::state::atomic_json(&state, &super::state::State::default()).unwrap();
                std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            "lock" => {
                std::fs::write(store.root.join("lock"), b"").unwrap();
                std::fs::set_permissions(
                    store.root.join("lock"),
                    std::fs::Permissions::from_mode(0o644),
                )
                .unwrap();
            }
            "record" => {
                super::state::atomic_json(&state, &serde_json::json!({"active":{"updateId":"invalid","live":"relative","fromSha256":"bad","toSha256":"bad"}})).unwrap();
            }
            _ => {}
        }
        let mut config = crate::config::Config::default();
        config.set_host_terminal(true).unwrap();
        config.set_host_terminal_totp(false).unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            toml::to_string(&config).unwrap(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let shutdown = ShutdownSignal::default();
        let options = ConnectOptions {
            host_terminal: None,
            server_url: format!("ws://{address}"),
            host_token: "test-only-token".into(),
            host_id: "host".into(),
            label: "test".into(),
            runtime: sandbox_runtime::HostRuntimeKind::Fake,
            incus_project: None,
            state_dir: Some(dir.path().into()),
            heartbeat: Duration::from_millis(50),
            sandbox_memory_mib: None,
            max_sandbox_cpu_count: None,
            sandbox_vcpu_budget: Some(4),
            max_concurrent_commands: 16,
            shutdown: shutdown.clone(),
        };
        let worker = std::thread::spawn(move || test_support::run_fixture_connect(&options));
        listener.set_nonblocking(true).unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        let tcp = loop {
            match listener.accept() {
                Ok((tcp, _)) => break tcp,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= until {
                        shutdown.request();
                        panic!("daemon did not connect: {problem}");
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("accept: {e}"),
            }
        };
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut wire = tungstenite::accept_hdr(RelayStream::from(tcp), RelayHandshake).unwrap();
        // Production construction reached hello without requesting shutdown.
        let hello = wire.read().unwrap();
        let hello: serde_json::Value = serde_json::from_str(hello.to_text().unwrap()).unwrap();
        assert_eq!(hello["type"], "hello");
        if matches!(
            problem,
            "corrupt" | "mode" | "lock" | "record" | "directory"
        ) {
            assert_eq!(hello["update"]["remote"], "off", "{problem}");
            assert_eq!(hello["update"]["disabled"], true, "{problem}");
            assert!(
                !hello["update"]["disabledReason"]
                    .as_str()
                    .unwrap()
                    .is_empty()
            );
        }
        assert!(
            !shutdown.requested(),
            "unreadable state must not exit: {problem}"
        );
        Self {
            dir,
            wire,
            shutdown,
            worker: Some(worker),
            binding: TransportBindingV11 {
                server: format!("ws://{address}/ws/sandbox-host"),
                host_owner_id: "owner-1".into(),
                host_id: "host".into(),
            },
            frames: Vec::new(),
        }
    }
    fn next(&mut self) -> DaemonControlMessage {
        loop {
            if let Message::Text(text) = self.wire.read().unwrap() {
                let frame = parse_daemon_control(&text).unwrap();
                self.frames.push(frame.clone());
                return frame;
            }
        }
    }
    fn register(&mut self) {
        test_support::send_sized_hello(&mut self.wire, &self.binding);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            assert!(Instant::now() < deadline, "registration did not complete");
            match self.next() {
                DaemonControlMessage::SandboxInventory { page, entries, .. } => {
                    let results: Vec<_> = entries
                        .iter()
                        .map(
                            |e| serde_json::json!({"sandboxId":e.sandbox_id,"outcome":"converged"}),
                        )
                        .collect();
                    self.wire.send(Message::Text(serde_json::json!({"type":"inventory.ack","page":page,"entryResults":results}).to_string().into())).unwrap();
                }
                DaemonControlMessage::DispatchAuditRequest { page } => {
                    self.wire.send(Message::Text(serde_json::json!({"type":"dispatch.audit.page","page":page,"complete":true,"entries":[]}).to_string().into())).unwrap();
                }
                DaemonControlMessage::HostAgentPolicy(_) => break,
                _ => {}
            }
        }
    }
}
impl Drop for Daemon {
    fn drop(&mut self) {
        self.shutdown.request();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[test]
fn unreadable_startup_and_runtime_state_keep_relay_alive_and_refuse_via_supervisor_dispatch() {
    for problem in ["corrupt", "mode", "lock", "record", "runtime"] {
        let mut daemon = Daemon::start(problem);
        daemon.register();
        let state = daemon.dir.path().join("update/state.json");
        if problem == "runtime" {
            super::state::atomic_json(&state, &serde_json::json!({"active":"broken"})).unwrap();
        }
        let offer: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../../crates/sandbox-protocol/fixtures/control_host_update.json"
        ))
        .unwrap();
        daemon
            .wire
            .send(Message::Text(offer["offer"][0].to_string().into()))
            .unwrap();
        let mut refused = false;
        let mut heartbeat = false;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            assert!(
                Instant::now() < deadline,
                "missing disabled refusal/state for {problem}"
            );
            match daemon.next() {
                DaemonControlMessage::HostUpdateProgress(p) => {
                    assert_eq!(p.phase, UpdatePhase::Refused);
                    assert_eq!(p.reason, Some(UpdateReason::Internal));
                    let detail = p.detail.unwrap();
                    assert!(
                        detail.contains("updates are disabled"),
                        "{problem}: {detail}"
                    );
                    assert!(
                        detail.contains(if problem == "lock" {
                            "lock"
                        } else {
                            "state.json"
                        }),
                        "{problem}: {detail}"
                    );
                    assert!(
                        detail.contains(match problem {
                            "mode" | "lock" => "chmod 600",
                            "record" => "repair the record",
                            _ => "repair the JSON",
                        }),
                        "{problem}: {detail}"
                    );
                    refused = true;
                }
                DaemonControlMessage::Heartbeat { .. } => heartbeat = true,
                _ => {}
            }
            let off = daemon.frames.iter().filter(|f| matches!(f, DaemonControlMessage::HostUpdateState { update } if update.remote == RemoteUpdates::Off)).count();
            if refused && heartbeat && off > 0 {
                break;
            }
        }
        assert!(!daemon.shutdown.requested());
        // No destructive repair: the original broken file remains for the owner.
        if problem == "mode" {
            assert_eq!(
                std::fs::metadata(state).unwrap().permissions().mode() & 0o777,
                0o644
            );
        }
    }
}

#[test]
fn policy_push_before_welcome_is_applied_after_full_registration() {
    let mut daemon = Daemon::start("healthy");
    daemon.wire.send(Message::Text(serde_json::json!({"type":"host.terminal-policy.raise","connectionEpoch":1,"requestId":"early-policy"}).to_string().into())).unwrap();
    daemon.register();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        assert!(Instant::now() < deadline, "early policy was not applied");
        if let DaemonControlMessage::HostTerminalPolicy(policy) = daemon.next()
            && policy.require_host_terminal_totp
        {
            assert_eq!(policy.connection_epoch, 1);
            assert!(policy.sequence > 1);
            break;
        }
    }
    assert!(
        crate::config::Config::read(&daemon.dir.path().join("config.toml"))
            .unwrap()
            .host_terminal_require_totp
    );
    assert!(!daemon.shutdown.requested());
}

#[test]
fn update_directory_failure_is_advertised_in_production_hello() {
    let daemon = Daemon::start("directory");
    assert!(!daemon.shutdown.requested());
}
