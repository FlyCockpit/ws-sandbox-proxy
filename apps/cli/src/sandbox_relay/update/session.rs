//! The compatibility session has no route to admission, reconciliation, or dispatch.
use super::agent::{Agent, Health};
use crate::sandbox_relay::{connect::ShutdownSignal, relay_stream::RelaySocket};
use anyhow::Result;
use sandbox_protocol::{DaemonControlMessage, HelloUpdate, ServerControlMessage};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tungstenite::Message;

fn send(socket: &mut RelaySocket, frame: &DaemonControlMessage) -> Result<()> {
    socket.send(Message::Text(
        crate::sandbox_relay::plain_frame(frame)?.into(),
    ))?;
    Ok(())
}
fn local<T>(agent: &Agent, result: Result<T>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            agent.disable(&error);
            None
        }
    }
}
#[derive(Default)]
pub struct FullSession {
    hello: Option<HelloUpdate>,
    last_poll: Option<Instant>,
    health: Health,
    reports: Vec<sandbox_protocol::HostUpdateProgress>,
    healthy: bool,
}
impl FullSession {
    pub(crate) fn welcomed(&mut self, agent: &Agent, socket: &mut RelaySocket) -> Result<()> {
        if !agent.enabled() {
            return Ok(());
        }
        let Some((hello, reports)) = local(
            agent,
            (|| {
                agent.mode(false)?;
                Ok((agent.hello()?, agent.store.read()?.reports))
            })(),
        ) else {
            return Ok(());
        };
        self.hello = Some(hello);
        for report in &reports {
            send(
                socket,
                &DaemonControlMessage::HostUpdateProgress(report.clone()),
            )?;
        }
        self.reports = reports;
        Ok(())
    }
    pub(crate) fn registered(&mut self, agent: &Agent, socket: &mut RelaySocket) -> Result<()> {
        self.welcomed(agent, socket)?;
        self.healthy = true;
        self.health = Health::default();
        Ok(())
    }
    pub(crate) fn poll(&mut self, agent: &Arc<Agent>, socket: &mut RelaySocket) -> Result<()> {
        // Worker progress goes through the same socket writer as ordinary relay frames.
        for frame in agent.drain_frames() {
            send(socket, &frame)?;
        }
        if !agent.enabled() {
            agent.disable(&anyhow::anyhow!("update state is unavailable"));
            let update = agent.disabled_hello();
            if self.hello.as_ref() != Some(&update) {
                send(
                    socket,
                    &DaemonControlMessage::HostUpdateState {
                        update: update.clone(),
                    },
                )?;
                self.hello = Some(update);
            }
            return Ok(());
        }
        if self
            .last_poll
            .is_none_or(|i| i.elapsed() >= Duration::from_secs(3))
        {
            self.last_poll = Some(Instant::now());
            if self.healthy
                && let Err(e) = self.health.tick(agent)
            {
                tracing::warn!("host update confirmation: {e:#}");
            }
            let Some((next, reports)) = local(
                agent,
                (|| Ok((agent.hello()?, agent.store.read()?.reports)))(),
            ) else {
                return Ok(());
            };
            if self.hello.as_ref() != Some(&next) {
                send(
                    socket,
                    &DaemonControlMessage::HostUpdateState {
                        update: next.clone(),
                    },
                )?;
                self.hello = Some(next);
            }
            // Confirmation and rollback may be produced outside the worker mailbox.
            for report in reports.iter().filter(|r| !self.reports.contains(r)) {
                send(
                    socket,
                    &DaemonControlMessage::HostUpdateProgress(report.clone()),
                )?;
            }
            self.reports = reports;
        }
        Ok(())
    }
}
pub fn allowed_update_only(frame: &ServerControlMessage) -> bool {
    matches!(
        frame,
        ServerControlMessage::HostUpdateOffer(_)
            | ServerControlMessage::HostUpdateAck { .. }
            | ServerControlMessage::HeartbeatPong { .. }
    )
}
#[derive(Debug)]
enum UpdateOnlyEnd {
    UnexpectedFrame,
    Cancelled,
    Silent,
}
impl std::fmt::Display for UpdateOnlyEnd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::UnexpectedFrame => "unexpected frame in update-only mode",
            Self::Cancelled => "update drain cancelled",
            Self::Silent => "update-only server is silent",
        })
    }
}
impl std::error::Error for UpdateOnlyEnd {}
pub(crate) fn update_only(
    socket: &mut RelaySocket,
    agent: Option<&Arc<Agent>>,
    shutdown: &ShutdownSignal,
    heartbeat: Duration,
) -> Result<()> {
    let result = run_update_only(socket, agent, shutdown, heartbeat);
    if let Err(error) = &result {
        let end = error.downcast_ref::<UpdateOnlyEnd>();
        let protocol = matches!(end, Some(UpdateOnlyEnd::UnexpectedFrame))
            || error.downcast_ref::<serde_json::Error>().is_some();
        let _ = socket.close(Some(tungstenite::protocol::CloseFrame {
            code: if protocol {
                tungstenite::protocol::frame::coding::CloseCode::Protocol
            } else {
                tungstenite::protocol::frame::coding::CloseCode::Away
            },
            reason: if protocol {
                "unexpected frame in update-only mode"
            } else {
                match end {
                    Some(UpdateOnlyEnd::Cancelled) => "update drain cancelled",
                    Some(UpdateOnlyEnd::Silent) => "update-only server is silent",
                    _ => "update-only transport ended",
                }
            }
            .into(),
        }));
    }
    result
}
fn run_update_only(
    socket: &mut RelaySocket,
    agent: Option<&Arc<Agent>>,
    shutdown: &ShutdownSignal,
    heartbeat: Duration,
) -> Result<()> {
    let mut session = FullSession {
        healthy: true,
        ..Default::default()
    };
    if let Some(agent) = agent {
        if let Err(error) = agent.mode(true) {
            agent.disable(&error);
        }
        if agent.enabled() {
            match agent.hello() {
                Ok(hello) => session.hello = Some(hello),
                Err(error) => agent.disable(&error),
            }
            match agent.reports() {
                Ok(frames) => {
                    for frame in frames {
                        send(socket, &frame)?;
                    }
                }
                Err(error) => agent.disable(&error),
            }
            if agent.enabled()
                && let Some(update) = &session.hello
            {
                send(
                    socket,
                    &DaemonControlMessage::HostUpdateState {
                        update: update.clone(),
                    },
                )?;
            }
        }
    } else {
        send(
            socket,
            &DaemonControlMessage::HostUpdateState {
                update: super::gate::disabled_hello(),
            },
        )?;
    }
    let mut last_heartbeat = Instant::now();
    let mut last_server = Instant::now();
    loop {
        if let Some(agent) = agent {
            session.poll(agent, socket)?;
        }
        if shutdown.quiesce().take_update_cancelled() {
            return Err(crate::sandbox_relay::connect::close_during_read(
                None,
                Some("update drain cancelled"),
            )
            .context(UpdateOnlyEnd::Cancelled));
        }
        if shutdown.requested() {
            let _ = socket.close(None);
            return Ok(());
        }
        if last_heartbeat.elapsed() >= heartbeat {
            send(
                socket,
                &DaemonControlMessage::Heartbeat {
                    id: "update-heartbeat".into(),
                    sent_at: None,
                    policy_reconciler: None,
                },
            )?;
            last_heartbeat = Instant::now();
        }
        if last_server.elapsed() >= heartbeat.saturating_mul(4) + Duration::from_secs(10) {
            return Err(UpdateOnlyEnd::Silent.into());
        }
        match socket.read() {
            Ok(Message::Text(text)) => {
                last_server = Instant::now();
                let frame = sandbox_protocol::parse_server_control(&text)?;
                if !allowed_update_only(&frame) {
                    return Err(UpdateOnlyEnd::UnexpectedFrame.into());
                }
                match frame {
                    ServerControlMessage::HostUpdateOffer(offer) => {
                        if let Some(agent) = agent {
                            if let Err(error) = agent.offer(offer) {
                                agent.disable(&error);
                            }
                        } else {
                            send(
                                socket,
                                &DaemonControlMessage::HostUpdateProgress(
                                    sandbox_protocol::HostUpdateProgress {
                                        update_id: offer.update_id,
                                        phase: sandbox_protocol::UpdatePhase::Refused,
                                        reason: Some(sandbox_protocol::UpdateReason::Internal),
                                        detail: Some("update state is unavailable".into()),
                                    },
                                ),
                            )?;
                        }
                    }
                    ServerControlMessage::HostUpdateAck { update_id } => {
                        if let Some(agent) = agent
                            && agent.enabled()
                            && let Err(error) = agent.ack(&update_id)
                        {
                            agent.disable(&error);
                        }
                    }
                    ServerControlMessage::HeartbeatPong { .. } => {}
                    _ => return Err(UpdateOnlyEnd::UnexpectedFrame.into()),
                }
            }
            Ok(Message::Ping(p)) => {
                last_server = Instant::now();
                socket.send(Message::Pong(p))?;
            }
            Ok(Message::Pong(_)) => {
                last_server = Instant::now();
            }
            Ok(Message::Close(frame)) => {
                return Err(crate::sandbox_relay::connect::close_during_read(
                    frame.as_ref().map(|f| u16::from(f.code)),
                    frame.as_ref().map(|f| f.reason.as_ref()),
                ));
            }
            Ok(_) => return Err(UpdateOnlyEnd::UnexpectedFrame.into()),
            Err(tungstenite::Error::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e.into()),
        }
    }
}

/// Read the welcome before constructing any ordinary session services. A
/// compatibility session returns here only for local shutdown; closes retain
/// the full session's typed reconnect/revocation classification.
pub(crate) fn await_welcome(
    socket: &mut RelaySocket,
    agent: Option<&Arc<Agent>>,
    shutdown: &ShutdownSignal,
    heartbeat: Duration,
    mut pre_welcome: impl FnMut(&str, &mut RelaySocket) -> Result<bool>,
    mut disconnect: impl FnMut(),
) -> Result<Option<std::collections::VecDeque<Message>>> {
    let mut pending = std::collections::VecDeque::new();
    let deadline = Instant::now() + heartbeat.saturating_mul(4) + Duration::from_secs(10);
    loop {
        if shutdown.requested() {
            return Ok(None);
        }
        anyhow::ensure!(Instant::now() < deadline, "server did not welcome relay");
        match socket.read() {
            Ok(Message::Text(text)) => {
                if pre_welcome(&text, socket)? {
                    continue;
                }
                match sandbox_protocol::parse_server_control(&text)? {
                    ServerControlMessage::HelloOk {
                        protocol_version,
                        capabilities,
                        supported_protocol_versions,
                        ..
                    } => {
                        crate::sandbox_relay::connect::validate_full_hello(
                            &protocol_version,
                            &capabilities,
                            &supported_protocol_versions,
                        )?;
                        pending.push_front(Message::Text(text));
                        return Ok(Some(pending));
                    }
                    ServerControlMessage::HelloUpdateOnly {
                        protocol_version, ..
                    } => {
                        anyhow::ensure!(
                            protocol_version == sandbox_protocol::SANDBOX_RELAY_PROTOCOL_VERSION,
                            "invalid update-only hello"
                        );
                        disconnect();
                        update_only(socket, agent, shutdown, heartbeat)?;
                        return Ok(None);
                    }
                    ServerControlMessage::ProtocolError {
                        failure, message, ..
                    } => {
                        return Err(crate::sandbox_relay::connect::protocol_error_end(
                            false, failure, &message,
                        ));
                    }
                    ServerControlMessage::HostTerminalPolicyRaise { .. }
                    | ServerControlMessage::HostPolicyLower(_) => {
                        // Registration may push these before the welcome reaches
                        // the socket. Apply them through the normal epoch-checked
                        // dispatch path after FULL hello/reconciliation.
                        anyhow::ensure!(
                            pending.len() < 128,
                            "too many policy frames before hello.ok"
                        );
                        pending.push_back(Message::Text(text));
                    }
                    _ => anyhow::bail!("unexpected frame before hello.ok"),
                }
            }
            Ok(Message::Close(frame)) => {
                return Err(crate::sandbox_relay::connect::close_during_read(
                    frame.as_ref().map(|f| u16::from(f.code)),
                    frame.as_ref().map(|f| f.reason.as_ref()),
                ));
            }
            Ok(Message::Ping(p)) => socket.send(Message::Pong(p))?,
            Ok(Message::Pong(_)) => {}
            Ok(_) => anyhow::bail!("unexpected binary frame before hello.ok"),
            Err(tungstenite::Error::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

pub(crate) struct PressureWorker {
    stop: std::sync::mpsc::Sender<()>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl PressureWorker {
    pub(crate) fn start(offload: crate::sandbox_relay::offload::OffloadService) -> Result<Self> {
        let (stop, receiver) = std::sync::mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("wssp-offload-pressure".into())
            .spawn(move || {
                while receiver.recv_timeout(Duration::from_secs(300))
                    == Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                {
                    offload.pressure_evict();
                }
            })?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}
impl Drop for PressureWorker {
    fn drop(&mut self) {
        let _ = self.stop.send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
