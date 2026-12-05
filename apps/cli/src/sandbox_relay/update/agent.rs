use super::{
    deadman::{self, Clock, Scheduler},
    gate::{self, Gate, GuardVersionProbe},
    install::{self, Downloader, Layout},
    state::{Phase, Record, Store},
};
use crate::sandbox_relay::connect::ShutdownSignal;
use anyhow::{Context, Result};
use sandbox_protocol::{
    DaemonControlMessage, HelloUpdate, HostUpdateOffer, HostUpdateProgress, PendingAction,
    PendingActionKind, UpdatePhase, UpdateReason,
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::time::{Duration, Instant};

pub trait Drain: Send + Sync {
    fn wait(&self) -> Result<()>;
    fn restart(&self);
    fn release(&self);
    fn cancel(&self);
    fn cancelled(&self) -> bool;
}
pub struct RelayDrain {
    pub shutdown: ShutdownSignal,
    pub update_only: Arc<AtomicBool>,
}
impl Drain for RelayDrain {
    fn wait(&self) -> Result<()> {
        anyhow::ensure!(
            self.shutdown.quiesce().hold_update(),
            "host is already quiescing"
        );
        // Update-only sessions already prohibit dispatch; acknowledge the local drain
        // without emitting a full-protocol host.quiesce frame.
        if self.update_only.load(Ordering::Acquire) {
            self.shutdown.quiesce().acknowledge();
        }
        while !self.shutdown.quiesce().update_ready() {
            anyhow::ensure!(
                !self.shutdown.requested(),
                "host shutdown interrupted update"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }
    fn restart(&self) {
        self.shutdown.request();
    }
    fn release(&self) {
        self.shutdown.quiesce().release_update();
    }
    fn cancel(&self) {
        self.shutdown.quiesce().cancel_update();
    }
    fn cancelled(&self) -> bool {
        self.shutdown.requested()
    }
}
/// Effect boundaries injected together; production and tests share the same state machine.
pub struct Services {
    pub downloader: Arc<dyn Downloader>,
    pub guard: Arc<dyn GuardVersionProbe>,
    pub scheduler: Arc<dyn Scheduler>,
    pub clock: Arc<dyn Clock>,
    pub drain: Arc<dyn Drain>,
}
pub struct Agent {
    pub gate: Gate,
    pub store: Store,
    pub downloader: Arc<dyn Downloader>,
    pub guard: Arc<dyn GuardVersionProbe>,
    pub scheduler: Arc<dyn Scheduler>,
    pub clock: Arc<dyn Clock>,
    pub drain: Arc<dyn Drain>,
    #[cfg(test)]
    pub(super) before_swap: Mutex<super::test_support::Hook>,
    busy: AtomicBool,
    disabled: AtomicBool,
    disabled_detail: Mutex<Option<String>>,
    confirm_tx: mpsc::SyncSender<()>,
    pub(super) confirmation_eligible: AtomicBool,
    tx: mpsc::SyncSender<DaemonControlMessage>,
    rx: Mutex<mpsc::Receiver<DaemonControlMessage>>,
    pub update_only: Arc<AtomicBool>,
}
impl Agent {
    pub fn local(
        state_dir: &std::path::Path,
        config: std::path::PathBuf,
        shutdown: ShutdownSignal,
    ) -> Result<Arc<Self>> {
        let store = Store::new(state_dir)?;
        let gate = Gate::local(config)?;
        let update_only = Arc::new(AtomicBool::new(false));
        let agent = Self::new(
            gate,
            store,
            Services {
                downloader: Arc::new(install::HttpDownloader),
                guard: Arc::new(gate::InstalledGuard),
                scheduler: Arc::new(deadman::Systemd),
                clock: Arc::new(deadman::WallClock),
                drain: Arc::new(RelayDrain {
                    shutdown: shutdown.clone(),
                    update_only: update_only.clone(),
                }),
            },
            update_only,
        );
        agent.initialize_start(&shutdown);
        Ok(agent)
    }
    // Keep the agent available for refusals even when startup state is unreadable.
    pub(super) fn initialize_start(&self, shutdown: &ShutdownSignal) {
        // A manual run must never consume a service trial or alter its recovery.
        // Still diagnose unusable state so hello advertises the disabled agent.
        if !self.gate.under_service {
            if let Err(error) = self.store.read() {
                self.disable(&error);
            }
            return;
        }
        let before = self
            .store
            .read()
            .ok()
            .and_then(|s| s.active)
            .filter(|r| {
                r.live == self.gate.live
                    && matches!(
                        r.phase,
                        Phase::Armed | Phase::Swapped | Phase::RollingBack | Phase::Unknown
                    )
            })
            .and_then(|r| install::sha256_file(&r.live).ok().map(|hash| (r, hash)));
        let started = deadman::on_start(
            &self.store,
            &self.gate.live,
            self.clock.as_ref(),
            self.scheduler.as_ref(),
            &deadman::Systemd,
        );
        match started {
            Ok(true) => shutdown.request(),
            Ok(false) => {}
            Err(error) => {
                // An unreadable record is not evidence that this process is a
                // trial build. Only readable, unconfirmed live bytes justify exit.
                let restored_or_trial = before.as_ref().is_some_and(|(r, hash)| {
                    hash == &r.to_sha256
                        || (hash != &r.from_sha256
                            && install::sha256_file(&r.live).is_ok_and(|now| now == r.from_sha256))
                });
                if restored_or_trial
                    || self
                        .store
                        .read()
                        .ok()
                        .and_then(|s| s.active)
                        .is_some_and(|r| {
                            r.live == self.gate.live
                                && matches!(
                                    r.phase,
                                    Phase::Armed
                                        | Phase::Swapped
                                        | Phase::RollingBack
                                        | Phase::Unknown
                                )
                                && install::sha256_file(&r.live)
                                    .is_ok_and(|hash| hash == r.to_sha256)
                        })
                {
                    shutdown.request();
                }
                self.disable(&error);
            }
        }
        if !self.enabled() {
            return;
        }
        match self.store.read() {
            Ok(state) => self.confirmation_eligible.store(
                state.active.is_some_and(|r| {
                    r.phase == Phase::Swapped
                        && r.unconfirmed_starts > 0
                        && r.live == self.gate.live
                }),
                Ordering::Release,
            ),
            Err(error) => self.disable(&error),
        }
    }
    pub fn new(
        gate: Gate,
        store: Store,
        services: Services,
        update_only: Arc<AtomicBool>,
    ) -> Arc<Self> {
        let (tx, rx) = mpsc::sync_channel(64);
        let (confirm_tx, confirm_rx) = mpsc::sync_channel(1);
        let agent = Arc::new(Self {
            gate,
            store,
            downloader: services.downloader,
            guard: services.guard,
            scheduler: services.scheduler,
            clock: services.clock,
            drain: services.drain,
            #[cfg(test)]
            before_swap: Mutex::new(None),
            busy: AtomicBool::new(false),
            disabled: AtomicBool::new(false),
            disabled_detail: Mutex::new(None),
            confirm_tx,
            confirmation_eligible: AtomicBool::new(false),
            tx,
            rx: Mutex::new(rx),
            update_only,
        });
        let weak = Arc::downgrade(&agent);
        if let Err(error) = std::thread::Builder::new()
            .name("wssp-update-confirm".into())
            .spawn(move || {
                while confirm_rx.recv().is_ok() {
                    let Some(agent) = weak.upgrade() else {
                        break;
                    };
                    if let Err(error) = deadman::confirm(
                        &agent.store,
                        agent.scheduler.as_ref(),
                        agent.clock.as_ref(),
                    ) {
                        tracing::warn!("host update confirmation: {error:#}");
                    }
                }
            })
        {
            agent.disable(&error.into());
        }
        agent
    }
    pub fn enabled(&self) -> bool {
        !self.disabled.load(Ordering::Acquire) && !self.store.write_failed()
    }
    pub fn disable(&self, error: &anyhow::Error) {
        if !self.disabled.swap(true, Ordering::AcqRel) {
            *self
                .disabled_detail
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(format!("{error:#}"));
            tracing::warn!("host updates disabled; daemon continues: {error:#}");
        }
    }
    pub fn disabled_hello(&self) -> HelloUpdate {
        HelloUpdate {
            channel: sandbox_protocol::UPDATE_CHANNEL_VERSION,
            remote: sandbox_protocol::RemoteUpdates::Off,
            method: self.gate.method,
            under_service: self.gate.under_service,
            target: self.gate.target.clone(),
            guard_version: None,
            pending_action: None,
            disabled: Some(true),
            disabled_reason: Some(
                "update state is unavailable; see the host log: wssp host update status".into(),
            ),
        }
    }
    pub fn hello(&self) -> Result<HelloUpdate> {
        if !self.enabled() {
            return Ok(self.disabled_hello());
        }
        self.gate.hello(&self.store, self.guard.as_ref())
    }
    pub fn mode(&self, update_only: bool) -> Result<()> {
        self.update_only.store(update_only, Ordering::Release);
        self.store.change(|s| {
            s.update_only = update_only;
            Ok(())
        })
    }
    pub fn ack(&self, id: &str) -> Result<()> {
        self.store.change(|s| {
            s.reports.retain(|p| p.update_id != id);
            if let Some(r) = s.active.as_mut().filter(|r| r.update_id == id) {
                r.reported = true;
            }
            Ok(())
        })
    }
    pub fn reports(&self) -> Result<Vec<DaemonControlMessage>> {
        Ok(self
            .store
            .read()?
            .reports
            .into_iter()
            .map(DaemonControlMessage::HostUpdateProgress)
            .collect())
    }
    pub fn drain_frames(&self) -> Vec<DaemonControlMessage> {
        self.rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .try_iter()
            .collect()
    }
    fn progress(
        &self,
        id: &str,
        phase: UpdatePhase,
        reason: Option<UpdateReason>,
        detail: Option<String>,
    ) -> Result<()> {
        let mut report = HostUpdateProgress {
            update_id: id.into(),
            phase,
            reason,
            detail: detail.map(bounded_detail),
        };
        if phase.terminal() {
            let retained = self.store.change(|s| {
                s.report(report.clone())?;
                Ok(s.reports.iter().find(|p| p.update_id == id).cloned())
            })?;
            let Some(retained) = retained else {
                return Ok(());
            };
            report = retained;
        }
        let _ = self
            .tx
            .try_send(DaemonControlMessage::HostUpdateProgress(report));
        Ok(())
    }
    pub fn offer(self: &Arc<Self>, offer: HostUpdateOffer) -> Result<()> {
        anyhow::ensure!(offer.is_valid(), "invalid update offer");
        let id = offer.update_id.clone();
        if let Err(error) = self.spawn_offer(offer) {
            self.disable(&error);
            self.refuse_disabled(id);
        }
        Ok(())
    }
    fn refuse_disabled(&self, id: String) {
        // The store itself may be unavailable, but the current socket still
        // needs a refusal so the owner is not left waiting for a timeout.
        let _ = self.tx.try_send(DaemonControlMessage::HostUpdateProgress(
            HostUpdateProgress {
                update_id: id,
                phase: UpdatePhase::Refused,
                reason: Some(UpdateReason::Internal),
                detail: Some(bounded_detail(format!(
                    "updates are disabled on this host (see its log): {}",
                    self.disabled_detail
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .as_deref()
                        .unwrap_or("update state is unavailable")
                ))),
            },
        ));
    }
    pub(super) fn spawn_offer(
        self: &Arc<Self>,
        offer: HostUpdateOffer,
    ) -> Result<Option<std::thread::JoinHandle<()>>> {
        anyhow::ensure!(offer.is_valid(), "invalid update offer");
        if !self.enabled() {
            self.disable(&anyhow::anyhow!("update state is unavailable"));
            self.refuse_disabled(offer.update_id);
            return Ok(None);
        }
        let reports = self.store.read()?.reports;
        anyhow::ensure!(
            reports.len() < 128 || reports.iter().any(|r| r.update_id == offer.update_id),
            "update reports must be acknowledged before another offer"
        );
        if self.busy.swap(true, Ordering::AcqRel) {
            self.progress(
                &offer.update_id,
                UpdatePhase::Refused,
                Some(UpdateReason::InProgress),
                None,
            )?;
            return Ok(None);
        }
        let agent = self.clone();
        let id = offer.update_id.clone();
        match std::thread::Builder::new()
            .name("wssp-update".into())
            .spawn(move || {
                let result = agent.run_offer(&offer);
                if let Err((reason, detail)) = result
                    && !agent.store.read().map_or(true, |s| {
                        s.active.is_some_and(|r| {
                            r.update_id == offer.update_id
                                && matches!(
                                    r.phase,
                                    Phase::Armed
                                        | Phase::Swapped
                                        | Phase::RollingBack
                                        | Phase::Unknown
                                )
                        })
                    })
                    && let Err(e) = agent.progress(
                        &offer.update_id,
                        if agent.store.read().is_ok_and(|s| {
                            s.active.is_some_and(|r| {
                                r.update_id == offer.update_id && r.phase == Phase::Failed
                            })
                        }) {
                            UpdatePhase::Failed
                        } else {
                            UpdatePhase::Refused
                        },
                        Some(reason),
                        detail,
                    )
                {
                    tracing::error!("persisting host update refusal: {e:#}");
                }
                agent.busy.store(false, Ordering::Release);
            }) {
            Ok(worker) => Ok(Some(worker)),
            Err(e) => {
                self.busy.store(false, Ordering::Release);
                self.progress(
                    &id,
                    UpdatePhase::Failed,
                    Some(UpdateReason::Internal),
                    Some(e.to_string()),
                )?;
                Ok(None)
            }
        }
    }
    fn allowed(&self) -> Result<(), UpdateReason> {
        if self.drain.cancelled() {
            return Err(UpdateReason::Busy);
        }
        self.gate.allowed()
    }
    pub fn run_offer(&self, offer: &HostUpdateOffer) -> Result<(), (UpdateReason, Option<String>)> {
        // Refuse unsafe names before downloads, staging or any cleanup.
        Layout::beside(&self.gate.live, &offer.update_id).map_err(|error| {
            (
                UpdateReason::UnsupportedMethod,
                Some(bounded_detail(error.to_string())),
            )
        })?;
        let mut result = self.prepare_swap(offer);
        if result.is_err() {
            // An Armed intent may already own a completed rename whose state
            // commit failed. Never publish a refusal for installed new bytes.
            if let Ok(Some(record)) = self.store.read().map(|s| s.active)
                && record.update_id == offer.update_id
                && matches!(record.phase, Phase::Armed | Phase::Swapped)
                && install::sha256_file(&record.live).is_ok_and(|h| h == record.to_sha256)
            {
                self.drain.restart();
                result = Ok(());
            }
        }
        if result.is_err() {
            if let Ok(Some(record)) = self.store.read().map(|s| s.active)
                && record.update_id == offer.update_id
                && matches!(record.phase, Phase::Armed | Phase::Swapped)
                && !install::sha256_file(&record.live).is_ok_and(|h| h == record.from_sha256)
                && let Err(error) = deadman::recover_in_process(
                    &self.store,
                    &record.update_id,
                    self.clock.as_ref(),
                    self.scheduler.as_ref(),
                )
            {
                self.disable(&error);
            }
            // An opt-out or failed arming before rename leaves the live bytes alone.
            // Retire its intent so a later offer can proceed; never disarm a swapped build.
            let cleanup = self.store.change(|s| {
                let Some(r) = s.active.as_mut().filter(|r| r.update_id == offer.update_id) else {
                    return Ok(false);
                };
                if r.phase == Phase::Armed && install::sha256_file(&r.live)? == r.from_sha256 {
                    r.transition(Phase::Failed)?;
                    return Ok(true);
                }
                Ok(false)
            });
            if let Ok(true) = cleanup {
                let _ = self.scheduler.disarm();
                if let Ok(layout) = Layout::beside(&self.gate.live, &offer.update_id) {
                    let _ = install::sweep(&layout, true);
                }
            }
        }
        if result.is_err() {
            self.drain.cancel();
        }
        result.map_err(|reason| (reason, None))
    }
    fn prepare_swap(&self, offer: &HostUpdateOffer) -> Result<(), UpdateReason> {
        self.gate.check(&offer.version)?;
        let previous = self
            .store
            .read()
            .map_err(|_| UpdateReason::Internal)?
            .active;
        if previous.as_ref().is_some_and(|r| {
            matches!(
                r.phase,
                Phase::Armed | Phase::Swapped | Phase::RollingBack | Phase::Unknown
            ) || r.restart_pending
                || r.cleanup_pending
        }) {
            return Err(UpdateReason::InProgress);
        }
        let emit = |p| {
            if let Err(e) = self.progress(&offer.update_id, p, None, None) {
                tracing::warn!("host update progress: {e:#}");
            }
        };
        let verified =
            install::download_verified(self.downloader.as_ref(), &self.gate, offer, emit)?;
        self.allowed()?;
        if self
            .guard
            .version()
            .is_none_or(|v| v < offer.required_guard_version)
        {
            self.allowed()?;
            let preferred = self.store.root.join("guard");
            let fallback = self
                .gate
                .live
                .parent()
                .map(|dir| dir.join(".wssp-update-guard"));
            let dir = guard_directory(&preferred, fallback.as_deref(), &offer.version);
            super::state::private_dir(&dir).map_err(|_| UpdateReason::Internal)?;
            let path = dir.join(format!("wssp-{}", offer.version));
            if path.exists() {
                if install::sha256_file(&path).map_err(|_| UpdateReason::Internal)?
                    != install::sha256_file(&verified.binary).map_err(|_| UpdateReason::Internal)?
                {
                    return Err(UpdateReason::ChecksumMismatch);
                }
            } else {
                install::copy_atomic(&verified.binary, &path)
                    .map_err(|_| UpdateReason::Internal)?;
            }
            super::state::sync_dir(&dir).map_err(|_| UpdateReason::Internal)?;
            let user = gate::username().unwrap_or_default();
            let action = PendingAction {
                kind: PendingActionKind::GuardInstall,
                binary: path.to_string_lossy().into_owned(),
                daemon_user: user,
                version: offer.version.clone(),
                sha256: install::sha256_file(&path).map_err(|_| UpdateReason::Internal)?,
            };
            let (action, manual_action) = if action.is_valid() {
                (Some(action), None)
            } else {
                (None, Some(action))
            };
            self.store
                .change(|s| {
                    s.pending_action = action.clone();
                    s.manual_guard_action = manual_action.clone();
                    s.pending_guard_version = Some(offer.required_guard_version);
                    Ok(())
                })
                .map_err(|_| UpdateReason::Internal)?;
            // Retain even an unrepresentable action's verified binary for manual recovery.
            gate::sweep_guard(&self.store, Some(&path)).map_err(|_| UpdateReason::Internal)?;
            gate::sweep_guard_dir(&dir, Some(&path)).map_err(|_| UpdateReason::Internal)?;
            tracing::warn!(binary = %path.display(), "guard upgrade requires owner action; verified binary retained");
            self.progress(
                &offer.update_id,
                UpdatePhase::Refused,
                Some(UpdateReason::GuardUpgradeRequired),
                Some(match action {
                    Some(action) => gate::guard_command(&path, &action.daemon_user).map_err(|_| UpdateReason::Internal)?,
                    None => "guard upgrade requires manual action; retained path, SHA-256 and daemon account: wssp host update status".into(),
                }),
            )
            .map_err(|_| UpdateReason::Internal)?;
            return Ok(());
        }
        self.allowed()?;
        let layout = Layout::beside(&self.gate.live, &offer.update_id)
            .map_err(|_| UpdateReason::Internal)?;
        if let Some(r) = previous {
            install::sweep(
                &Layout::beside(&r.live, &r.update_id).map_err(|_| UpdateReason::Internal)?,
                true,
            )
            .map_err(|_| UpdateReason::Internal)?;
        }
        // No active recovery owns these names now. Clear an interrupted pre-arm staging.
        install::sweep(&layout, true).map_err(|_| UpdateReason::Internal)?;
        let result = (|| {
            let from =
                install::stage(&layout, &verified.binary).map_err(|_| UpdateReason::Internal)?;
            let to = install::sha256_file(&verified.binary).map_err(|_| UpdateReason::Internal)?;
            self.allowed()?;
            emit(UpdatePhase::Quiescing);
            self.finish_swap(offer, &layout, from, to, emit)
        })();
        if result.is_ok() {
            self.drain.release();
        }
        if result.is_err() {
            let recovery_owned = self.store.read().map_or(true, |s| {
                s.active.is_some_and(|r| {
                    r.update_id == offer.update_id
                        && matches!(
                            r.phase,
                            Phase::Armed | Phase::Swapped | Phase::RollingBack | Phase::Unknown
                        )
                })
            });
            if !recovery_owned {
                let _ = install::sweep(&layout, true);
            }
        }
        result
    }
    fn finish_swap(
        &self,
        offer: &HostUpdateOffer,
        layout: &Layout,
        from: String,
        to: String,
        emit: impl Fn(UpdatePhase),
    ) -> Result<(), UpdateReason> {
        self.drain.wait().map_err(|_| UpdateReason::Busy)?;
        self.allowed()?;
        let deadline = self
            .clock
            .now()
            .map_err(|_| UpdateReason::Internal)?
            .saturating_add(u64::from(offer.rollback_after_secs));
        self.store
            .change(|s| {
                s.active = Some(Record {
                    update_id: offer.update_id.clone(),
                    phase: Phase::Armed,
                    version: offer.version.clone(),
                    live: layout.live.clone(),
                    from_sha256: from,
                    to_sha256: to,
                    deadline,
                    rollback_after_secs: offer.rollback_after_secs,
                    unconfirmed_starts: 0,
                    reported: false,
                    restart_pending: false,
                    cleanup_pending: false,
                });
                Ok(())
            })
            .map_err(|_| UpdateReason::Internal)?;
        self.scheduler
            .arm(&deadman::Spec {
                update_id: offer.update_id.clone(),
                program: layout.recovery.clone(),
                state_dir: self
                    .store
                    .state_dir()
                    .map_err(|_| UpdateReason::Internal)?
                    .into(),
                deadline,
            })
            .map_err(|_| UpdateReason::Internal)?;
        emit(UpdatePhase::Armed);
        // Lock order: update lock, then config/auth locks. Config::read opens
        // the path afresh here, never a descriptor from before an atomic config write.
        // Config writers take this same update lock before acquiring auth locks.
        self.store
            .change(|s| {
                self.allowed().map_err(|r| anyhow::anyhow!("{r:?}"))?;
                let r = s.active.as_mut().context("missing armed update")?;
                anyhow::ensure!(
                    r.phase == Phase::Armed && r.update_id == offer.update_id,
                    "update no longer armed"
                );
                #[cfg(test)]
                if let Some(hook) = self.before_swap.lock().unwrap().as_ref() {
                    hook();
                }
                install::swap(layout)?;
                r.transition(Phase::Swapped)?;
                Ok(())
            })
            .map_err(|_| self.gate.allowed().err().unwrap_or(UpdateReason::Internal))?;
        emit(UpdatePhase::Swapped);
        emit(UpdatePhase::Restarting);
        self.drain.restart();
        Ok(())
    }
}

/// Connection-scoped health clock. Disconnects reset it; a failed confirmation is retried.
pub struct Health {
    ready: Instant,
    attempted: Option<Instant>,
}
impl Default for Health {
    fn default() -> Self {
        Self::at(Instant::now())
    }
}
impl Health {
    pub(super) fn at(ready: Instant) -> Self {
        Self {
            ready,
            attempted: None,
        }
    }
    pub fn tick(&mut self, agent: &Agent) -> Result<()> {
        self.tick_at(agent, Instant::now())
    }
    pub(super) fn tick_at(&mut self, agent: &Agent, now: Instant) -> Result<()> {
        if agent.confirmation_eligible.load(Ordering::Acquire)
            && now.saturating_duration_since(self.ready) >= Duration::from_secs(30)
            && self
                .attempted
                .is_none_or(|i| now.saturating_duration_since(i) >= Duration::from_secs(5))
        {
            self.attempted = Some(now);
            let _ = agent.confirm_tx.try_send(());
        }
        Ok(())
    }
}

// UTF-16 units match the frozen channel's TypeScript string bound. Never split
// a supplementary character when trimming a local diagnostic.
fn bounded_detail(detail: String) -> String {
    let mut units = 0;
    detail
        .chars()
        .filter(|c| !c.is_control())
        .take_while(|c| {
            units += c.len_utf16();
            units <= 2000
        })
        .collect()
}
fn guard_directory(
    preferred: &std::path::Path,
    fallback: Option<&std::path::Path>,
    version: &str,
) -> std::path::PathBuf {
    let supported = |dir: &std::path::Path| {
        let path = dir.join(format!("wssp-{version}"));
        let Some(binary) = path.to_str() else {
            return false;
        };
        PendingAction {
            kind: PendingActionKind::GuardInstall,
            binary: binary.to_owned(),
            daemon_user: "u".into(),
            version: version.into(),
            sha256: "0".repeat(64),
        }
        .is_valid()
    };
    if supported(preferred) {
        preferred.to_owned()
    } else {
        fallback
            .filter(|dir| supported(dir))
            .unwrap_or(preferred)
            .to_owned()
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;
    use crate::sandbox_relay::update::test_support::Rig;
    #[test]
    fn final_rolled_back_report_cannot_be_replaced_or_sent_as_failed() {
        let r = Rig::new();
        r.agent
            .progress(&r.offer.update_id, UpdatePhase::RolledBack, None, None)
            .unwrap();
        r.agent.drain_frames();
        r.agent
            .progress(
                &r.offer.update_id,
                UpdatePhase::Failed,
                Some(UpdateReason::Internal),
                None,
            )
            .unwrap();
        assert_eq!(
            r.agent.store.read().unwrap().reports[0].phase,
            UpdatePhase::RolledBack
        );
        let frames = r.agent.drain_frames();
        assert!(
            matches!(&frames[0], DaemonControlMessage::HostUpdateProgress(p) if p.phase == UpdatePhase::RolledBack)
        );
    }
    #[test]
    fn local_details_are_trimmed_to_utf16_units_without_splitting_a_character() {
        let r = Rig::new();
        r.agent
            .progress(
                &r.offer.update_id,
                UpdatePhase::Refused,
                Some(UpdateReason::Internal),
                Some("😀".repeat(1001)),
            )
            .unwrap();
        let report = r.agent.store.read().unwrap().reports.pop().unwrap();
        assert_eq!(report.detail.as_ref().unwrap(), &"😀".repeat(1000));
        assert!(report.is_valid());
    }
    #[test]
    fn unrepresentable_guard_fallback_retains_the_verified_binary_with_manual_steps() {
        let r = Rig::new();
        let dir = r.dir.path().join("space directory");
        std::fs::create_dir(&dir).unwrap();
        let mut gate = r.agent.gate.clone();
        let live = dir.join("wssp");
        std::fs::copy(&gate.live, &live).unwrap();
        gate.live = live;
        *r.guard.0.lock().unwrap() = Some(0);
        let agent = Agent::new(
            gate,
            Store::new(&dir).unwrap(),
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
        assert!(state.pending_action.is_none());
        let path = agent.store.root.join("guard/wssp-2.0.0");
        assert!(path.exists());
        let manual = state.manual_guard_action.as_ref().unwrap();
        assert_eq!(manual.binary, path.to_str().unwrap());
        assert_eq!(manual.sha256, install::sha256_file(&path).unwrap());
        assert_eq!(manual.daemon_user, gate::username().unwrap());
        let detail = state.reports[0].detail.as_ref().unwrap();
        assert!(detail.contains("wssp host update status"));
    }
}
