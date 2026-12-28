//! Bounded wait queue for relay `file.put` dispatches that found no free
//! staging place (subtask 2 of the "wait briefly instead of refusing" plan).
//!
//! A dispatch admitted to this queue has journal intent and authority (the
//! normal `accept_dispatch` path) but neither a work-queue reservation nor a
//! staging charge: both are taken at promotion, exactly where the pre-wait
//! code took them. The relay session loop promotes every tick before its
//! socket read, so waiting never blocks the connection or another operation.
//! Every outcome — admission, expiry, cancel, loss of authority — leaves the
//! operation forgotten-or-receipted: no waiter is removed from the queue
//! ahead of the fallible journal/socket writes that settle it, and every id
//! queued in a session is recorded so the exit guard forgets it even when a
//! write fails mid-settlement.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::protocol::OperationDispatch;
use crate::sandbox_relay::authority::HostAuthority;

/// Active uploads one relay session admits before further ones wait in the
/// queue below. Raised from 4 alongside the runtime's `ACTIVE_SLOTS = 16`
/// (subtask 1): tiny files must not use up the places meant for 1 GiB files,
/// the byte budgets do that limiting.
pub(super) const PENDING_PUT_CAP: usize = 16;
/// Bounded waiters: a flood cannot pin unbounded host memory or dispatch
/// clones. Full queue refuses at once with the `wait_queue` limit named.
pub(super) const WAITING_PUTS_MAX: usize = 32;
/// One creator cannot occupy every waiting place, so another creator keeps
/// one without waiting (the same place-keeping rule as the runtime's
/// `CREATOR_MAX_SLOTS`).
const CREATOR_WAIT_CAP: usize = WAITING_PUTS_MAX / 2;
/// How long a queued upload waits for a free place before it is refused with
/// `host_capacity` and the deciding limit named. Matches the runtime's
/// `TRANSFER_WAIT` so a client retry (Squadron #161) sees the same bound.
pub(super) const PUT_WAIT: Duration = Duration::from_secs(30);

/// The host limit that delayed or refused one waiting upload, named in the
/// journal receipt and the operator log. Same families as the runtime's
/// `StagingLimit` (subtask 1) plus the relay's own queue and work-queue
/// places, so an operator can tell which budget to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PutWaitLimit {
    /// Byte budget of the host staging area.
    HostBytes,
    /// Active staging slots of the host.
    HostSlots,
    /// Byte budget of one creator.
    CreatorBytes,
    /// Active staging slots of one creator.
    CreatorSlots,
    /// Places of the ordinary work queue.
    WorkQueue,
    /// Active streaming uploads of one relay session (the pre-wait cap of 4).
    ActiveUploads,
    /// Declared size above a creator's whole byte budget: waiting cannot
    /// cure it, because the budget is smaller than the request itself.
    CreatorReservation,
    /// The relay's bounded wait queue is full.
    WaitQueue,
}
impl PutWaitLimit {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::HostBytes => "host_staging_bytes",
            Self::HostSlots => "host_staging_slots",
            Self::CreatorBytes => "creator_staging_bytes",
            Self::CreatorSlots => "creator_staging_slots",
            Self::WorkQueue => "work_queue",
            Self::ActiveUploads => "active_uploads",
            Self::CreatorReservation => "creator_staging_reservation",
            Self::WaitQueue => "wait_queue",
        }
    }
    /// Receipt text for an expiry (or an over-cap arrival waiting cannot
    /// cure), built like the runtime's limit messages.
    pub(super) fn message(self) -> String {
        let detail = match self {
            Self::HostBytes => "host byte budget",
            Self::HostSlots => "host active transfers",
            Self::CreatorBytes => "creator byte budget",
            Self::CreatorSlots => "creator active transfers",
            Self::WorkQueue => "host work queue",
            Self::ActiveUploads => "host upload places",
            Self::CreatorReservation => "creator reservation cap",
            Self::WaitQueue => "host transfer wait queue",
        };
        format!("host staging capacity: {detail} full")
    }
}

/// One queued `file.put`: journal intent and authority exist, no reservation
/// and no staging charge. Owned dispatch clone; the operation stays
/// authority-pending exactly as after `accept_dispatch` today.
#[derive(Debug)]
pub(super) struct WaitingPut {
    pub dispatch: OperationDispatch,
    pub instance_name: String,
    /// Verified journal lineage of the sandbox (`reserve_upload` resolves the
    /// same identity; captured at enqueue so promotion cannot mismatch).
    pub creator: String,
    /// Declared upload size, charged against the staging byte budgets.
    pub bytes: u64,
    /// The limit that delayed this upload (logged at enqueue; expiry
    /// re-reports the same budget in its receipt).
    pub limit: PutWaitLimit,
    pub enqueued_at: Instant,
    pub deadline: Instant,
}

/// The staging diagnostic label of a slot refusal. While the head waiter of a
/// creator is blocked on a place, later waiters of that same creator stay
/// queued behind it (they could only take the place it is next in line for);
/// byte-blocked waiters never block anyone, so a small late upload passes a
/// large early one.
pub(super) fn is_slot_refusal(error: &sandbox_runtime::RuntimeError) -> bool {
    matches!(
        error.diagnostic(),
        Some("host_staging_slots") | Some("creator_staging_slots")
    )
}

/// A declared size above the per-creator byte budget can never fit: waiting
/// cannot cure it, so it refuses at once (the same rule as the runtime's
/// over-cap reservations in subtask 1).
pub(super) fn is_over_cap_reservation(error: &sandbox_runtime::RuntimeError) -> bool {
    error.diagnostic() == Some("creator_staging_reservation")
}

#[derive(Debug, Default)]
pub(super) struct WaitingPuts {
    queue: VecDeque<WaitingPut>,
}
impl WaitingPuts {
    pub(super) fn new() -> Self {
        Self::default()
    }
    /// Number of queued waiters (tests and promotion assertions).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn len(&self) -> usize {
        self.queue.len()
    }
    pub(super) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
    pub(super) fn is_full(&self) -> bool {
        self.queue.len() >= WAITING_PUTS_MAX
    }
    /// One creator cannot occupy every waiting place.
    pub(super) fn creator_is_capped(&self, creator: &str) -> bool {
        self.queue
            .iter()
            .filter(|waiter| waiter.creator == creator)
            .count()
            >= CREATOR_WAIT_CAP
    }
    pub(super) fn push(&mut self, waiter: WaitingPut) {
        self.queue.push_back(waiter);
    }
    /// Promotion order: FIFO per arrival, skipping waiters of a creator whose
    /// earlier slot-blocked waiter has not found a place. Callers take
    /// ownership of the queue and must put survivors back on every path
    /// (including error); [`Self::requeue`] does that in one step.
    pub(super) fn take(&mut self) -> Vec<WaitingPut> {
        self.queue.drain(..).collect()
    }
    pub(super) fn requeue<I: IntoIterator<Item = WaitingPut>>(&mut self, survivors: I) {
        self.queue.clear();
        self.queue.extend(survivors);
    }
    /// Ids of every queued waiter, oldest first (exit-guard forgetting).
    pub(super) fn drain_all(&mut self) -> Vec<String> {
        self.take()
            .into_iter()
            .map(|w| w.dispatch.operation_id)
            .collect()
    }
    /// Removes one waiter by operation id and exact (generation, attempt),
    /// returning it for settlement (cancel path).
    pub(super) fn remove(
        &mut self,
        operation_id: &str,
        generation: u64,
        attempt: u64,
    ) -> Option<WaitingPut> {
        let index = self.queue.iter().position(|waiter| {
            waiter.dispatch.operation_id == operation_id
                && waiter.dispatch.generation == generation
                && waiter.dispatch.attempt == attempt
        })?;
        self.queue.remove(index)
    }
    /// Snapshot of queued ids, oldest first (tests and assertions).
    #[cfg(test)]
    pub(super) fn ids(&self) -> Vec<String> {
        self.queue
            .iter()
            .map(|w| w.dispatch.operation_id.clone())
            .collect()
    }
    /// Snapshot of queued ids with their creators, oldest first (tests).
    #[cfg(test)]
    pub(super) fn take_ids(&mut self) -> Vec<(String, String)> {
        self.queue
            .iter()
            .map(|w| (w.dispatch.operation_id.clone(), w.creator.clone()))
            .collect()
    }
    /// The deciding limit recorded for one queued id (tests).
    #[cfg(test)]
    pub(super) fn first_limit(&self, operation_id: &str) -> Option<PutWaitLimit> {
        self.queue
            .iter()
            .find(|waiter| waiter.dispatch.operation_id == operation_id)
            .map(|waiter| waiter.limit)
    }
    /// Drops waiters whose authority is gone or superseded; the settlement
    /// owner journals their outcome (same rule as the pending map retain).
    pub(super) fn retain_owned(&mut self, authority: &HostAuthority) {
        self.queue.retain(|waiter| {
            authority
                .pending(&waiter.dispatch.operation_id)
                .is_some_and(|work| {
                    work.generation == waiter.dispatch.generation
                        && work.attempt == waiter.dispatch.attempt
                })
        });
    }
}

/// The staging limit a runtime staging refusal decided by, from its
/// diagnostic label (subtask 1 names every refusal).
pub(super) fn staging_limit(error: &sandbox_runtime::RuntimeError) -> PutWaitLimit {
    match error.diagnostic() {
        Some("host_staging_bytes") => PutWaitLimit::HostBytes,
        Some("creator_staging_bytes") => PutWaitLimit::CreatorBytes,
        Some("creator_staging_slots") => PutWaitLimit::CreatorSlots,
        Some("creator_staging_reservation") => PutWaitLimit::CreatorReservation,
        // The runtime staging ledger's own bounded waiter queue cannot fill
        // from this path (relay promotion retries one waiter at a time), so
        // the fallback only ever reports the host place budget.
        _ => PutWaitLimit::HostSlots,
    }
}

/// One operator log line per wait outcome, always naming the limit and the
/// wait: this is the line the incident of 2026-12-27 lacked.
pub(super) fn log_transfer_wait(
    operation_id: &str,
    sandbox_id: &str,
    limit: PutWaitLimit,
    waited_ms: u128,
    outcome: &'static str,
) {
    tracing::info!(
        operation_id = %operation_id,
        sandbox_id = %sandbox_id,
        kind = "file.put",
        limit = limit.as_str(),
        waited_ms = u64::try_from(waited_ms).unwrap_or(u64::MAX),
        outcome,
        "file transfer host capacity wait"
    );
}
