//! Private, immutable file captures. Paths are generated here, never supplied by peers.
use crate::RuntimeError;
use sandbox_protocol::SandboxErrorCode;
use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// One relay frame. Equal to the server's fixed transfer chunk (C27), so every
/// non-final relay chunk lands on a durable 1 MiB spool offset.
pub const FILE_CHUNK_BYTES: usize = 1024 * 1024;
/// One transfer cap end to end: equals the server's `TRANSFER_MAX_BYTES`
/// ceiling (`@wssp/sandbox-contracts`), which `TRANSFER_MAX_BYTES` env values may
/// lower but never exceed. A server test pins this literal.
pub const FILE_MAX_BYTES: u64 = 1024 * 1024 * 1024;
/// Total charged staging budget of this host; one 1 GiB transfer cannot
/// exhaust it and a creator can never hold all of it.
const DISK_BYTES: u64 = 10 * FILE_MAX_BYTES;
/// Active transfer slots of this host: small transfers no longer evict the
/// places meant for 1 GiB transfers; the byte budgets do that limiting.
pub const ACTIVE_SLOTS: usize = 16;
/// A single creator can never hold every host slot: it is capped under
/// [`ACTIVE_SLOTS`] so other creators keep a place without waiting.
pub const CREATOR_ACTIVE_SLOTS: usize = ACTIVE_SLOTS - 1;
/// Explicit per-creator active-slot cap: one creator cannot hold the
/// strict half of the host places, so another creator keeps one without
/// waiting (the same place-keeping rule as [`CREATOR_DISK_BYTES`]).
pub const CREATOR_MAX_SLOTS: usize = ACTIVE_SLOTS / 2;
/// A creator's charged bytes are capped well under the host budget (unchanged
/// from three maximum-size captures).
const CREATOR_DISK_BYTES: u64 = 3 * FILE_MAX_BYTES;
/// Queued waiters are bounded so a flood cannot pin unbounded host memory.
const MAX_WAITERS: usize = 32;
/// How long a capture waits for a free place before it is refused. Bounded:
/// a client retried by Squadron #161 sees the refusal, a relay tick can free
/// a place within this time. Every `for_creator` caller admits instantly; the
/// wait runs only in [`FileStaging::for_creator_waiting`].
pub const TRANSFER_WAIT: Duration = Duration::from_secs(30);
/// Waiters re-check cancellation at least this often; each wake also
/// recomputes capacity, so this bounds the extra wait after a release.
const WAIT_SLICE: Duration = Duration::from_millis(10);

/// The host limit that delayed or refused one transfer, named in the journal
/// and the error diagnostic. Distinct labels keep the codes on the wire while
/// the log and journal tell operators exactly which budget to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StagingLimit {
    /// Total charged bytes of the host.
    HostBytes,
    /// Charged staging slots of the host.
    HostSlots,
    /// Total charged bytes of one creator.
    CreatorBytes,
    /// Active captures of one creator.
    CreatorSlots,
    /// Total charged bytes of one creator; reserved size above the cap.
    CreatorReservation,
    /// The bounded waiter queue is full.
    WaitersFull,
}
impl StagingLimit {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::HostBytes => "host_staging_bytes",
            Self::HostSlots => "host_staging_slots",
            Self::CreatorBytes => "creator_staging_bytes",
            Self::CreatorSlots => "creator_staging_slots",
            Self::CreatorReservation => "creator_staging_reservation",
            Self::WaitersFull => "staging_waiters_full",
        }
    }
    fn message(self) -> &'static str {
        match self {
            Self::HostBytes => "file staging: host byte budget exhausted",
            Self::HostSlots => "file staging: host active transfers full",
            Self::CreatorBytes => "file staging: creator byte budget exhausted",
            Self::CreatorSlots => "file staging: creator active transfers full",
            Self::CreatorReservation | Self::WaitersFull => "file staging quota exceeded",
        }
    }
    fn error(self) -> RuntimeError {
        RuntimeError::new(SandboxErrorCode::HostCapacity, self.message())
            .with_diagnostic(self.as_str())
    }
}

/// `(reserved bytes, active slots)` charged to one creator.
type CreatorUsage = (u64, usize);

/// Whether a queued ticket is still waiting or holds its granted place. Only
/// the scan grants; the waiter observes the grant and leaves the accounting.
#[derive(Debug, PartialEq, Eq)]
enum TicketState {
    Waiting,
    Granted,
}

/// One queued waiter: its charge parameters, its FIFO turn and the shared
/// outcome slot the scan sets when it grants the place.
#[derive(Debug)]
struct Ticket {
    seq: u64,
    reserved: u64,
    creator: String,
    state: std::sync::Arc<Mutex<TicketState>>,
}

#[derive(Debug)]
struct StagingLedger {
    /// Total charged host bytes.
    bytes: u64,
    /// Total charged host slots.
    slots: usize,
    /// Charged `(bytes, slots)` per creator.
    creators: BTreeMap<String, CreatorUsage>,
    /// Live waiters: queued tickets plus granted places not yet reaped by
    /// their waiter thread. The queue bound applies to queued tickets only.
    waiting: usize,
    /// FIFO order of queued waiters. The scan admits every ticket that fits,
    /// skips ones blocked by a budget private to their own transfer (host or
    /// creator bytes, the creator slot cap) and stops at the first
    /// host-slot-blocked one.
    queue: VecDeque<Ticket>,
    next_ticket: u64,
}
impl StagingLedger {
    const fn empty() -> Self {
        Self {
            bytes: 0,
            slots: 0,
            creators: BTreeMap::new(),
            waiting: 0,
            queue: VecDeque::new(),
            next_ticket: 0,
        }
    }
    /// First refusing limit in fixed order: host budget, then creator budget.
    fn refusing_limit(&self, reserved: u64, creator: &str) -> Option<StagingLimit> {
        if reserved > FILE_MAX_BYTES {
            return Some(StagingLimit::CreatorReservation);
        }
        if self.bytes + reserved > DISK_BYTES {
            return Some(StagingLimit::HostBytes);
        }
        if self.slots >= ACTIVE_SLOTS {
            return Some(StagingLimit::HostSlots);
        }
        let local = self.creators.get(creator).copied().unwrap_or_default();
        if local.0 + reserved > CREATOR_DISK_BYTES {
            return Some(StagingLimit::CreatorBytes);
        }
        if local.1 >= CREATOR_ACTIVE_SLOTS.min(CREATOR_MAX_SLOTS) {
            return Some(StagingLimit::CreatorSlots);
        }
        None
    }
    fn charge(&mut self, reserved: u64, creator: &str) {
        self.bytes += reserved;
        self.slots += 1;
        let local = self.creators.entry(creator.to_owned()).or_default();
        local.0 += reserved;
        local.1 += 1;
    }
    fn release(&mut self, creator: &str, reserved: u64) {
        self.bytes = self.bytes.saturating_sub(reserved);
        self.slots = self.slots.saturating_sub(1);
        if let Some(local) = self.creators.get_mut(creator) {
            local.0 = local.0.saturating_sub(reserved);
            local.1 = local.1.saturating_sub(1);
            if local.1 == 0 {
                self.creators.remove(creator);
            }
        }
    }
    /// Admit every queued ticket that now fits, in FIFO order. A ticket blocked
    /// by a budget private to its own transfer is skipped in place — the host
    /// byte budget's shape, its creator's byte budget, its creator's slot cap
    /// (or a reservation over the transfer cap, which never queues) — because
    /// the release that admits a later ticket may not admit it, and a host slot
    /// must never sit idle behind one capped creator. The scan stops only at a
    /// host-slot-blocked ticket: while every host place is held a slot refusal
    /// admits nobody. (An arrival that still fits is charged before queueing,
    /// so a different creator's cap never blocks another creator's fresh
    /// arrival; this scan keeps the same order for queued ones.) Runs under the
    /// ledger lock; the waiter whose ticket is granted is woken by the
    /// caller's `notify_all`.
    fn settle_ready(&mut self) {
        let mut index = 0;
        while index < self.queue.len() {
            let (reserved, creator) = {
                let ticket = &self.queue[index];
                (ticket.reserved, ticket.creator.clone())
            };
            match self.refusing_limit(reserved, &creator) {
                None => {
                    let ticket = self.queue.remove(index).expect("index is in the queue");
                    self.charge(ticket.reserved, &ticket.creator);
                    *ticket.state.lock().unwrap_or_else(|e| e.into_inner()) = TicketState::Granted;
                }
                // The host slot budget is the one refusal that admits nobody,
                // so the scan stops. Every other block is private to THIS
                // ticket, so it is skipped in place: a later ticket from
                // another creator may fit right now.
                Some(StagingLimit::HostSlots) => break,
                Some(_) => index += 1,
            }
        }
    }
}

/// `(total reserved bytes, active slots)` of *charged* host staging, then the
/// per-creator ledger. Guest-disk models (FakeRuntime) hold uncharged storage
/// and never consume these slots. A waiter parks on [`StagingLedger::cond`];
/// every release notifies it, so a freed place is picked up without polling.
#[cfg(not(test))]
static RESERVED: Mutex<StagingLedger> = Mutex::new(StagingLedger::empty());
#[cfg(not(test))]
static COND: Condvar = Condvar::new();
#[cfg(not(test))]
fn ledger() -> &'static Mutex<StagingLedger> {
    &RESERVED
}
#[cfg(not(test))]
fn cond() -> &'static Condvar {
    &COND
}

/// Reserves a charged place immediately, or parks for one until `deadline`.
/// An arrival that fits is charged at once — it never queues behind waiters
/// whose byte budget cannot admit them. Otherwise it queues (bounded) and
/// every release runs the FIFO scan ([`StagingLedger::settle_ready`]) that
/// admits queued tickets, skipping ones blocked by a budget private to their
/// own transfer. `cancel` mirrors the
/// runtime permit: revocation or closed admission ends the wait with the
/// permit's own refusal, an expired permit deadline ends it as the
/// operation's timeout, and neither ever leaves a charge behind. A limit
/// waiting cannot cure (a reservation over the transfer cap) is refused
/// immediately and never parks.
fn reserve_or_wait(
    ledger: &'static Mutex<StagingLedger>,
    cond: &'static Condvar,
    reserved: u64,
    creator: &str,
    cancel: Option<&crate::RuntimePermit>,
    wait: Duration,
) -> Result<(), RuntimeError> {
    let started = Instant::now();
    if let Some(permit) = cancel {
        if permit.is_revoked() {
            return Err(cancelled(permit.admit().expect_err("revoked")));
        }
        if permit.is_cancelled() {
            return Err(expired());
        }
        if permit.is_closed() {
            return Err(cancelled(permit.admit().expect_err("closed")));
        }
    }
    let deadline = started + wait;
    let mut used = ledger.lock().unwrap_or_else(|e| e.into_inner());
    let limit = match used.refusing_limit(reserved, creator) {
        // A limit waiting cannot cure is refused at once: parking would only
        // pin this worker for the whole bound, and it can never be admitted.
        Some(StagingLimit::CreatorReservation) => {
            return Err(StagingLimit::CreatorReservation.error());
        }
        Some(limit) => limit,
        None => {
            used.charge(reserved, creator);
            return Ok(());
        }
    };
    // `wait == 0` keeps the old immediate refusal (no place is held while
    // parked, so the bound is the only delay a waiter can suffer).
    if wait.is_zero() {
        return Err(limit.error());
    }
    // Bounded queue: a flood waits outside instead of pinning host memory.
    if used.queue.len() >= MAX_WAITERS {
        return Err(StagingLimit::WaitersFull.error());
    }
    used.waiting += 1;
    used.next_ticket += 1;
    let seq = used.next_ticket;
    let state = std::sync::Arc::new(Mutex::new(TicketState::Waiting));
    used.queue.push_back(Ticket {
        seq,
        reserved,
        creator: creator.to_owned(),
        state: state.clone(),
    });
    loop {
        // The grant is checked first: once the scan charged this place it is
        // an admitted transfer, owned by `Storage`, which releases it exactly
        // once — treating it as cancelled here would leak the charge.
        if *state.lock().unwrap_or_else(|e| e.into_inner()) == TicketState::Granted {
            used.waiting -= 1;
            return Ok(());
        }
        if let Some(permit) = cancel {
            if permit.is_revoked() {
                abandon(&mut used, cond, seq);
                return Err(cancelled(permit.admit().expect_err("revoked")));
            }
            if permit.is_cancelled() {
                abandon(&mut used, cond, seq);
                return Err(expired());
            }
            if permit.is_closed() {
                abandon(&mut used, cond, seq);
                return Err(cancelled(permit.admit().expect_err("closed")));
            }
        }
        // The wait ends at this operation's own bound and at the permit's
        // deadline, whichever comes first.
        let bound = cancel
            .and_then(crate::RuntimePermit::remaining)
            .map(|remaining| Instant::now() + remaining)
            .unwrap_or(deadline)
            .min(deadline);
        if Instant::now() >= bound {
            // Re-derive the deciding limit at expiry so the label is never
            // stale (another waiter's admission may have changed it).
            let error = used
                .refusing_limit(reserved, creator)
                .unwrap_or(StagingLimit::HostSlots)
                .error();
            abandon(&mut used, cond, seq);
            return Err(error);
        }
        let slice = WAIT_SLICE.min(bound.saturating_duration_since(Instant::now()));
        let (guard, _timed_out) = cond
            .wait_timeout(used, slice)
            .unwrap_or_else(|e| e.into_inner());
        used = guard;
        // A release ran `settle_ready` under the lock before waking us; a
        // wake re-checks the grant, the permit and the bound.
    }
}

/// The permit refusal of a cancelled wait, with its own diagnostic label so
/// the log never reports a quota limit for a cancellation.
fn cancelled(error: RuntimeError) -> RuntimeError {
    error.with_diagnostic("staging_wait_cancelled")
}
/// A permit deadline that ran out while waiting is the operation's timeout,
/// never a cancellation and never a quota refusal.
fn expired() -> RuntimeError {
    RuntimeError::new(
        SandboxErrorCode::Timeout,
        "file staging wait ended at the operation deadline",
    )
    .with_diagnostic("staging_wait_expired")
}

/// Removes THIS waiter's queued ticket (by its unique sequence number),
/// releases the waiter accounting, re-runs the admission scan so the queue it
/// leaves behind admits everyone it can, and wakes the others; the ticket is
/// still queued here because a granted ticket is observed before every exit.
fn abandon(used: &mut StagingLedger, cond: &Condvar, seq: u64) {
    used.queue.retain(|queued| queued.seq != seq);
    used.waiting -= 1;
    used.settle_ready();
    // The caller's guard is still held (notify under the lock is the
    // lost-wakeup-safe form); it releases when the caller returns.
    cond.notify_all();
}

/// Releases one charged place and immediately re-admits every queued waiter
/// it frees (`settle_ready`), then wakes them. Every release path goes
/// through here, so a freed place is picked up without polling.
fn release_and_settle(
    ledger: &'static Mutex<StagingLedger>,
    cond: &'static Condvar,
    creator: &str,
    reserved: u64,
) {
    let mut used = ledger.lock().unwrap_or_else(|e| e.into_inner());
    used.release(creator, reserved);
    used.settle_ready();
    drop(used);
    cond.notify_all();
}

fn io(error: impl std::fmt::Display) -> RuntimeError {
    RuntimeError::new(SandboxErrorCode::Internal, format!("file staging: {error}"))
}
#[derive(Debug)]
struct Storage {
    /// `None` only inside `Drop`: the descriptor closes before the charge is
    /// released, so released quota never still pins unlinked disk blocks.
    file: Option<File>,
    reserved: u64,
    creator: String,
    /// The ledger this storage charged, if any, with its condvar: the release
    /// must wake every waiter whose place it may free.
    charged: Option<(&'static Mutex<StagingLedger>, &'static Condvar)>,
}
impl Storage {
    fn file(&self) -> &File {
        self.file
            .as_ref()
            .expect("storage file is present until drop")
    }
}
impl Drop for Storage {
    fn drop(&mut self) {
        drop(self.file.take());
        if let Some((ledger, cond)) = self.charged {
            release_and_settle(ledger, cond, &self.creator, self.reserved);
        }
    }
}
struct ContentReader {
    storage: Arc<Storage>,
    offset: u64,
}
impl Read for ContentReader {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        #[cfg(unix)]
        let n = {
            use std::os::unix::fs::FileExt;
            self.storage.file().read_at(bytes, self.offset)?
        };
        #[cfg(windows)]
        let n = {
            use std::os::windows::fs::FileExt;
            self.storage.file().seek_read(bytes, self.offset)?
        };
        self.offset += n as u64;
        Ok(n)
    }
}
#[derive(Debug, Clone)]
pub struct FileContent {
    storage: Arc<Storage>,
    length: u64,
    digest: String,
}
impl PartialEq for FileContent {
    fn eq(&self, other: &Self) -> bool {
        self.length == other.length && self.digest == other.digest
    }
}
impl Eq for FileContent {}
impl FileContent {
    pub fn len(&self) -> usize {
        self.length as usize
    }
    pub fn is_empty(&self) -> bool {
        self.length == 0
    }
    pub fn digest(&self) -> &str {
        &self.digest
    }
    pub fn reader(&self) -> impl Read + Send + 'static {
        ContentReader {
            storage: self.storage.clone(),
            offset: 0,
        }
    }
    /// Bounded convenience adapter for tests and small caller-owned buffers.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RuntimeError> {
        let mut writer = FileStaging::new(bytes.len() as u64)?;
        writer.write_all(bytes).map_err(io)?;
        writer.seal(None)
    }
    pub fn read_chunk(&self, offset: u64, size: usize) -> Result<Vec<u8>, RuntimeError> {
        if size > FILE_CHUNK_BYTES || offset > self.length {
            return Err(io("invalid read range"));
        }
        let mut reader = ContentReader {
            storage: self.storage.clone(),
            offset,
        };
        let mut bytes = vec![0; size.min((self.length - offset) as usize)];
        reader.read_exact(&mut bytes).map_err(io)?;
        Ok(bytes)
    }
    /// Whether this content still holds an active host staging slot.
    pub fn is_charged(&self) -> bool {
        self.storage.charged.is_some()
    }
    /// Copy into a runtime-owned model of guest disk. Guest storage is not host
    /// transfer staging, so the copy holds no staging slot; the source's slot
    /// is released when the transfer drops it.
    pub(crate) fn guest_disk_copy(&self) -> Result<Self, RuntimeError> {
        let mut writer = FileStaging::create(self.length, false, &self.storage.creator)?;
        std::io::copy(&mut self.reader(), &mut writer).map_err(io)?;
        writer.seal(Some((self.length, &self.digest)))
    }
    /// A fresh, charged transfer capture of these bytes (what a guest read
    /// does). Like every capture it waits briefly for a free staging place
    /// instead of refusing at once; the fake has no `RuntimePermit` at this
    /// call site (its cancel fence is `check_cancelled`), so the wait runs
    /// uncancellable within its bounded duration.
    pub(crate) fn staged_copy(&self, creator: &str) -> Result<Self, RuntimeError> {
        let mut writer =
            FileStaging::for_creator_waiting(self.length, creator, None, TRANSFER_WAIT)?;
        std::io::copy(&mut self.reader(), &mut writer).map_err(io)?;
        writer.seal(Some((self.length, &self.digest)))
    }
}

/// A generated private directory and file, unlinked before any payload byte.
fn private_file() -> Result<(File, File), RuntimeError> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(io)?;
    let id: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let directory = std::env::temp_dir().join(format!("wssp-transfer-{id}"));
    #[cfg_attr(not(unix), allow(unused_mut, reason = "only Unix sets the mode"))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&directory).map_err(io)?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let path = directory.join("content");
    let opened = (|| {
        let file = options.open(&path).map_err(io)?;
        let reader = file.try_clone().map_err(io)?;
        // Unlink before writing any payload. Crashes release the disk space
        // with the last fd; there is no attacker-selected cleanup path.
        fs::remove_file(&path).map_err(io)?;
        fs::remove_dir(&directory).map_err(io)?;
        Ok::<_, RuntimeError>((file, reader))
    })();
    if opened.is_err() {
        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir(&directory);
    }
    opened
}

pub struct FileStaging {
    // Field order is drop order: the writer closes before the shared storage
    // (and with it the charged slot) is released.
    file: File,
    storage: Arc<Storage>,
    length: u64,
    hash: ring::digest::Context,
}
impl FileStaging {
    /// Charged host transfer staging. Reservation precedes every allocation.
    pub fn new(reserved: u64) -> Result<Self, RuntimeError> {
        Self::for_creator(reserved, "local")
    }
    /// Relay callers must resolve this identity from verified journal lineage.
    /// Both uploads and runtime captures retain the charge through the last reader.
    pub fn for_creator(reserved: u64, creator: &str) -> Result<Self, RuntimeError> {
        Self::create(reserved, true, creator)
    }
    /// Like [`Self::for_creator`], but a transfer finding no free place waits
    /// up to `wait` for one instead of refusing at once. `cancel` mirrors the
    /// operation's `RuntimePermit`: revocation ends the wait with the permit's
    /// refusal, its expiry ends it as the operation's timeout, and neither
    /// leaves a charge behind. Passing `wait == 0` keeps the old immediate
    /// refusal. Every refusal names its deciding limit in the error diagnostic
    /// (`staging_*`), and a wait of at least a millisecond is logged with its
    /// duration and creator.
    pub fn for_creator_waiting(
        reserved: u64,
        creator: &str,
        cancel: Option<&crate::RuntimePermit>,
        wait: Duration,
    ) -> Result<Self, RuntimeError> {
        let started = Instant::now();
        let (ledger, cond) = ledger_pair();
        if let Err(error) = reserve_or_wait(ledger, cond, reserved, creator, cancel, wait) {
            crate::diagnostic::warn(format_args!(
                "file staging refused: limit {} waited_ms {} reserved {reserved} creator {creator}",
                error.diagnostic().unwrap_or("staging_reservation_invalid"),
                started.elapsed().as_millis(),
            ));
            return Err(error);
        }
        let waited_ms = started.elapsed().as_millis();
        if waited_ms > 0 {
            crate::diagnostic::warn(format_args!(
                "file staging waited_ms {waited_ms} reserved {reserved} creator {creator}"
            ));
        }
        // From here the charge is owned by `Storage`; its Drop releases it
        // exactly once, including when allocation below fails.
        let (file, reader) = match private_file() {
            Ok(files) => files,
            Err(error) => {
                release_and_settle(ledger, cond, creator, reserved);
                return Err(error);
            }
        };
        Ok(Self {
            file,
            storage: Arc::new(Storage {
                file: Some(reader),
                reserved,
                creator: creator.to_owned(),
                charged: Some((ledger, cond)),
            }),
            length: 0,
            hash: ring::digest::Context::new(&ring::digest::SHA256),
        })
    }
    fn create(reserved: u64, charged: bool, creator: &str) -> Result<Self, RuntimeError> {
        let charged = charged.then(ledger_pair);
        if let Some((ledger, cond)) = charged {
            // Reserve before allocating; no filesystem work runs under this lock.
            let mut used = ledger.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(limit) = used.refusing_limit(reserved, creator) {
                // The error's diagnostic names the limit (the journal record
                // carries it); the operator log stays quiet here: uploads
                // arrive in floods, and the deciding log line is the waiting
                // path's `waited_ms` line or the caller's refusal record.
                return Err(limit.error());
            }
            used.charge(reserved, creator);
            drop(used);
            // From here the charge is owned by `Storage`; its Drop releases it
            // exactly once, including when allocation below fails.
            let (file, reader) = match private_file() {
                Ok(files) => files,
                Err(error) => {
                    release_and_settle(ledger, cond, creator, reserved);
                    return Err(error);
                }
            };
            let storage = Arc::new(Storage {
                file: Some(reader),
                reserved,
                creator: creator.to_owned(),
                charged: Some((ledger, cond)),
            });
            return Ok(Self {
                file,
                storage,
                length: 0,
                hash: ring::digest::Context::new(&ring::digest::SHA256),
            });
        }
        // Uncharged (guest-disk models): no ledger work at all.
        let (file, reader) = private_file()?;
        Ok(Self {
            file,
            storage: Arc::new(Storage {
                file: Some(reader),
                reserved,
                creator: creator.to_owned(),
                charged: None,
            }),
            length: 0,
            hash: ring::digest::Context::new(&ring::digest::SHA256),
        })
    }
    pub fn len(&self) -> u64 {
        self.length
    }
    pub fn is_empty(&self) -> bool {
        self.length == 0
    }
    pub fn seal(self, expected: Option<(u64, &str)>) -> Result<FileContent, RuntimeError> {
        let digest: String = self
            .hash
            .finish()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if expected.is_some_and(|(length, hash)| length != self.length || hash != digest) {
            return Err(RuntimeError::new(
                SandboxErrorCode::ProtocolError,
                "file length or hash mismatch",
            ));
        }
        self.file.sync_all().map_err(io)?;
        Ok(FileContent {
            storage: self.storage,
            length: self.length,
            digest,
        })
    }
}
impl Write for FileStaging {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.length + bytes.len() as u64 > self.storage.reserved {
            return Err(std::io::Error::other("file staging byte limit"));
        }
        let written = self.file.write(bytes)?;
        self.hash.update(&bytes[..written]);
        self.length += written as u64;
        Ok(written)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

#[cfg(not(test))]
fn ledger_pair() -> (&'static Mutex<StagingLedger>, &'static Condvar) {
    (ledger(), cond())
}
#[cfg(test)]
thread_local! {
    static RESERVED: &'static Mutex<StagingLedger> =
        Box::leak(Box::new(Mutex::new(StagingLedger::empty())));
    static RESERVED_COND: &'static Condvar = Box::leak(Box::new(Condvar::new()));
    /// A test scope entered with [`enter_shared_test_ledger`]: threads of one
    /// test share ONE ledger (the thread-local default isolates libtest
    /// threads, but a waiter test needs its helper threads on the same one).
    static SHARED_SCOPE: std::cell::Cell<
        Option<(&'static Mutex<StagingLedger>, &'static Condvar)>,
    > = const { std::cell::Cell::new(None) };
}
#[cfg(test)]
static SHARED_LEDGERS: Mutex<BTreeMap<String, (&'static Mutex<StagingLedger>, &'static Condvar)>> =
    Mutex::new(BTreeMap::new());
/// Enter (or create) the named shared ledger for THIS thread. Every thread of
/// a wait test enters the same unique name; the map is keyed by name, so
/// concurrently running tests never share one.
#[cfg(test)]
pub(crate) fn enter_shared_test_ledger(name: &str) {
    let pair = {
        let mut ledgers = SHARED_LEDGERS.lock().unwrap_or_else(|e| e.into_inner());
        *ledgers.entry(name.to_owned()).or_insert_with(|| {
            (
                Box::leak(Box::new(Mutex::new(StagingLedger::empty()))),
                Box::leak(Box::new(Condvar::new())),
            )
        })
    };
    SHARED_SCOPE.with(|slot| slot.set(Some(pair)));
}
#[cfg(test)]
fn ledger_pair() -> (&'static Mutex<StagingLedger>, &'static Condvar) {
    SHARED_SCOPE.with(|slot| {
        slot.get().unwrap_or_else(|| {
            (
                RESERVED.with(|ledger| *ledger),
                RESERVED_COND.with(|cond| *cond),
            )
        })
    })
}

// libtest runs tests concurrently on separate threads, and many tests hold
// charged captures; a process-wide ledger would let them exhaust each other's
// slots and break exact slot accounting. Each test thread gets its own ledger,
// and `Storage` remembers which ledger it charged so a capture dropped on
// another thread still releases the right one. This stays below all production
// code: a source-inventory test reads this file up to the first `cfg(test)`.
#[cfg(test)]
fn ledger() -> &'static Mutex<StagingLedger> {
    RESERVED.with(|ledger| *ledger)
}
#[cfg(test)]
mod tests {
    use super::*;

    /// The ledger this test thread charged (the entered shared scope, else the
    /// default thread-local), so assertions observe exactly what was reserved.
    fn used() -> std::sync::MutexGuard<'static, StagingLedger> {
        ledger_pair().0.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn creator_flood_leaves_a_slot_and_bytes_until_the_last_reader_drops() {
        let per_creator = CREATOR_ACTIVE_SLOTS.min(CREATOR_MAX_SLOTS);
        let a: Vec<_> = (0..per_creator)
            .map(|_| {
                FileStaging::for_creator(1024, "a")
                    .unwrap()
                    .seal(None)
                    .unwrap()
            })
            .collect();
        assert!(FileStaging::for_creator(0, "a").is_err());
        let b = FileStaging::for_creator(FILE_MAX_BYTES, "b").unwrap();
        // Distinct creators take every remaining host place.
        let rest: Vec<_> = (0..ACTIVE_SLOTS - per_creator - 1)
            .map(|index| {
                FileStaging::for_creator(1, &format!("creator-{index}"))
                    .unwrap()
                    .seal(None)
                    .unwrap()
            })
            .collect();
        assert!(FileStaging::for_creator(0, "c").is_err());
        {
            let used = used();
            assert_eq!(used.slots, ACTIVE_SLOTS);
            assert_eq!(
                used.bytes,
                FILE_MAX_BYTES
                    + per_creator as u64 * 1024
                    + (ACTIVE_SLOTS - per_creator - 1) as u64
            );
            assert_eq!(used.creators["a"], (per_creator as u64 * 1024, per_creator));
            assert_eq!(used.creators["b"], (FILE_MAX_BYTES, 1));
            let others: Vec<_> = used
                .creators
                .iter()
                .filter(|(name, _)| name.starts_with("creator-"))
                .collect();
            assert_eq!(others.len(), ACTIVE_SLOTS - per_creator - 1);
            assert!(
                others
                    .iter()
                    .all(|(_, (bytes, slots))| (*bytes, *slots) == (1, 1))
            );
        }
        // The reader clone keeps one capture's charge until it is dropped (even
        // on another thread), while the rest of `a` releases at once.
        let reader = a[0].reader();
        drop(a);
        assert_eq!(used().creators["a"], (1024, 1));
        // A capture can outlive its producer or be dropped on another thread.
        std::thread::spawn(move || drop(reader)).join().unwrap();
        assert!(!used().creators.contains_key("a"));
        drop(rest);
        drop(b);
        let used = used();
        assert_eq!((used.bytes, used.slots), (0, 0));
        assert!(used.creators.is_empty());
    }
    #[test]
    fn creator_charge_releases_on_bad_manifest_and_guest_copies_are_uncharged() {
        let source = FileStaging::for_creator(10, "a")
            .unwrap()
            .seal(None)
            .unwrap();
        let disk = source.guest_disk_copy().unwrap();
        let read = disk.staged_copy("b").unwrap();
        assert_eq!(ledger().lock().unwrap().creators["b"], (0, 1));
        assert!(
            FileStaging::for_creator(10, "a")
                .unwrap()
                .seal(Some((1, "bad")))
                .is_err()
        );
        assert_eq!(ledger().lock().unwrap().creators["a"], (10, 1));
        drop((source, read, disk));
        assert!(ledger().lock().unwrap().creators.is_empty());
    }
    #[test]
    fn binary_empty_and_partial_capture_are_immutable_and_bounded() {
        let mut staging = FileStaging::new(65539).unwrap();
        let chunk = [0xff; 65536];
        staging.write_all(&chunk).unwrap();
        staging.write_all(&[0, 128, 7]).unwrap();
        assert!(staging.write_all(&[8]).is_err());
        let content = staging.seal(None).unwrap();
        assert_eq!(content.len(), 65539);
        assert_eq!(content.read_chunk(65536, 3).unwrap(), [0, 128, 7]);
        assert!(content.read_chunk(0, FILE_CHUNK_BYTES + 1).is_err());
        assert_eq!(content.storage.file().metadata().unwrap().len(), 65539);
        let empty = FileContent::from_bytes(&[]).unwrap();
        assert!(empty.is_empty());
        assert_eq!(
            empty.digest(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
    #[test]
    fn length_and_hash_mismatch_delete_only_the_private_staging_file() {
        for expected in [(4, "wrong"), (3, "wrong")] {
            let mut staging = FileStaging::new(4).unwrap();
            let before = ledger().lock().unwrap().slots;
            staging.write_all(b"data").unwrap();
            assert_eq!(
                staging.seal(Some(expected)).unwrap_err().code,
                SandboxErrorCode::ProtocolError
            );
            assert_eq!(ledger().lock().unwrap().slots, before - 1);
        }
        assert!(FileStaging::new(FILE_MAX_BYTES + 1).is_err());
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn disk_full_does_not_publish_a_capture_or_advance_its_length() {
        let mut staging = FileStaging::new(4).unwrap();
        staging.file = OpenOptions::new().write(true).open("/dev/full").unwrap();
        assert_eq!(staging.write(b"data").unwrap_err().raw_os_error(), Some(28));
        assert_eq!(staging.len(), 0);
    }
    /// G6: a write fault after accepted bytes neither advances the length nor
    /// lets the capture seal against its manifest; the slot is released.
    #[cfg(target_os = "linux")]
    #[test]
    fn partial_write_fault_never_seals_and_releases_the_slot() {
        let bytes = [7u8; 8];
        let manifest = FileContent::from_bytes(&bytes).unwrap();
        let before = ledger().lock().unwrap().slots;
        let mut staging = FileStaging::new(8).unwrap();
        staging.write_all(&bytes[..4]).unwrap();
        staging.file = OpenOptions::new().write(true).open("/dev/full").unwrap();
        assert_eq!(
            staging.write_all(&bytes[4..]).unwrap_err().raw_os_error(),
            Some(28)
        );
        assert_eq!(staging.len(), 4);
        assert_eq!(ledger().lock().unwrap().slots, before + 1);
        assert_eq!(
            staging.seal(Some((8, manifest.digest()))).unwrap_err().code,
            SandboxErrorCode::ProtocolError
        );
        assert_eq!(ledger().lock().unwrap().slots, before);
    }
    /// G4: guest-disk copies hold no staging slot; reading them back produces a
    /// fresh charged capture with identical bytes.
    #[test]
    fn guest_disk_copies_hold_no_slot_and_reads_are_charged_again() {
        let source = FileContent::from_bytes(b"\0guest\xff").unwrap();
        assert!(source.is_charged());
        let before = ledger().lock().unwrap().slots;
        let disk: Vec<_> = (0..ACTIVE_SLOTS + 2)
            .map(|_| source.guest_disk_copy().unwrap())
            .collect();
        assert_eq!(ledger().lock().unwrap().slots, before);
        assert!(
            disk.iter()
                .all(|copy| !copy.is_charged() && copy == &source)
        );
        drop(source);
        assert_eq!(ledger().lock().unwrap().slots, before - 1);
        let read = disk[0].staged_copy("creator").unwrap();
        assert!(read.is_charged());
        assert_eq!(read.read_chunk(0, 16).unwrap(), b"\0guest\xff");
        drop(read);
        assert_eq!(ledger().lock().unwrap().slots, before - 1);
    }
    /// Sixteen tiny captures from sixteen creators all run at once: the raised
    /// count cap keeps small transfers from taking the byte budget's places.
    #[test]
    fn sixteen_tiny_captures_from_distinct_creators_run_at_once() {
        let all: Vec<_> = (0..ACTIVE_SLOTS)
            .map(|index| {
                FileStaging::for_creator(1024, &format!("creator-{index}"))
                    .unwrap()
                    .seal(None)
                    .unwrap()
            })
            .collect();
        let used = ledger().lock().unwrap();
        assert_eq!(
            (used.bytes, used.slots),
            (ACTIVE_SLOTS as u64 * 1024, ACTIVE_SLOTS)
        );
        assert_eq!(used.creators.len(), ACTIVE_SLOTS);
        drop(used);
        drop(all);
        let used = ledger().lock().unwrap();
        assert_eq!((used.bytes, used.slots), (0, 0));
    }
    /// The seventeenth transfer waits its bounded time, then gets
    /// `host_capacity` naming the exact refusing limit (here: the host count).
    #[test]
    fn seventeenth_transfer_waits_then_names_the_host_count_limit() {
        let all: Vec<_> = (0..ACTIVE_SLOTS)
            .map(|index| {
                FileStaging::for_creator(1024, &format!("creator-{index}"))
                    .unwrap()
                    .seal(None)
                    .unwrap()
            })
            .collect();
        let started = Instant::now();
        let error = FileStaging::for_creator_waiting(1024, "late", None, Duration::from_millis(25))
            .map(|staging| format!("admitted {}", staging.len()))
            .unwrap_err();
        assert!(
            started.elapsed() >= Duration::from_millis(25),
            "waits the bound"
        );
        assert_eq!(error.code, SandboxErrorCode::HostCapacity);
        assert_eq!(error.diagnostic(), Some(StagingLimit::HostSlots.as_str()));
        assert_eq!(error.message, StagingLimit::HostSlots.message());
        drop(all);
    }
    /// A transfer that finds no place succeeds when one frees during the wait:
    /// the release notifies the ledger and the waiter is charged at once.
    /// Every thread's ledger release is valid here, so a helper thread drops
    /// one charged capture to free a place for this thread's waiter.
    #[test]
    fn wait_succeeds_when_a_slot_frees() {
        enter_shared_test_ledger("wait_succeeds_when_a_slot_frees");
        let holder = FileStaging::for_creator(1024, "holder").unwrap();
        let remaining: Vec<_> = (0..ACTIVE_SLOTS - 1)
            .map(|index| {
                FileStaging::for_creator(1024, &format!("creator-{index}"))
                    .unwrap()
                    .seal(None)
                    .unwrap()
            })
            .collect();
        // A helper thread frees one place while this thread waits on the same
        // shared ledger: the wake must admit this thread's waiter.
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            drop(holder);
        });
        let admitted =
            FileStaging::for_creator_waiting(1024, "waiter", None, Duration::from_secs(30))
                .unwrap()
                .seal(None)
                .unwrap();
        assert!(admitted.is_charged());
        releaser.join().unwrap();
        let used = used();
        assert_eq!(used.slots, ACTIVE_SLOTS);
        assert_eq!(used.waiting, 0);
        assert!(used.queue.is_empty());
        drop(used);
        drop(admitted);
        drop(remaining);
    }
    /// Cancelling a waiting transfer ends the wait with the permit's refusal
    /// (never `host_capacity`), releases every claim and leaves the ledger
    /// exactly as before.
    #[test]
    fn wait_ends_on_cancel_and_releases_everything() {
        let all: Vec<_> = (0..ACTIVE_SLOTS)
            .map(|index| {
                FileStaging::for_creator(1024, &format!("creator-{index}"))
                    .unwrap()
                    .seal(None)
                    .unwrap()
            })
            .collect();
        let permit = std::sync::Arc::new(crate::RuntimePermit::default());
        let revoker = std::thread::spawn({
            let permit = permit.clone();
            move || {
                std::thread::sleep(Duration::from_millis(30));
                permit.revoke();
            }
        });
        let error = FileStaging::for_creator_waiting(
            1024,
            "cancelled",
            Some(&permit),
            Duration::from_secs(60),
        )
        .map(|staging| format!("admitted {}", staging.len()))
        .unwrap_err();
        assert_eq!(error.code, SandboxErrorCode::UnknownOutcome);
        assert_ne!(error.code, SandboxErrorCode::HostCapacity);
        assert!(
            error.message.contains("preempted"),
            "permit refusal, not a quota text: {error}"
        );
        revoker.join().unwrap();
        drop(all);
        let used = ledger().lock().unwrap();
        assert_eq!(used.waiting, 0);
        assert!(used.queue.is_empty());
        assert_eq!((used.bytes, used.slots), (0, 0));
    }
    /// The waiter queue is bounded: beyond it, a transfer fails immediately
    /// with the waiters-full limit named.
    #[test]
    fn waiters_beyond_the_bound_fail_at_once() {
        enter_shared_test_ledger("waiters_beyond_the_bound_fail_at_once");
        let all: Vec<_> = (0..ACTIVE_SLOTS)
            .map(|index| {
                FileStaging::for_creator(1024, &format!("creator-{index}"))
                    .unwrap()
                    .seal(None)
                    .unwrap()
            })
            .collect();
        let permits: Vec<_> = (0..MAX_WAITERS)
            .map(|_| std::sync::Arc::new(crate::RuntimePermit::default()))
            .collect();
        let waiters: Vec<_> = permits
            .iter()
            .enumerate()
            .map(|(index, permit)| {
                let permit = permit.clone();
                std::thread::spawn(move || {
                    enter_shared_test_ledger("waiters_beyond_the_bound_fail_at_once");
                    FileStaging::for_creator_waiting(
                        1024,
                        &format!("waiter-{index}"),
                        Some(&permit),
                        Duration::from_secs(60),
                    )
                    .is_err()
                })
            })
            .collect();
        for _ in 0..200 {
            if used().queue.len() == MAX_WAITERS {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(used().queue.len(), MAX_WAITERS);
        // The queue is bounded: one more waiter is refused at once, named.
        let started = Instant::now();
        let error =
            FileStaging::for_creator_waiting(1024, "overflow", None, Duration::from_secs(60))
                .map(|staging| format!("admitted {}", staging.len()))
                .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "refused at once"
        );
        assert_eq!(error.diagnostic(), Some(StagingLimit::WaitersFull.as_str()));
        // Cancelling ends every queued waiter and empties the queue.
        for permit in &permits {
            permit.revoke();
        }
        for waiter in waiters {
            assert!(waiter.join().unwrap());
        }
        let used = used();
        assert!(used.queue.is_empty());
        assert_eq!(used.waiting, 0);
        drop(used);
        drop(all);
    }
    #[test]
    fn second_creator_is_admitted_while_one_creator_is_at_its_count_cap() {
        let per_creator = CREATOR_ACTIVE_SLOTS.min(CREATOR_MAX_SLOTS);
        let a: Vec<_> = (0..per_creator)
            .map(|_| {
                FileStaging::for_creator(1024, "a")
                    .unwrap()
                    .seal(None)
                    .unwrap()
            })
            .collect();
        let error = FileStaging::for_creator_waiting(1024, "a", None, Duration::from_millis(25))
            .map(|staging| format!("admitted {}", staging.len()))
            .unwrap_err();
        assert_eq!(
            error.diagnostic(),
            Some(StagingLimit::CreatorSlots.as_str())
        );
        let b = FileStaging::for_creator_waiting(1024, "b", None, Duration::from_millis(25))
            .unwrap()
            .seal(None)
            .unwrap();
        assert!(b.is_charged());
        drop(a);
        drop(b);
    }
    /// A creator holding its full byte budget blocks only itself: a 1-byte
    /// request from that creator waits then refuses with the creator byte
    /// limit named, while a different creator's 1-byte capture succeeds.
    #[test]
    fn full_creator_byte_budget_blocks_only_its_own_next_transfer() {
        let a: Vec<_> = (0..3)
            .map(|_| {
                FileStaging::for_creator(FILE_MAX_BYTES, "a")
                    .unwrap()
                    .seal(None)
                    .unwrap()
            })
            .collect();
        let error = FileStaging::for_creator_waiting(1, "a", None, Duration::from_millis(25))
            .map(|staging| format!("admitted {}", staging.len()))
            .unwrap_err();
        assert_eq!(
            error.diagnostic(),
            Some(StagingLimit::CreatorBytes.as_str())
        );
        let other = FileStaging::for_creator_waiting(1, "b", None, Duration::from_millis(25))
            .unwrap()
            .seal(None)
            .unwrap();
        assert!(other.is_charged());
        drop(other);
        drop(a);
    }
    /// A reservation over the transfer cap can never be admitted: it is
    /// refused at once — never parked for the whole bound — with its own
    /// limit named.
    #[test]
    fn over_cap_reservation_is_refused_at_once_not_after_the_bound() {
        let started = Instant::now();
        let error = FileStaging::for_creator_waiting(
            FILE_MAX_BYTES + 1,
            "a",
            None,
            Duration::from_secs(30),
        )
        .map(|staging| format!("admitted {}", staging.len()))
        .unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "refused at once, not after the bound"
        );
        assert_eq!(error.code, SandboxErrorCode::HostCapacity);
        assert_eq!(
            error.diagnostic(),
            Some(StagingLimit::CreatorReservation.as_str())
        );
    }
    /// A permit whose deadline ran out ends the wait as the operation's
    /// timeout (never a cancellation, never a quota refusal).
    #[test]
    fn expired_permit_deadline_is_a_timeout_not_a_cancellation() {
        let permit = crate::RuntimePermit::with_timeout(Duration::from_millis(20));
        std::thread::sleep(Duration::from_millis(40));
        let started = Instant::now();
        let error =
            FileStaging::for_creator_waiting(1024, "late", Some(&permit), Duration::from_secs(30))
                .map(|staging| format!("admitted {}", staging.len()))
                .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(5), "ends at once");
        assert_eq!(error.code, SandboxErrorCode::Timeout);
        assert_eq!(error.diagnostic(), Some("staging_wait_expired"));
        let used = ledger().lock().unwrap();
        assert_eq!((used.bytes, used.slots), (0, 0));
        assert_eq!(used.waiting, 0);
    }
    /// A byte-blocked waiter keeps its FIFO turn for the byte budget but does
    /// not stall a later smaller waiter: the host byte budget stays full, so
    /// nothing can be admitted here and both waiters time out with their own
    /// limits (the small one first — the byte-blocked big one was requeued).
    #[test]
    fn byte_blocked_waiter_does_not_stall_the_queue_order() {
        enter_shared_test_ledger("byte_blocked_waiter_does_not_stall_the_queue_order");
        let holders: Vec<_> = (0..10)
            .map(|index| {
                FileStaging::for_creator(FILE_MAX_BYTES - 1, &format!("creator-{index}"))
                    .unwrap()
                    .seal(None)
                    .unwrap()
            })
            .collect();
        // The big waiter is queued first (1 GiB cannot fit into the remaining
        // 10 host bytes), then this thread's 1-byte waiter is admitted at once:
        // a byte-blocked waiter never stalls later waiters that still fit.
        let big = std::thread::spawn(|| {
            enter_shared_test_ledger("byte_blocked_waiter_does_not_stall_the_queue_order");
            FileStaging::for_creator_waiting(
                FILE_MAX_BYTES,
                "big",
                None,
                Duration::from_millis(150),
            )
            .map(|staging| format!("admitted {}", staging.len()))
            .unwrap_err()
        });
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(used().queue.len(), 1, "the big waiter is queued");
        let small = FileStaging::for_creator_waiting(1, "small", None, Duration::from_millis(150))
            .unwrap()
            .seal(None)
            .unwrap();
        assert!(small.is_charged());
        let big_error = big.join().unwrap();
        assert_eq!(
            big_error.diagnostic(),
            Some(StagingLimit::HostBytes.as_str())
        );
        let used = used();
        assert_eq!(used.queue.len(), 0);
        assert_eq!(used.waiting, 0);
        drop(used);
        drop(small);
        drop(holders);
    }
    #[test]
    fn full_byte_budget_waits_then_succeeds_when_a_holder_drops() {
        enter_shared_test_ledger("full_byte_budget_waits_then_succeeds_when_a_holder_drops");
        let mut holders: Vec<_> = (0..10)
            .map(|index| {
                FileStaging::for_creator(FILE_MAX_BYTES, &format!("creator-{index}"))
                    .unwrap()
                    .seal(None)
                    .unwrap()
            })
            .collect();
        // One holder is dropped by a helper thread while this thread waits on
        // the shared ledger: the freed byte budget admits the waiter. The
        // helper must own the ONLY reference, so take it out of the vec.
        let holder = holders.swap_remove(0);
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            drop(holder);
        });
        let admitted = FileStaging::for_creator_waiting(1, "late", None, Duration::from_secs(30))
            .unwrap()
            .seal(None)
            .unwrap();
        assert!(admitted.is_charged());
        releaser.join().unwrap();
        let used = ledger().lock().unwrap();
        assert_eq!(used.queue.len(), 0);
        assert_eq!(used.waiting, 0);
        drop(used);
        drop(admitted);
        drop(holders);
    }
    /// A queued waiter blocked only by its own creator's slot cap never keeps
    /// a freed host place idle: the scan skips it in place and admits the
    /// next fitting waiter (here: one queued behind it from another creator).
    #[test]
    fn queued_waiter_behind_a_capped_creator_is_skipped_so_a_host_slot_is_never_idle() {
        enter_shared_test_ledger(
            "queued_waiter_behind_a_capped_creator_is_skipped_so_a_host_slot_is_never_idle",
        );
        let per_creator = CREATOR_ACTIVE_SLOTS.min(CREATOR_MAX_SLOTS);
        let capped: Vec<_> = (0..per_creator)
            .map(|_| FileStaging::for_creator(1024, "x").unwrap().seal(None).unwrap())
            .collect();
        let mut others: Vec<_> = (0..ACTIVE_SLOTS - per_creator)
            .map(|index| {
                FileStaging::for_creator(1024, &format!("creator-{index}"))
                    .unwrap()
                    .seal(None)
                    .unwrap()
            })
            .collect();
        // Creator x is at its per-creator cap with the host full: its next
        // transfer queues (it can only wait for its own cap to widen).
        let x_permit = std::sync::Arc::new(crate::RuntimePermit::default());
        let x = {
            let permit = x_permit.clone();
            std::thread::spawn(move || {
                enter_shared_test_ledger(
                    "queued_waiter_behind_a_capped_creator_is_skipped_so_a_host_slot_is_never_idle",
                );
                FileStaging::for_creator_waiting(1024, "x", Some(&permit), Duration::from_secs(60))
                    .map(|staging| staging.seal(None).unwrap())
            })
        };
        for _ in 0..200 {
            if used().queue.len() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(used().queue.len(), 1, "x's over-cap transfer is queued");
        // y queues behind x: the host slots were full at its arrival too.
        let y = std::thread::spawn(|| {
            enter_shared_test_ledger(
                "queued_waiter_behind_a_capped_creator_is_skipped_so_a_host_slot_is_never_idle",
            );
            FileStaging::for_creator_waiting(1024, "y", None, Duration::from_secs(10))
                .map(|staging| staging.seal(None).unwrap())
        });
        for _ in 0..200 {
            if used().queue.len() == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(used().queue.len(), 2, "y is queued behind x");
        // An unrelated holder frees one place. The head (x) is blocked only by
        // x's own cap, so the scan must skip it and admit y — the freed host
        // slot must not sit idle behind a capped creator.
        drop(others.remove(0));
        let y_staging = y.join().unwrap().expect("y is admitted at once");
        assert!(y_staging.is_charged());
        {
            let used = used();
            assert_eq!(used.queue.len(), 1, "only x stays queued");
            assert_eq!(used.queue.front().unwrap().creator, "x");
        }
        // x is still capped: its wait ends on cancel, leaving nothing behind.
        x_permit.revoke();
        assert!(x.join().unwrap().is_err());
        let snapshot = used();
        assert!(snapshot.queue.is_empty());
        assert_eq!(snapshot.waiting, 0);
        drop(snapshot);
        drop(y_staging);
        drop(capped);
        drop(others);
        let snapshot = used();
        assert_eq!((snapshot.bytes, snapshot.slots), (0, 0));
    }
    /// A freed place is admitted in FIFO order when the head itself fits: the
    /// head is granted (its charge taken by the scan), the next waiter stays
    /// queued behind the refilled host slots, and nothing is admitted twice.
    #[test]
    fn a_freed_place_is_admitted_in_fifo_order_when_the_head_fits() {
        enter_shared_test_ledger("a_freed_place_is_admitted_in_fifo_order_when_the_head_fits");
        let mut holders: Vec<_> = (0..ACTIVE_SLOTS)
            .map(|index| {
                FileStaging::for_creator(1024, &format!("creator-{index}"))
                    .unwrap()
                    .seal(None)
                    .unwrap()
            })
            .collect();
        let big_permit = std::sync::Arc::new(crate::RuntimePermit::default());
        let big = {
            let permit = big_permit.clone();
            std::thread::spawn(move || {
                enter_shared_test_ledger("a_freed_place_is_admitted_in_fifo_order_when_the_head_fits");
                FileStaging::for_creator_waiting(1024, "big", Some(&permit), Duration::from_secs(60))
                    .map(|staging| staging.seal(None).unwrap())
            })
        };
        for _ in 0..200 {
            if used().queue.len() == 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(used().queue.len(), 1, "the big waiter is queued");
        let small = std::thread::spawn(|| {
            enter_shared_test_ledger("a_freed_place_is_admitted_in_fifo_order_when_the_head_fits");
            FileStaging::for_creator_waiting(1024, "small", None, Duration::from_secs(10))
                .map(|staging| staging.seal(None).unwrap())
        });
        for _ in 0..200 {
            if used().queue.len() == 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(used().queue.len(), 2, "the small waiter is queued behind");
        // One holder frees a place: the scan grants the head (big, FIFO) and
        // stops at the small waiter — the host slots are full again.
        drop(holders.remove(0));
        let big_staging = big.join().unwrap().expect("the head is admitted first");
        assert!(big_staging.is_charged());
        {
            let used = used();
            assert_eq!(used.slots, ACTIVE_SLOTS);
            assert_eq!(used.queue.len(), 1, "the small waiter stays queued");
            assert_eq!(used.queue.front().unwrap().creator, "small");
        }
        // The small waiter is not admitted while the slots stay full: at its
        // own bound it refuses with the host slot limit re-derived (never a
        // stale or invented label), and its abandon empties the queue.
        let small_error = small
            .join()
            .unwrap()
            .expect_err("the small waiter is not admitted while slots stay full");
        assert_eq!(
            small_error.diagnostic(),
            Some(StagingLimit::HostSlots.as_str())
        );
        let snapshot = used();
        assert!(snapshot.queue.is_empty());
        assert_eq!(snapshot.waiting, 0);
        drop(snapshot);
        drop(big_staging);
        drop(holders);
        let snapshot = used();
        assert_eq!((snapshot.bytes, snapshot.slots), (0, 0));
    }
}
