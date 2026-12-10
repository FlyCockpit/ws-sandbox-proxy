//! Verified root growth at create: the daemon's fixed, host-pushed root
//! helper (`root-grow-helper.py`) grows the guest's root partition and
//! filesystem to the sandbox's disk, and reports what it measured; this
//! module decides. A sandbox created larger than its image's root must not
//! start with a root that never grew, so a create whose root did not reach
//! its disk fails `guest_unavailable` with reason `root_disk_not_grown` (the
//! VM is destroyed like any create readiness failure).
//!
//! - wssp owns growth (the community prep turns cloud-init's off), so it
//!   never depends on cloud-init running in an image.
//! - Create only: a sandbox's disk never changes after create, so start and
//!   reconnect have nothing to grow, and a start never fails on it.
//! - Hygiene, not a security control: the record is guest-attested (a guest
//!   root can lie about its own disk). It never feeds capacity accounting.
//! - The record is integers and constant tokens only, never guest text.
//! - After the growth and its record, the same exec sets the guest's identity
//!   (hostname `wssp-sbx-<id>`, its `/etc/hosts` line, missing SSH host keys,
//!   an enabled sshd that failed without them), best effort, outside the
//!   record and within its own cap: wssp-produced images carry no Incus
//!   create templates and no active cloud-init, so nothing else does it
//!   (docs/operations/templates.md#capture).
use std::time::Duration;

#[cfg(test)]
use sandbox_protocol::ReadinessFailureReason;
use sandbox_protocol::{ReadinessCheck, ReadinessRecord, SandboxErrorCode};

#[cfg(test)]
pub(super) use super::client::bound_exec_deadline;
use super::client::{
    AgentWait, BoundInstance, ExecBound, IncusClient, IncusCommandOutput,
    keeps_readiness_root_helper_error, keeps_root_helper_code,
};
use crate::error::RuntimeError;

/// The helper source, pushed per exec (never an in-image copy).
pub(super) const ROOT_GROW_HELPER: &str = include_str!("root-grow-helper.py");
/// One helper exec: `growpart`, an online filesystem grow and re-measures,
/// each bounded inside the helper (larger disks get a longer resize budget).
pub(super) const ROOT_GROW_DEADLINE: Duration = Duration::from_secs(150);

const MIB: u64 = 1 << 20;
/// A grown partition ends within this of its disk's end (growpart's 1 MiB
/// alignment plus the 33-sector backup GPT).
const PARTITION_TAIL_MAX: u64 = 2 * MIB;
/// A grown ext4/xfs filesystem fills its partition to within this (block
/// rounding, xfs's last allocation group).
const FS_TAIL_MAX: u64 = 4 * MIB;
/// btrfs keeps a little more unallocated at the device's end.
const BTRFS_TAIL_MAX: u64 = 16 * MIB;

/// Seconds of the exec deadline the helper leaves unused, so its record
/// always arrives before the daemon stops waiting.
const BUDGET_MARGIN_SECS: u64 = 5;

/// `python3 -I -S -B -c <helper> grow <nonce> <expected-disk-bytes>
/// <budget-seconds> <hostname>`, every field host-derived: the hostname is
/// the bound instance's managed name (validated at binding; the helper
/// checks the format again and exits without a record otherwise). The
/// helper bounds its tools and settle loop by the budget and still prints
/// its measurement.
pub(super) fn root_grow_argv(
    nonce: &str,
    disk_bytes: u64,
    deadline: Duration,
    hostname: &str,
) -> Vec<String> {
    vec![
        "python3".into(),
        "-I".into(),
        "-S".into(),
        "-B".into(),
        "-c".into(),
        ROOT_GROW_HELPER.into(),
        "grow".into(),
        nonce.into(),
        disk_bytes.to_string(),
        deadline
            .as_secs()
            .saturating_sub(BUDGET_MARGIN_SECS)
            .max(1)
            .to_string(),
        hostname.into(),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RootLayout {
    /// The root filesystem is on a partition of the disk.
    Partition,
    /// The root filesystem is on the whole disk.
    Whole,
    /// Device mapper, LVM, LUKS, md or anything else: not grown by wssp.
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RootFsType {
    Ext4,
    Xfs,
    Btrfs,
    Other,
}

/// What the helper measured after growing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RootRecord {
    pub disk_bytes: u64,
    pub part_end_bytes: u64,
    pub part_bytes: u64,
    pub fstype: RootFsType,
    /// The filesystem's own size (superblock); 0 when unreadable.
    pub fs_bytes: u64,
    pub layout: RootLayout,
    /// `statvfs("/")` total (excludes filesystem overhead).
    pub statvfs_bytes: u64,
}

/// Strictly parse the single stderr record (empty stdout, exit 0). Anything
/// else (including the helper's own `error` record) is `None`.
pub(super) fn parse_root_record(nonce: &str, out: &IncusCommandOutput) -> Option<RootRecord> {
    if out.exit_code != 0 || !out.stdout.is_empty() {
        return None;
    }
    let body = out
        .stderr
        .strip_prefix(&format!("WSSP_ROOT {nonce} "))?
        .strip_suffix('\n')?;
    if body.contains('\n') {
        return None;
    }
    let fields: Vec<&str> = body.split(' ').collect();
    let [disk, part_end, part, fstype, fs, layout, statvfs] = fields[..] else {
        return None;
    };
    let int = |field: &str| -> Option<u64> {
        if field.is_empty() || field.len() > 20 || !field.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        field.parse().ok()
    };
    Some(RootRecord {
        disk_bytes: int(disk)?,
        part_end_bytes: int(part_end)?,
        part_bytes: int(part)?,
        fstype: match fstype {
            "ext4" => RootFsType::Ext4,
            "xfs" => RootFsType::Xfs,
            "btrfs" => RootFsType::Btrfs,
            "other" => RootFsType::Other,
            _ => return None,
        },
        fs_bytes: int(fs)?,
        layout: match layout {
            "partition" => RootLayout::Partition,
            "whole" => RootLayout::Whole,
            "unsupported" => RootLayout::Unsupported,
            _ => return None,
        },
        statvfs_bytes: int(statvfs)?,
    })
}

/// Whether the root filled the sandbox's disk (`expected` bytes). Ok, or the
/// constant diagnostic label of the failed check.
pub(super) fn decide_root(expected: u64, record: Option<RootRecord>) -> Result<(), ReadinessCheck> {
    let Some(r) = record else {
        return Err(ReadinessCheck::NoRecord(ReadinessRecord::Root));
    };
    // Nothing wssp can grow or measure exactly (for device mapper the
    // helper's sizes are the logical device's, not the disk's): accept a
    // root that already uses (nearly) the whole configured disk, as an image
    // registered at its native size does, and refuse one that clearly did
    // not grow.
    if r.layout == RootLayout::Unsupported || r.fstype == RootFsType::Other {
        return if r.statvfs_bytes.saturating_mul(10) >= expected.saturating_mul(9) {
            Ok(())
        } else {
            Err(ReadinessCheck::LayoutUnsupported)
        };
    }
    // The guest sees a disk smaller than the one wssp configured. Never `==`:
    // a storage driver may round a volume up.
    if r.disk_bytes < expected {
        return Err(ReadinessCheck::DiskSmall);
    }
    if r.part_end_bytes > r.disk_bytes || r.part_bytes > r.part_end_bytes {
        return Err(ReadinessCheck::RecordInvalid);
    }
    if r.layout == RootLayout::Partition && r.disk_bytes - r.part_end_bytes > PARTITION_TAIL_MAX {
        return Err(ReadinessCheck::PartitionNotGrown);
    }
    let tail = if r.fstype == RootFsType::Btrfs {
        BTRFS_TAIL_MAX
    } else {
        FS_TAIL_MAX
    };
    if r.fs_bytes == 0 || r.fs_bytes.saturating_add(tail) < r.part_bytes {
        return Err(ReadinessCheck::FsNotGrown);
    }
    Ok(())
}

fn not_grown(check: ReadinessCheck) -> RuntimeError {
    RuntimeError::new(
        SandboxErrorCode::GuestUnavailable,
        format!(
            "guest root did not grow to the sandbox disk ({})",
            check.as_str()
        ),
    )
    .with_readiness_check(check)
}

/// Errors that propagate out of [`IncusClient::guest_root_grow_step_readiness`]
/// instead of collapsing into `None` for [`decide_root`]. Root growth is
/// always strict (create only), so budget-bound or pre-spawn timeouts propagate
/// for `check_readiness` to classify as `agent_timeout`, while an own-deadline
/// hang (`ExecBound::HelperDeadline`) with budget left keeps
/// `root_disk_not_grown` (`no_record`).
pub(super) fn keeps_readiness_exec_error(
    bound: ExecBound,
    not_issued: bool,
    error: &RuntimeError,
) -> bool {
    keeps_readiness_root_helper_error(true, bound, not_issued, error)
}

impl IncusClient {
    /// Readiness-path root-grow helper exec (`kvm.rs:check_readiness`): carries
    /// the shared readiness `wait` budget across preparation (`pre::bound`),
    /// argv budget derivation, and post-spawn execution, decided per
    /// [`decide_root`] against `disk_bytes`. Fence, cancellation, and
    /// budget-bound timeout errors propagate so `check_readiness` classifies
    /// budget exhaustion as `agent_timeout`.
    pub(super) fn guest_root_grow_step_readiness(
        &self,
        bound: &BoundInstance,
        disk_bytes: u64,
        wait: &AgentWait,
    ) -> Result<(), RuntimeError> {
        let nonce = super::client::random_nonce()?;
        let mut exec_bound = ExecBound::Budget;
        let record = match self.exec_root_helper_bounded_readiness_with_argv(
            bound,
            ROOT_GROW_DEADLINE,
            wait,
            &mut exec_bound,
            |deadline| root_grow_argv(&nonce, disk_bytes, deadline, bound.name()),
        ) {
            Ok(out) => parse_root_record(&nonce, &out),
            Err(effect_err) => {
                let not_issued = matches!(effect_err, crate::EffectError::NotIssued(_));
                let error = effect_err.into_error();
                if keeps_readiness_exec_error(exec_bound, not_issued, &error) {
                    return Err(error);
                }
                None
            }
        };
        decide_root(disk_bytes, record).map_err(not_grown)
    }

    /// Recovery-path root-grow helper exec (`kvm.rs:query_sandbox`): no shared
    /// readiness budget. Runs under `ROOT_GROW_DEADLINE.min(self.agent_timeout)`
    /// and preserves recovery semantics (`GuestUnavailable` with
    /// `RootDiskNotGrown` on timeout/failure so interrupted creates trigger
    /// immediate cleanup, and fence/cancellation errors propagated).
    pub(super) fn guest_root_grow_step(
        &self,
        bound: &BoundInstance,
        disk_bytes: u64,
    ) -> Result<(), RuntimeError> {
        let nonce = super::client::random_nonce()?;
        let deadline = ROOT_GROW_DEADLINE.min(self.agent_timeout);
        let argv = root_grow_argv(&nonce, disk_bytes, deadline, bound.name());
        let record = match self.exec_root_helper_bounded(bound, &argv, deadline) {
            Ok(out) => parse_root_record(&nonce, &out),
            Err(error) => {
                let error = error.into_error();
                if keeps_root_helper_code(&error) {
                    return Err(error);
                }
                None
            }
        };
        decide_root(disk_bytes, record).map_err(not_grown)
    }
}

#[cfg(test)]
#[path = "root_grow_tests.rs"]
mod tests;
