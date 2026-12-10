//! SSH identity as a READY precondition on images that run without
//! cloud-init. wssp-produced images carry the `/etc/cloud/cloud-init.disabled`
//! marker and no Incus templates, so nothing but readiness gives a sandbox its
//! SSH host keys: the root-grow helper's identity step creates them best
//! effort (capped, docs/operations/templates.md#capture). This step, after
//! it, runs the daemon's fixed `ssh-ready-helper.py` as guest root, which
//! finishes and verifies that work: the three host key pairs complete and
//! parseable, and every sshd unit enabled at boot active. A create whose
//! guest is still short of that when the helper's budget ends fails
//! `guest_unavailable` with reason `ssh_identity_incomplete` (the VM is
//! destroyed like any create readiness failure).
//!
//! - Only for images with the marker: any other image (cloud-init enabled,
//!   an upstream or pre-marker revision) reports `skip` and is untouched.
//! - Create only (and the allocation recovery of a create), never in the
//!   bootstrap readiness of a build VM: keys persist on the disk after it.
//! - Hygiene, not a security control: the record is guest-attested.
//! - The argv is constants, a nonce and an integer; the record is constant
//!   tokens only, never guest text.
use std::time::Duration;

#[cfg(test)]
use sandbox_protocol::ReadinessFailureReason;
use sandbox_protocol::{ReadinessCheck, ReadinessRecord, SandboxErrorCode};

use super::client::{
    AgentWait, BoundInstance, ExecBound, IncusClient, IncusCommandOutput,
    keeps_readiness_root_helper_error, keeps_root_helper_code,
};
use crate::error::RuntimeError;

/// The helper source, pushed per exec (never an in-image copy).
pub(super) const SSH_READY_HELPER: &str = include_str!("ssh-ready-helper.py");
/// One helper exec: key generation and an sshd (re)start normally take a
/// second or two; the helper polls until then, within this bound and the
/// readiness budget.
pub(super) const SSH_READY_DEADLINE: Duration = Duration::from_secs(90);
/// Seconds of the exec deadline the helper leaves unused, so its record
/// always arrives before the daemon stops waiting.
const BUDGET_MARGIN_SECS: u64 = 5;

/// `python3 -I -S -B -c <helper> check <nonce> <budget-seconds>`, every field
/// host-derived.
pub(super) fn ssh_ready_argv(nonce: &str, deadline: Duration) -> Vec<String> {
    vec![
        "python3".into(),
        "-I".into(),
        "-S".into(),
        "-B".into(),
        "-c".into(),
        SSH_READY_HELPER.into(),
        "check".into(),
        nonce.into(),
        deadline
            .as_secs()
            .saturating_sub(BUDGET_MARGIN_SECS)
            .max(1)
            .to_string(),
    ]
}

/// What the helper reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SshState {
    /// No cloud-init-off marker: not wssp's to check.
    Skip,
    /// Marker, but no sshd installed or enabled.
    NoSshd,
    Ok,
    /// A host key pair is missing, incomplete or unparseable.
    Keys,
    /// An sshd unit enabled at boot is not active.
    Sshd,
    /// The budget ended before any check observed the guest.
    Late,
    /// The helper's own check failed.
    Error,
}

/// Strictly parse the single stderr record (empty stdout, exit 0).
pub(super) fn parse_ssh_record(nonce: &str, out: &IncusCommandOutput) -> Option<SshState> {
    if out.exit_code != 0 || !out.stdout.is_empty() {
        return None;
    }
    let body = out
        .stderr
        .strip_prefix(&format!("WSSP_SSH {nonce} "))?
        .strip_suffix('\n')?;
    Some(match body {
        "skip" => SshState::Skip,
        "none" => SshState::NoSshd,
        "ok" => SshState::Ok,
        "keys" => SshState::Keys,
        "sshd" => SshState::Sshd,
        "late" => SshState::Late,
        "error" => SshState::Error,
        _ => return None,
    })
}

/// Ok, or the constant diagnostic label of the failed check.
pub(super) fn decide_ssh(record: Option<SshState>) -> Result<(), ReadinessCheck> {
    match record {
        Some(SshState::Skip | SshState::NoSshd | SshState::Ok) => Ok(()),
        Some(SshState::Keys) => Err(ReadinessCheck::HostKeys),
        Some(SshState::Sshd) => Err(ReadinessCheck::SshdInactive),
        Some(SshState::Late) => Err(ReadinessCheck::NoObservation),
        Some(SshState::Error) => Err(ReadinessCheck::CheckFailed),
        None => Err(ReadinessCheck::NoRecord(ReadinessRecord::Ssh)),
    }
}

fn incomplete(check: ReadinessCheck) -> RuntimeError {
    RuntimeError::new(
        SandboxErrorCode::GuestUnavailable,
        format!(
            "guest SSH host keys or sshd were not ready ({})",
            check.as_str()
        ),
    )
    .with_readiness_check(check)
}

impl IncusClient {
    /// Readiness-path check (`kvm.rs:check_readiness`, create only): carries
    /// the shared readiness `wait` budget across preparation and execution
    /// like the root growth. Fence, cancellation and budget-bound timeouts
    /// propagate, and so does a readiness budget that ended before the
    /// helper observed anything (`late`): both are `agent_timeout`. A helper
    /// that observed keys or sshd still short when its budget ended, or hung
    /// past its own deadline with budget left, is `ssh_identity_incomplete`.
    pub(super) fn guest_ssh_ready_step_readiness(
        &self,
        bound: &BoundInstance,
        wait: &AgentWait,
    ) -> Result<(), RuntimeError> {
        let nonce = super::client::random_nonce()?;
        let mut exec_bound = ExecBound::Budget;
        let record = match self.exec_root_helper_bounded_readiness_with_argv(
            bound,
            SSH_READY_DEADLINE,
            wait,
            &mut exec_bound,
            |deadline| ssh_ready_argv(&nonce, deadline),
        ) {
            Ok(out) => parse_ssh_record(&nonce, &out),
            Err(effect_err) => {
                let not_issued = matches!(effect_err, crate::EffectError::NotIssued(_));
                let error = effect_err.into_error();
                if keeps_readiness_root_helper_error(true, exec_bound, not_issued, &error) {
                    return Err(error);
                }
                None
            }
        };
        if record == Some(SshState::Late) && exec_bound == ExecBound::Budget {
            return Err(self.agent_budget_spent(wait.deadline_error(bound.name())));
        }
        decide_ssh(record).map_err(incomplete)
    }

    /// Recovery-path check (`kvm.rs:query_sandbox` with a create key): no
    /// shared readiness budget; runs under
    /// `SSH_READY_DEADLINE.min(self.agent_timeout)`. A timeout or failure is
    /// `ssh_identity_incomplete` (an interrupted create is cleaned up), and
    /// fence/cancellation codes propagate.
    pub(super) fn guest_ssh_ready_step(&self, bound: &BoundInstance) -> Result<(), RuntimeError> {
        let nonce = super::client::random_nonce()?;
        let deadline = SSH_READY_DEADLINE.min(self.agent_timeout);
        let argv = ssh_ready_argv(&nonce, deadline);
        let record = match self.exec_root_helper_bounded(bound, &argv, deadline) {
            Ok(out) => parse_ssh_record(&nonce, &out),
            Err(error) => {
                let error = error.into_error();
                if keeps_root_helper_code(&error) {
                    return Err(error);
                }
                None
            }
        };
        decide_ssh(record).map_err(incomplete)
    }
}

#[cfg(test)]
#[path = "ssh_ready_tests.rs"]
mod tests;
