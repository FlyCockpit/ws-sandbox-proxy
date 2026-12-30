use sandbox_protocol::SandboxErrorCode;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{code}: {message}")]
pub struct RuntimeError {
    pub code: SandboxErrorCode,
    pub message: String,
    evidence: RuntimeEvidence,
    failure: Option<sandbox_protocol::results::Failure>,
    storage_reason: Option<sandbox_protocol::capacity_v11::StorageReason>,
    /// Typed egress refusal reason (docs/guide/network.md#refusal-reasons): the
    /// daemon maps it onto the wire `details.reason`, never message text.
    egress_refusal: Option<EgressRefusal>,
    /// A typed launch diagnostic, paired with its wire error code.
    launch_reason: Option<sandbox_protocol::ProtocolErrorReason>,
    /// A constant diagnostic label (never guest or host text), safe to log.
    diagnostic: Option<&'static str>,
    readiness_check: Option<sandbox_protocol::ReadinessCheck>,
    /// Host facts of a `vm_not_running` readiness failure, safe to log.
    not_running: Option<Box<NotRunningDetail>>,
}

/// Host facts of a `vm_not_running` readiness failure: which readiness path
/// saw the VM out of Running, the last Incus status read and how long ago the
/// VM was last seen Running. Never guest output; the status name is reduced
/// to at most 16 ASCII alphanumerics. Its `Display` is the operator log form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotRunningDetail {
    path: &'static str,
    status: Option<(String, u64)>,
    last_running_ms: Option<u128>,
}

impl NotRunningDetail {
    pub fn new(
        path: &'static str,
        status: Option<(&str, u64)>,
        last_running: Option<std::time::Duration>,
    ) -> Self {
        let status = status.map(|(name, code)| {
            let label: String = name
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .take(16)
                .collect();
            let label = if label.is_empty() {
                "unknown".to_string()
            } else {
                label
            };
            (label, code)
        });
        Self {
            path,
            status,
            last_running_ms: last_running.map(|elapsed| elapsed.as_millis()),
        }
    }
}

impl std::fmt::Display for NotRunningDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "readiness path {}, observed status ", self.path)?;
        match &self.status {
            Some((name, code)) => write!(f, "{name}/{code}")?,
            None => f.write_str("none")?,
        }
        match self.last_running_ms {
            Some(ms) => write!(f, ", last seen Running {ms} ms ago"),
            None => f.write_str(", last seen Running never"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuntimeEvidence {
    Ordinary,
    EnforcementInconclusive,
    /// Inconclusive BECAUSE a managed DNS refresh is owed (C58 NEW-1): the
    /// one refusal cause the owed refresh itself may clear.
    RefreshOwed,
}

impl RuntimeError {
    pub fn guest_python3_missing() -> Self {
        Self::new(
            SandboxErrorCode::GuestUnavailable,
            "guest_python3_missing: the guest has no python3 on PATH; wssp's guest helpers need it. Install python3 in the image.",
        )
        .with_readiness_check(sandbox_protocol::ReadinessCheck::Python3Missing)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn command(mut self, effect: sandbox_protocol::results::FailureEffect) -> Self {
        self.failure = Some(sandbox_protocol::results::Failure {
            reason: None,
            resource: sandbox_protocol::results::FailureResource::Command,
            effect,
        });
        self
    }

    pub fn new(code: SandboxErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            evidence: RuntimeEvidence::Ordinary,
            failure: None,
            storage_reason: None,
            egress_refusal: None,
            launch_reason: None,
            diagnostic: None,
            readiness_check: None,
            not_running: None,
        }
    }

    /// Host facts of a `vm_not_running` readiness failure, for operator logs.
    pub fn not_running_detail(&self) -> Option<&NotRunningDetail> {
        self.not_running.as_deref()
    }
    pub fn with_not_running_detail(mut self, detail: Option<NotRunningDetail>) -> Self {
        self.not_running = detail.map(Box::new);
        self
    }

    /// A constant label naming why this error happened, for operator logs.
    pub fn diagnostic(&self) -> Option<&'static str> {
        self.diagnostic
    }
    /// Attach a constant log-only label (never guest or host text). Same
    /// channel as [`Self::with_readiness_check`]: it never changes the wire
    /// error, the journal receipt or any classification.
    pub fn with_diagnostic(mut self, label: &'static str) -> Self {
        self.diagnostic = Some(label);
        self
    }

    pub fn egress_refusal(&self) -> Option<EgressRefusal> {
        self.egress_refusal
    }
    /// The typed wire reason, if it pairs with this error code.
    pub fn wire_reason(&self) -> Option<sandbox_protocol::ProtocolErrorReason> {
        self.egress_refusal
            .and_then(EgressRefusal::wire_reason)
            .map(sandbox_protocol::ProtocolErrorReason::from)
            .or(self.launch_reason)
            .filter(|reason| reason.fits(self.code))
    }
    pub fn readiness_reason(&self) -> Option<sandbox_protocol::ReadinessFailureReason> {
        self.launch_reason
            .and_then(sandbox_protocol::ProtocolErrorReason::readiness)
    }
    /// A readiness label, its reason and its diagnostic have one typed source.
    pub fn with_readiness_check(mut self, check: sandbox_protocol::ReadinessCheck) -> Self {
        self.launch_reason = Some(check.reason().into());
        self.diagnostic = Some(check.as_str());
        self.readiness_check = Some(check);
        self
    }
    pub fn readiness_check(&self) -> Option<sandbox_protocol::ReadinessCheck> {
        self.readiness_check.filter(|check| {
            self.code == SandboxErrorCode::GuestUnavailable
                && self
                    .readiness_reason()
                    .is_some_and(|reason| check.fits(reason))
        })
    }
    pub(crate) fn with_readiness_reason(
        mut self,
        reason: sandbox_protocol::ReadinessFailureReason,
    ) -> Self {
        if let Some(check) = self.readiness_check {
            self.readiness_check = check.for_reason(reason);
            if self.readiness_check.is_none() {
                self.diagnostic = None;
            }
        }
        self.launch_reason = Some(reason.into());
        self
    }
    #[cfg(target_os = "linux")]
    pub(crate) fn with_nested_virt_refusal(mut self) -> Self {
        self.launch_reason = Some(sandbox_protocol::NestedVirtRefusalReason::NestedVirt.into());
        self
    }
    pub(crate) fn with_egress_refusal(mut self, reason: EgressRefusal) -> Self {
        self.egress_refusal = Some(reason);
        self
    }

    pub fn storage_reason(&self) -> Option<sandbox_protocol::capacity_v11::StorageReason> {
        self.storage_reason.clone()
    }
    pub(crate) fn storage_missing(mut self) -> Self {
        self.storage_reason = Some(sandbox_protocol::capacity_v11::StorageReason::Missing);
        self
    }

    pub fn failure(&self) -> Option<&sandbox_protocol::results::Failure> {
        self.failure.as_ref()
    }

    pub(crate) fn filesystem(mut self, effect: sandbox_protocol::results::FailureEffect) -> Self {
        self.failure = Some(sandbox_protocol::results::Failure {
            reason: None,
            resource: sandbox_protocol::results::FailureResource::Filesystem,
            effect,
        });
        self
    }
    pub(crate) fn uncertain(mut self) -> Self {
        if let Some(failure) = &mut self.failure {
            failure.effect = sandbox_protocol::results::FailureEffect::Unknown;
        }
        self
    }

    /// Unavailable policy evidence is never a cleanup-authorizing guest failure.
    /// Keep this typed through helper/effect/readiness wrappers, not message matching.
    pub(crate) fn enforcement_inconclusive(mut self) -> Self {
        if self.evidence != RuntimeEvidence::RefreshOwed {
            self.evidence = RuntimeEvidence::EnforcementInconclusive;
        }
        if self.code == SandboxErrorCode::GuestUnavailable {
            self.code = SandboxErrorCode::Internal;
        }
        self
    }

    pub(crate) fn is_enforcement_inconclusive(&self) -> bool {
        matches!(
            self.evidence,
            RuntimeEvidence::EnforcementInconclusive | RuntimeEvidence::RefreshOwed
        )
    }

    /// Inconclusive evidence whose cause is an owed DNS refresh (C58
    /// G1-R1-3). Never cleanup-authorizing, like every inconclusive error.
    pub(crate) fn refresh_owed(mut self) -> Self {
        self.evidence = RuntimeEvidence::RefreshOwed;
        if self.code == SandboxErrorCode::GuestUnavailable {
            self.code = SandboxErrorCode::Internal;
        }
        self
    }

    pub(crate) fn is_refresh_owed(&self) -> bool {
        self.evidence == RuntimeEvidence::RefreshOwed
    }
}

/// Typed egress refusal reasons (§1.4, §1.5, §2.1). Carried on the runtime
/// error; the daemon maps them onto the wire `details.reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressRefusal {
    /// The node's egress guard is missing, unhealthy, outdated, its lease
    /// expired, or it does not cover this sandbox's bridge. Retryable.
    GuardUnavailable,
    /// An open-mode sandbox on a node whose owner does not allow open egress
    /// for other users' sandboxes. Terminal for the sandbox.
    OpenEgressNotPermitted,
    /// The compiled ACL body exceeds its bound (m12).
    PolicyTooLarge,
    /// A DNS refresh whose recompiled ACL body would exceed the byte budget
    /// was not published: the last-good rules stay (fails narrow).
    RefreshOverBudget,
}

impl EgressRefusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GuardUnavailable => "egress_guard_unavailable",
            Self::OpenEgressNotPermitted => "open_egress_not_permitted",
            Self::PolicyTooLarge => "egress_policy_too_large",
            Self::RefreshOverBudget => "egress_refresh_over_budget",
        }
    }

    /// The typed wire reason (`details.reason` with `unsupported_capability`).
    /// The size refusals travel as their code alone.
    pub fn wire_reason(self) -> Option<sandbox_protocol::EgressRefusalReason> {
        match self {
            Self::GuardUnavailable => {
                Some(sandbox_protocol::EgressRefusalReason::EgressGuardUnavailable)
            }
            Self::OpenEgressNotPermitted => {
                Some(sandbox_protocol::EgressRefusalReason::OpenEgressNotPermitted)
            }
            Self::PolicyTooLarge | Self::RefreshOverBudget => None,
        }
    }

    pub fn error(self, message: impl Into<String>) -> RuntimeError {
        let code = match self {
            Self::GuardUnavailable | Self::OpenEgressNotPermitted => {
                SandboxErrorCode::UnsupportedCapability
            }
            Self::PolicyTooLarge | Self::RefreshOverBudget => SandboxErrorCode::RequestTooLarge,
        };
        RuntimeError::new(code, message).with_egress_refusal(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_checks_derive_reason_and_diagnostic_and_clear_on_reclassification() {
        use sandbox_protocol::{ReadinessCheck as C, ReadinessFailureReason as R};
        for check in C::ALL {
            let error = RuntimeError::new(SandboxErrorCode::GuestUnavailable, "private")
                .with_readiness_check(check);
            assert_eq!(error.readiness_reason(), Some(check.reason()));
            assert_eq!(error.readiness_check(), Some(check));
            assert_eq!(error.diagnostic(), Some(check.as_str()));
            let error = error.with_readiness_reason(R::AgentTimeout);
            assert_eq!(error.readiness_check(), None);
            assert_eq!(error.diagnostic(), None);
        }
        assert_eq!(
            RuntimeError::new(SandboxErrorCode::Internal, "private")
                .with_readiness_check(C::SshdInactive)
                .readiness_check(),
            None
        );
        assert_eq!(
            RuntimeError::new(SandboxErrorCode::GuestUnavailable, "private")
                .with_diagnostic("retirement_verdict")
                .readiness_check(),
            None
        );
    }

    #[test]
    fn inconclusive_evidence_never_carries_cleanup_authority() {
        for code in [
            SandboxErrorCode::Internal,
            SandboxErrorCode::Timeout,
            SandboxErrorCode::Cancelled,
            SandboxErrorCode::Transport,
            SandboxErrorCode::GuestUnavailable,
        ] {
            let error = RuntimeError::new(code, "unavailable evidence").enforcement_inconclusive();
            assert!(error.is_enforcement_inconclusive());
            assert_ne!(error.code, SandboxErrorCode::GuestUnavailable);
            assert_eq!(
                error.code,
                if code == SandboxErrorCode::GuestUnavailable {
                    SandboxErrorCode::Internal
                } else {
                    code
                }
            );
        }
    }
}
