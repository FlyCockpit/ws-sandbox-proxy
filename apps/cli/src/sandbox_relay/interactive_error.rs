//! Diagnostics shared by terminal and channel exits; never custody evidence.
use sandbox_protocol::{ProtocolErrorDetail, ReadinessCheck, SandboxErrorCode};
use sandbox_runtime::RuntimeError;

use super::supervisor::DispatchError;

pub(super) fn error(code: SandboxErrorCode, message: impl Into<String>) -> ProtocolErrorDetail {
    ProtocolErrorDetail {
        code: code.into(),
        message: message.into(),
        reason: None,
        check: None,
        operation_id: None,
        sandbox_id: None,
    }
}

/// Only fitting typed diagnostics survive; runtime text never selects a notice.
pub(super) fn from_runtime(error: &RuntimeError, fallback: &str) -> ProtocolErrorDetail {
    let mut detail = DispatchError {
        code: error.code.into(),
        message: fallback.to_string(),
        reason: error.wire_reason(),
        check: error.readiness_check(),
    }
    .to_protocol_error();
    if detail.check == Some(ReadinessCheck::Python3Missing) {
        detail.message = RuntimeError::guest_python3_missing().message;
    }
    detail
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interactive_runtime_conversion_keeps_only_fitting_diagnostics_and_fixed_messages() {
        for check in [ReadinessCheck::Python3Missing, ReadinessCheck::SshdInactive] {
            let mut error = RuntimeError::new(SandboxErrorCode::GuestUnavailable, "PRIVATE TEXT")
                .with_readiness_check(check);
            let detail = from_runtime(&error, "setup failed");
            assert_eq!(detail.check, Some(check));
            assert_eq!(
                detail.reason.and_then(|reason| reason.readiness()),
                Some(check.reason())
            );
            assert!(!detail.message.contains("PRIVATE TEXT"));
            if check == ReadinessCheck::Python3Missing {
                assert_eq!(
                    detail.message,
                    RuntimeError::guest_python3_missing().message
                );
            } else {
                assert_eq!(detail.message, "setup failed");
            }
            error.code = SandboxErrorCode::Internal;
            let invalid = from_runtime(&error, "setup failed");
            assert!(invalid.reason.is_none());
            assert!(invalid.check.is_none());
            assert_eq!(invalid.message, "setup failed");
        }
        let legacy = from_runtime(
            &RuntimeError::new(SandboxErrorCode::GuestUnavailable, "python3 is missing"),
            "setup failed",
        );
        assert!(legacy.reason.is_none());
        assert!(legacy.check.is_none());
        assert_eq!(legacy.message, "setup failed");
    }
}
