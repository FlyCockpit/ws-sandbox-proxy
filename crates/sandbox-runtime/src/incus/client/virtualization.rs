use sandbox_protocol::{ReadinessFailureReason, SandboxErrorCode};

use super::{BoundInstance, IncusClient, METADATA_READINESS, NESTING_OFF_QEMU, ReadinessSpec};
use crate::RuntimeError;

pub(super) const GUEST_KVM_HELPER: &str = include_str!("../nested-virt-helper.py");

fn binding_error() -> RuntimeError {
    RuntimeError::new(
        SandboxErrorCode::IdempotencyConflict,
        "instance nested virtualization requirement differs from its readiness spec",
    )
}

impl IncusClient {
    /// Only instance-local metadata can express the requirement. Images and
    /// profiles cannot opt in. Missing legacy metadata means false; malformed
    /// metadata never does.
    pub(in crate::incus) fn nested_virt_requirement(
        metadata: &serde_json::Value,
    ) -> Result<bool, RuntimeError> {
        let Some(value) = metadata
            .get("config")
            .and_then(|config| config.get(METADATA_READINESS))
        else {
            return Ok(false);
        };
        let spec: ReadinessSpec = serde_json::from_str(value.as_str().ok_or_else(binding_error)?)
            .map_err(|_| binding_error())?;
        if spec.nested_virt && spec.mode != crate::ReadinessMode::Standard {
            return Err(binding_error());
        }
        Ok(spec.nested_virt)
    }

    pub(in crate::incus) fn with_nested_virt_requirement(mut self, required: bool) -> Self {
        self.expected_nested_virt = Some(required);
        self
    }

    pub(in crate::incus) fn with_nested_boot_consent(
        mut self,
        consent: crate::NestedVirtConsent,
    ) -> Self {
        self.nested_virt_consent = Some(consent);
        self
    }

    pub(in crate::incus) fn check_nested_boot(&self) -> Result<(), RuntimeError> {
        if !self
            .nested_virt_consent
            .as_ref()
            .is_some_and(crate::NestedVirtConsent::allowed)
        {
            return Err(RuntimeError::new(
                SandboxErrorCode::UnsupportedCapability,
                "node consent for nested virtualization is unavailable",
            )
            .with_nested_virt_refusal());
        }
        self.nesting_config(true)?;
        Ok(())
    }

    pub(in crate::incus) fn nesting_config(
        &self,
        nested: bool,
    ) -> Result<Option<(&'static str, &'static str)>, RuntimeError> {
        if !nested {
            return Ok(self.nesting_off_config());
        }
        crate::nested_virt_preflight(self.cached_server_version().as_deref()).map_err(
            |reason| {
                RuntimeError::new(
                    SandboxErrorCode::UnsupportedCapability,
                    format!("nested_virt: {reason}"),
                )
                .with_nested_virt_refusal()
            },
        )?;
        Ok(Some(("security.nesting", "true")))
    }

    pub(in crate::incus) fn check_nested_create(
        &self,
        request: &crate::CreateSandboxRequest,
    ) -> Result<(), RuntimeError> {
        if request.nested_virt {
            if request.readiness != crate::ReadinessMode::Standard || request.refused_dns_hints {
                return Err(binding_error());
            }
            self.check_nested_boot()?;
        }
        Ok(())
    }

    pub(in crate::incus) fn check_nested_binding(&self, nested: bool) -> Result<(), RuntimeError> {
        if self
            .expected_nested_virt
            .is_some_and(|expected| expected != nested)
        {
            return Err(binding_error());
        }
        Ok(())
    }

    pub(in crate::incus) fn persisted_nested_virt(
        &self,
        bound: &BoundInstance,
    ) -> Result<bool, RuntimeError> {
        self.refresh_binding(bound)?;
        let nested = Self::nested_virt_requirement(&self.query_instance_metadata(bound.name())?)?;
        self.check_nested_binding(nested)?;
        Ok(nested)
    }

    /// Capture helpers always boot masked and publish with no instance override.
    pub(in crate::incus) fn verify_capture_nesting(
        &self,
        name: &str,
        publishing: bool,
    ) -> Result<(), RuntimeError> {
        super::validate_incus_identifier(name, "capture instance")?;
        let metadata = self.query_raw(&super::with_query_params(
            &format!("/1.0/instances/{}", super::percent_encode(name)),
            &[("project", &self.project)],
        ))?;
        let config = metadata
            .get("expanded_config")
            .or_else(|| metadata.get("config"))
            .and_then(serde_json::Value::as_object)
            .ok_or_else(binding_error)?;
        let expected = if publishing {
            None
        } else {
            self.nesting_off_config()
        };
        for key in ["security.nesting", "raw.qemu"] {
            let actual = config.get(key).and_then(serde_json::Value::as_str);
            let wanted = expected
                .filter(|(setting, _)| *setting == key)
                .map(|(_, value)| value);
            if !publishing
                && key == "raw.qemu"
                && cfg!(target_arch = "x86_64")
                && actual == Some(NESTING_OFF_QEMU)
            {
                continue;
            }
            if actual != wanted || (config.contains_key(key) && actual.is_none()) {
                return Err(RuntimeError::new(
                    SandboxErrorCode::ImageRejected,
                    "capture virtualization policy could not be verified",
                ));
            }
        }
        Ok(())
    }

    pub(in crate::incus) fn verify_virtualization_policy(
        &self,
        bound: &BoundInstance,
    ) -> Result<bool, RuntimeError> {
        let nested = self.persisted_nested_virt(bound)?;
        let metadata = self.query_instance_metadata(bound.name())?;
        let config = metadata
            .get("expanded_config")
            .or_else(|| metadata.get("config"))
            .and_then(serde_json::Value::as_object)
            .ok_or_else(binding_error)?;
        if !nested {
            // Running legacy VMs keep their CPU flags until the next cold
            // start, which audits and installs the current mask.
            let unsafe_raw = config.get("raw.qemu").is_some_and(|value| {
                !cfg!(target_arch = "x86_64") || value.as_str() != Some(NESTING_OFF_QEMU)
            });
            if unsafe_raw
                || config
                    .get("security.nesting")
                    .is_some_and(|value| value.as_str() != Some("false"))
            {
                return Err(RuntimeError::new(
                    SandboxErrorCode::GuestUnavailable,
                    "guest virtualization mask could not be verified; stop the instance before retrying",
                )
                .with_readiness_reason(ReadinessFailureReason::GuestCheck));
            }
            return Ok(false);
        }
        if config
            .get("security.nesting")
            .and_then(serde_json::Value::as_str)
            != Some("true")
            || config.contains_key("raw.qemu")
        {
            return Err(binding_error());
        }
        Ok(true)
    }

    /// Per-boot device ownership, never account/group or image changes. The
    /// helper proves KVM_GET_API_VERSION as the guest uid without extra groups.
    pub(in crate::incus) fn guest_nested_virt_step(
        &self,
        bound: &BoundInstance,
    ) -> Result<(), RuntimeError> {
        if !self.verify_virtualization_policy(bound)? {
            return Ok(());
        }
        let nonce = super::random_nonce()?;
        let argv = vec![
            "python3".into(),
            "-I".into(),
            "-S".into(),
            "-B".into(),
            "-c".into(),
            GUEST_KVM_HELPER.into(),
            nonce.clone(),
            self.guest.guest_uid.to_string(),
            self.guest.guest_gid.to_string(),
        ];
        let out = self
            .exec_root_helper_bounded(
                bound,
                &argv,
                self.agent_timeout.min(std::time::Duration::from_secs(10)),
            )
            .map_err(crate::EffectError::into_error)?;
        if out.exit_code != 0
            || !out.stdout.is_empty()
            || out.stderr != format!("WSSP_KVM {nonce} ready\n")
        {
            return Err(RuntimeError::new(
                SandboxErrorCode::GuestUnavailable,
                "guest KVM access unavailable",
            )
            .with_readiness_reason(ReadinessFailureReason::GuestCheck));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::incus::shim_tests::{create_req, runtime_for};

    #[test]
    fn launch_audit_requires_exact_native_config_and_matching_requirement() {
        let (runtime, log) = runtime_for("fix6_new_ready");
        let request = create_req();
        runtime.create_bound(&request).unwrap();
        let client = runtime.client();
        client
            .record_server_version(&serde_json::json!({"environment": {"server_version": "7.7"}}));
        let config = log.parent().unwrap().join("config");
        let _ = std::fs::remove_file(config.join("raw.qemu"));
        let spec = |nested| {
            serde_json::to_string(&ReadinessSpec {
                guest: request.guest.clone(),
                architecture: "x86_64".into(),
                mode: crate::ReadinessMode::Standard,
                privilege: Default::default(),
                nested_virt: nested,
                root_disk_bytes: None,
            })
            .unwrap()
        };
        for nested in [false, true] {
            std::fs::write(config.join(METADATA_READINESS), spec(nested)).unwrap();
            for value in ["false", "true", "1", "TRUE", ""] {
                std::fs::write(config.join("security.nesting"), value).unwrap();
                let result = client.verify_launch_config(&request.instance_name, request.vm_size);
                let expected = if nested { "true" } else { "false" };
                assert_eq!(
                    result.is_ok(),
                    value == expected && (!nested || cfg!(target_arch = "x86_64")),
                    "{nested} {value}"
                );
            }
        }
        std::fs::write(config.join("security.nesting"), "true").unwrap();
        let mut mismatched = client.clone();
        mismatched.expected_nested_virt = Some(false);
        assert!(
            mismatched
                .verify_launch_config(&request.instance_name, request.vm_size)
                .is_err()
        );
        // An opt-in never accepts the old QEMU override, even its exact mask.
        std::fs::write(config.join("raw.qemu"), NESTING_OFF_QEMU).unwrap();
        assert!(
            client
                .verify_launch_config(&request.instance_name, request.vm_size)
                .is_err()
        );
        std::fs::remove_file(config.join("raw.qemu")).unwrap();
        std::fs::remove_file(config.join("security.nesting")).unwrap();
        assert!(
            client
                .verify_launch_config(&request.instance_name, request.vm_size)
                .is_err()
        );
        // An image/profile alone cannot set either the requirement or grant.
        std::fs::remove_file(config.join(METADATA_READINESS)).unwrap();
        std::fs::write(config.join("security.nesting"), "true").unwrap();
        assert!(
            client
                .verify_launch_config(&request.instance_name, request.vm_size)
                .is_err()
        );
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn non_opted_guest_never_gets_a_device_grant() {
        let (runtime, log) = runtime_for("fix6_new_ready");
        let request = create_req();
        runtime.create_bound(&request).unwrap();
        let client = runtime.client();
        let bound = client
            .bind_instance(
                &request.instance_name,
                &request.sandbox_id,
                &request.template_digest,
                Some(&request.idempotency_key),
            )
            .unwrap();
        std::fs::write(&log, "").unwrap();
        client.guest_nested_virt_step(&bound).unwrap();
        let config = log.parent().unwrap().join("config");
        for key in ["security.nesting", "raw.qemu"] {
            let _ = std::fs::remove_file(config.join(key));
        }
        // A legacy running guest can reconnect before it gets its first mask.
        client.guest_nested_virt_step(&bound).unwrap();
        // An existing QEMU mask remains valid after the Incus upgrade.
        std::fs::write(config.join("raw.qemu"), NESTING_OFF_QEMU).unwrap();
        client
            .record_server_version(&serde_json::json!({"environment": {"server_version": "7.7"}}));
        client.guest_nested_virt_step(&bound).unwrap();
        // Temporary version lookup loss cannot invalidate a native mask either.
        std::fs::remove_file(config.join("raw.qemu")).unwrap();
        std::fs::write(config.join("security.nesting"), "false").unwrap();
        client.record_server_version(&serde_json::json!({}));
        client.guest_nested_virt_step(&bound).unwrap();
        assert!(
            !std::fs::read_to_string(log)
                .unwrap()
                .lines()
                .any(|line| line.starts_with("exec "))
        );
    }

    #[test]
    fn cold_start_rechecks_preflight_before_any_effect() {
        let (runtime, log) = runtime_for("fix6_new_ready");
        let request = create_req();
        runtime.create_bound(&request).unwrap();
        let client = runtime.client();
        let bind = || {
            client
                .bind_instance(
                    &request.instance_name,
                    &request.sandbox_id,
                    &request.template_digest,
                    Some(&request.idempotency_key),
                )
                .unwrap()
        };
        client.stop_force(&bind()).unwrap();
        let bound = bind();
        assert!(bound.is_stopped());
        let config = log.parent().unwrap().join("config");
        let mut spec: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(config.join(METADATA_READINESS)).unwrap(),
        )
        .unwrap();
        spec["nested_virt"] = true.into();
        std::fs::write(config.join(METADATA_READINESS), spec.to_string()).unwrap();
        std::fs::write(config.join("security.nesting"), "true").unwrap();
        client
            .record_server_version(&serde_json::json!({"environment": {"server_version": "7.2"}}));
        std::fs::write(&log, "").unwrap();
        let error = client.start_bound(&bound, request.vm_size).unwrap_err();
        assert_eq!(error.code, SandboxErrorCode::UnsupportedCapability);
        let calls = std::fs::read_to_string(log).unwrap();
        assert!(!calls.lines().any(|line| line.starts_with("start ")));
        assert!(!calls.lines().any(|line| line.starts_with("config set ")));
    }

    #[test]
    fn malformed_specs_and_build_opt_ins_refuse_closed() {
        for spec in ["{}", "null", "{", "true"] {
            assert!(
                IncusClient::nested_virt_requirement(
                    &serde_json::json!({"config": {(METADATA_READINESS): spec}})
                )
                .is_err()
            );
        }
        assert!(!IncusClient::nested_virt_requirement(&serde_json::json!({"config": {}})).unwrap());
        let client = IncusClient::new("unused", "default");
        let mut request = create_req();
        request.nested_virt = true;
        request.readiness = crate::ReadinessMode::BuildBootstrap;
        assert_eq!(
            client.check_nested_create(&request).unwrap_err().code,
            SandboxErrorCode::IdempotencyConflict
        );
        request.readiness = crate::ReadinessMode::Standard;
        request.refused_dns_hints = true;
        assert_eq!(
            client.check_nested_create(&request).unwrap_err().code,
            SandboxErrorCode::IdempotencyConflict
        );
        request.refused_dns_hints = false;
        assert_eq!(
            client.check_nested_create(&request).unwrap_err().code,
            SandboxErrorCode::UnsupportedCapability
        );
    }

    #[test]
    fn nested_virt_boot_refuses_if_node_consent_was_withdrawn() {
        let mut client = IncusClient::new("unused", "default");
        client.nested_virt_consent = Some(crate::NestedVirtConsent::new(|| false));
        let error = client.check_nested_boot().unwrap_err();
        assert_eq!(error.code, SandboxErrorCode::UnsupportedCapability);
        assert_eq!(
            error
                .wire_reason()
                .and_then(sandbox_protocol::ProtocolErrorReason::nested_virt),
            Some(sandbox_protocol::NestedVirtRefusalReason::NestedVirt)
        );
    }

    #[test]
    fn guest_action_only_changes_the_volatile_device_and_proves_uid_access() {
        // No live device or guest: mock every OS action used by the fixed helper.
        let harness = r#"
import io, os, stat, sys, types
source, case = sys.argv[1:]
calls = []
identity = [0, 0]
def record(name, *args):
    calls.append((name, *args))
def device_open(path, flags):
    assert path == '/dev/kvm' and flags & os.O_NOFOLLOW
    record('open', *identity)
    if case == 'missing':
        raise FileNotFoundError()
    return 42
def device_stat(fd):
    return types.SimpleNamespace(st_mode=stat.S_IFREG if case == 'regular' else stat.S_IFCHR,
        st_rdev=os.makedev(10, 231 if case == 'wrong_device' else 232))
def mount_stat(path):
    return types.SimpleNamespace(st_dev=1 if case == 'persistent' or path == '/' else 2)
fake = types.SimpleNamespace(O_RDWR=os.O_RDWR, O_NOFOLLOW=os.O_NOFOLLOW,
    O_CLOEXEC=os.O_CLOEXEC, O_NONBLOCK=os.O_NONBLOCK, major=os.major, minor=os.minor,
    open=device_open, fstat=device_stat, stat=mount_stat,
    fchown=lambda *a: record('chown', *a), fchmod=lambda *a: record('chmod', *a),
    close=lambda *a: record('close', *a), setgroups=lambda a: record('groups', a),
    setgid=lambda gid: identity.__setitem__(1, gid), setuid=lambda uid: identity.__setitem__(0, uid))
def ioctl(fd, request, arg):
    assert identity == [1000, 1000] and request == 0xAE00
    return 11 if case == 'ioctl_failure' else 12
sys.modules['os'] = fake
sys.modules['fcntl'] = types.SimpleNamespace(ioctl=ioctl)
sys.argv = ['helper', 'nonce', '1000', '1000']
output = io.StringIO()
sys.stderr = output
failed = False
try:
    exec(compile(source, 'nested-virt-helper', 'exec'), {})
except (OSError, SystemExit):
    failed = True
assert failed == (case != 'ok'), (case, calls)
if case == 'ok':
    assert output.getvalue() == 'WSSP_KVM nonce ready\n'
    assert ('chown', 42, 1000, 1000) in calls and ('chmod', 42, 0o600) in calls
    assert ('groups', []) in calls and ('open', 1000, 1000) in calls
else:
    assert output.getvalue() == ''
if case in ('persistent', 'regular', 'wrong_device', 'missing'):
    assert not any(call[0] in ('chown', 'chmod') for call in calls)
"#;
        for case in [
            "ok",
            "missing",
            "regular",
            "wrong_device",
            "persistent",
            "ioctl_failure",
        ] {
            let output = std::process::Command::new("python3")
                .args(["-I", "-S", "-B", "-c", harness, GUEST_KVM_HELPER, case])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{case}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}
