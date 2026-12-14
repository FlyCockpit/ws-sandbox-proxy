//! Capability and inventory types exchanged during `hello`.

use serde::{Deserialize, Serialize};

use crate::version::SANDBOX_RELAY_PROTOCOL_VERSION;
use crate::{SANDBOX_BINARY_CHUNK_MAX_BYTES, SANDBOX_STREAM_WINDOW_CHUNKS};

/// Observational reconciler health, NOT packet evidence or dispatch authority.
/// Counts cover the current lease set; pending entries have not been inspected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyReconcilerHealth {
    pub enabled: bool,
    pub last_pass_unix_ms: u64,
    pub verified: u32,
    pub drift: u32,
    pub inconclusive: u32,
    pub foreign: u32,
    pub absent: u32,
    pub pending: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeKind {
    Fake,
    IncusKvm,
    Unsupported,
}

/// Why the node cannot admit nested virtualization. Discovery only; launch
/// admission repeats consent and runtime preflight locally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NestedVirtReason {
    NodePolicy,
    RuntimeUnsupported,
    KernelDisabled,
}

impl NestedVirtReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NodePolicy => "node_policy",
            Self::RuntimeUnsupported => "runtime_unsupported",
            Self::KernelDisabled => "kernel_disabled",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonCapabilities {
    pub protocol_version: String,
    pub binary_frames: bool,
    pub cancellation: bool,
    pub operation_wal: bool,
    pub host_inventory: bool,
    pub max_binary_chunk_bytes: usize,
    pub stream_window_chunks: usize,
    pub runtime_kind: RuntimeKind,
    /// M5 (C34): the host enforces recorded sandbox egress policies
    /// (deny-default). `false` until the runtime enforcement chunks land.
    pub egress_policy: bool,
    /// C52: the runtime can open guest terminals (`pty_capability`). The
    /// server opens a guest terminal only on a current session advertising this.
    pub terminal: bool,
    pub host_terminal: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub host_commands: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub host_files: bool,
    #[serde(
        default,
        deserialize_with = "crate::egress::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub host_command_max_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub agent_policy_revision: u64,
    pub require_host_terminal_totp: bool,
    pub policy_revision: u64,
    pub host_managed_sandbox_ceiling: u32,
    /// Host lease ceiling in milliseconds; null means unlimited. Required on the wire.
    #[serde(deserialize_with = "Option::deserialize")]
    pub max_lease_ms: Option<u64>,
    /// Optional image-cache runtime features.
    #[serde(
        default,
        deserialize_with = "crate::egress::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub image: Option<crate::ImageCapabilitiesV11>,
    /// Optional resolver refusal diagnostics.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub egress_refused_hints: bool,
    /// Optional template start and ready command support.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub template_startup: bool,
    /// Optional credential runtime features.
    #[serde(
        default,
        deserialize_with = "crate::egress::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub credentials: Option<crate::CredentialCapabilitiesV11>,
    /// Required open-egress and guard capability evidence.
    pub egress: crate::EgressCapabilitiesV11,
    /// Required command-output chunk ceiling offered to the server.
    #[serde(deserialize_with = "crate::egress::present")]
    pub max_output_chunk_bytes: Option<u32>,
    /// Required support for per-entry inventory census results.
    pub census_entry_results: bool,
    /// Optional graceful quiesce support.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub quiesce: bool,
    /// Optional reattachment grace for detached sandbox terminals.
    #[serde(
        default,
        deserialize_with = "crate::egress::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub terminal_resume: Option<crate::TerminalResumeCapabilityV11>,
    /// Required support for receipts still being resolved after reconnect.
    pub pending_receipts: bool,
    /// Required support for per-entry connected expiry results.
    pub expiry_status_results: bool,
    /// Optional in-flight expiry observation status frames (`sandbox.expiry_observation`).
    #[serde(
        default,
        deserialize_with = "true_offer",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub expiry_observation_status: bool,
    /// Required observation ordering for connected expiry results.
    pub observation_fence: bool,
    /// Required support for retiring unknown commands on host proof.
    pub command_retire: bool,
    /// Optional guest sudo runtime support.
    #[serde(
        default,
        deserialize_with = "true_offer",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub guest_sudo: bool,
    /// Optional nested virtualization, after node consent and runtime preflight.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nested_virt: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nested_virt_for_others: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::egress::present"
    )]
    pub nested_virt_reason: Option<crate::NestedVirtReason>,
    /// `image.bootIdentity` version: the runtime's readiness gives every
    /// sandbox booted from a wssp-published image (no Incus templates,
    /// cloud-init off) its own hostname and SSH host keys. The control plane
    /// places revisions that need it only on hosts admitting it. Omitted
    /// while 0; [`BOOT_IDENTITY_VERSION`] is the only other value.
    #[serde(
        default,
        skip_serializing_if = "is_zero_u32",
        deserialize_with = "boot_identity_on_wire"
    )]
    pub boot_identity: u32,
    /// Optional stopped-disk transfer support; requires image fetching.
    #[serde(
        default,
        deserialize_with = "true_offer",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub disk_offload: bool,
    /// Optional preview tunnels: a hash-verified client is installed.
    #[serde(
        default,
        deserialize_with = "crate::egress::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub tunnel: Option<crate::TunnelCapabilityV11>,
    /// The daemon accepts a launch dispatch's `tunnelPorts` and compiles it
    /// into the sandbox's recorded plan (independent of an installed
    /// client). The control plane sends `tunnelPorts` only to such daemons.
    #[serde(
        default,
        deserialize_with = "true_offer",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub tunnel_ports: bool,
    /// The daemon accepts cold resize (`cpuCount`/`memoryMiB` differing from
    /// the prior stopped size on a cold `sandbox.reconnect`).
    #[serde(
        default,
        deserialize_with = "true_offer",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub resize: bool,
    /// Optional interactive channels (`channel.*`): the kinds this node opens.
    #[serde(
        default,
        deserialize_with = "crate::egress::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub channels: Option<crate::ChannelsCapability>,
}

/// The default finite host lease ceiling.
pub const DEFAULT_MAX_LEASE_MS: u64 = 86_400_000;
/// Smallest and largest finite host ceiling (`lease-limits.json`).
pub const LEASE_CEILING_MIN_MS: u64 = 300_000;
pub const LEASE_CEILING_MAX_MS: u64 = 2_073_600_000;

/// A reported ceiling is unlimited or within the shared finite range.
pub fn valid_lease_ceiling(value: Option<u64>) -> bool {
    value.is_none_or(|ms| (LEASE_CEILING_MIN_MS..=LEASE_CEILING_MAX_MS).contains(&ms))
}

impl DaemonCapabilities {
    /// Validate the core offers and the relationships between optional capabilities.
    pub fn validate(&self) -> Result<(), crate::vm_size::VmSizeError> {
        use crate::vm_size::{VmSizeError, vm_size_limits};

        if self.protocol_version != SANDBOX_RELAY_PROTOCOL_VERSION
            || !self.binary_frames
            || !self.cancellation
            || !self.operation_wal
            || !self.host_inventory
            || self.max_binary_chunk_bytes != SANDBOX_BINARY_CHUNK_MAX_BYTES
            || self.stream_window_chunks != SANDBOX_STREAM_WINDOW_CHUNKS
            || self.policy_revision > 9_007_199_254_740_991
            || self.host_managed_sandbox_ceiling != vm_size_limits()?.host_managed_sandbox_ceiling
            || !valid_lease_ceiling(self.max_lease_ms)
            || !self
                .max_output_chunk_bytes
                .is_some_and(crate::valid_output_chunk_bytes)
            || !self.census_entry_results
            || !self.pending_receipts
            || !self.expiry_status_results
            || !self.observation_fence
            || !self.command_retire
            || (self.nested_virt_for_others && !self.nested_virt)
            || (self.nested_virt && self.nested_virt_reason.is_some())
            || !matches!(self.boot_identity, 0 | BOOT_IDENTITY_VERSION)
            || (self.disk_offload && !self.image.as_ref().is_some_and(|image| image.fetch))
            || !crate::valid_host_agent_policy(
                self.host_commands,
                self.host_files,
                self.host_command_max_ms,
                self.agent_policy_revision,
            )
            || !self
                .image
                .as_ref()
                .is_none_or(crate::ImageCapabilitiesV11::is_valid)
            || !self
                .credentials
                .as_ref()
                .is_none_or(crate::CredentialCapabilitiesV11::is_valid)
            || !self
                .terminal_resume
                .as_ref()
                .is_none_or(crate::TerminalResumeCapabilityV11::is_valid)
            || !self
                .tunnel
                .as_ref()
                .is_none_or(crate::TunnelCapabilityV11::is_valid)
            || !self
                .channels
                .as_ref()
                .is_none_or(crate::ChannelsCapability::is_valid)
        {
            return Err(VmSizeError);
        }
        Ok(())
    }
}

/// A capability that is omitted when unavailable and must be true when present.
fn true_offer<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    if bool::deserialize(deserializer)? {
        Ok(true)
    } else {
        Err(serde::de::Error::custom(
            "capability must be true when present",
        ))
    }
}

impl Default for DaemonCapabilities {
    fn default() -> Self {
        Self {
            protocol_version: SANDBOX_RELAY_PROTOCOL_VERSION.to_string(),
            binary_frames: true,
            cancellation: true,
            operation_wal: true,
            host_inventory: true,
            max_binary_chunk_bytes: SANDBOX_BINARY_CHUNK_MAX_BYTES,
            stream_window_chunks: SANDBOX_STREAM_WINDOW_CHUNKS,
            runtime_kind: RuntimeKind::Unsupported,
            egress_policy: false,
            terminal: false,
            host_terminal: false,
            host_commands: false,
            host_files: false,
            host_command_max_ms: None,
            agent_policy_revision: 0,
            require_host_terminal_totp: true,
            policy_revision: 0,
            host_managed_sandbox_ceiling: 250,
            max_lease_ms: Some(DEFAULT_MAX_LEASE_MS),
            image: None,
            egress_refused_hints: false,
            template_startup: false,
            credentials: None,
            egress: crate::EgressCapabilitiesV11 {
                open: false,
                guard: false,
            },
            max_output_chunk_bytes: Some(crate::SANDBOX_OUTPUT_CHUNK_OFFER_BYTES as u32),
            census_entry_results: true,
            quiesce: false,
            terminal_resume: None,
            pending_receipts: true,
            expiry_status_results: true,
            expiry_observation_status: false,
            observation_fence: true,
            command_retire: true,
            guest_sudo: false,
            nested_virt: false,
            nested_virt_for_others: false,
            nested_virt_reason: None,
            boot_identity: 0,
            disk_offload: false,
            tunnel: None,
            tunnel_ports: false,
            resize: false,
            channels: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NegotiatedCapabilities {
    pub protocol_version: String,
    pub binary_frames: bool,
    pub cancellation: bool,
    pub max_binary_chunk_bytes: usize,
    pub stream_window_chunks: usize,
    /// Required command-output chunk ceiling accepted by the server.
    #[serde(deserialize_with = "crate::egress::present")]
    pub output_chunk_bytes: Option<u32>,
    /// Optional graceful quiesce support.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub quiesce: bool,
    /// Required support for per-entry inventory census results.
    pub census_entry_results: bool,
    /// Optional reattachment grace for detached sandbox terminals.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub terminal_resume: bool,
    /// Required support for receipts still being resolved after reconnect.
    pub pending_receipts: bool,
    /// Required support for per-entry connected expiry results.
    pub expiry_status_results: bool,
    /// Optional in-flight expiry observation status frames (`sandbox.expiry_observation`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub expiry_observation_status: bool,
    /// Required observation ordering for connected expiry results.
    pub observation_fence: bool,
    /// Required support for retiring unknown commands on host proof.
    pub command_retire: bool,
    /// Optional interactive channels, echoed only to a daemon that offered them.
    #[serde(
        default,
        deserialize_with = "crate::egress::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub channels: Option<crate::ChannelsCapability>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostInventorySnapshot {
    pub host_id: String,
    pub schedulable: bool,
    pub sandbox_count: u32,
}

/// Current-link policy report; sequence and epoch freshness are receiver checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostTerminalPolicyV11 {
    pub connection_epoch: u32,
    pub sequence: u64,
    pub host_terminal: bool,
    pub require_host_terminal_totp: bool,
    pub policy_revision: u64,
}
impl HostTerminalPolicyV11 {
    pub fn is_valid(&self) -> bool {
        self.connection_epoch > 0
            && self.connection_epoch <= i32::MAX as u32
            && self.sequence > 0
            && self.sequence <= 9_007_199_254_740_991
            && self.policy_revision <= 9_007_199_254_740_991
    }
}

/// Current-link host lease ceiling report (`host.lease-policy`). Same fences
/// as the terminal policy report: current socket, epoch, monotonic sequence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostLeasePolicyV11 {
    pub connection_epoch: u32,
    pub sequence: u64,
    /// Required on the wire; `null` means unlimited.
    #[serde(deserialize_with = "Option::deserialize")]
    pub max_lease_ms: Option<u64>,
}
/// WP7 (D9): the daemon is quiescing for a restart (`host.quiesce`). Fenced
/// like the policy reports: current epoch, monotonic sequence. The server
/// stops sending new `command.run` work and answers `host.quiesce.ack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostQuiesceV11 {
    pub connection_epoch: u32,
    pub sequence: u64,
}
impl HostQuiesceV11 {
    pub fn is_valid(&self) -> bool {
        self.connection_epoch > 0
            && self.connection_epoch <= i32::MAX as u32
            && valid_quiesce_sequence(self.sequence)
    }
}

/// The server's answer to `host.quiesce`: from here on it holds new
/// `command.run` work for this host in its queue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostQuiesceAckV11 {
    pub sequence: u64,
}
impl HostQuiesceAckV11 {
    pub fn is_valid(&self) -> bool {
        valid_quiesce_sequence(self.sequence)
    }
}

fn valid_quiesce_sequence(sequence: u64) -> bool {
    sequence > 0 && sequence <= 9_007_199_254_740_991
}

impl HostLeasePolicyV11 {
    pub fn is_valid(&self) -> bool {
        self.connection_epoch > 0
            && self.connection_epoch <= i32::MAX as u32
            && self.sequence > 0
            && self.sequence <= 9_007_199_254_740_991
            && valid_lease_ceiling(self.max_lease_ms)
    }
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

/// `bootIdentity` when present on the wire: exactly [`BOOT_IDENTITY_VERSION`]
/// (0 is encoded by omission).
fn boot_identity_on_wire<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<u32, D::Error> {
    let value = u32::deserialize(deserializer)?;
    if value == BOOT_IDENTITY_VERSION {
        Ok(value)
    } else {
        Err(serde::de::Error::custom(
            "bootIdentity must be 1 when present",
        ))
    }
}

/// The `image.bootIdentity` capability version this protocol defines.
pub const BOOT_IDENTITY_VERSION: u32 = 1;

#[cfg(test)]
mod boot_identity_tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn boot_identity_is_absent_or_exactly_one_on_the_wire() {
        let legacy = serde_json::to_value(DaemonCapabilities::default()).unwrap();
        assert!(legacy.get("bootIdentity").is_none());
        assert_eq!(
            serde_json::from_value::<DaemonCapabilities>(legacy.clone())
                .unwrap()
                .boot_identity,
            0
        );
        let mut one = legacy.clone();
        one["bootIdentity"] = json!(1);
        assert_eq!(
            serde_json::from_value::<DaemonCapabilities>(one)
                .unwrap()
                .boot_identity,
            BOOT_IDENTITY_VERSION
        );
        for bad in [
            json!(0),
            json!(2),
            json!(true),
            Value::Null,
            json!("1"),
            json!(1.5),
        ] {
            let mut raw = legacy.clone();
            raw["bootIdentity"] = bad.clone();
            assert!(
                serde_json::from_value::<DaemonCapabilities>(raw).is_err(),
                "{bad}"
            );
        }
    }
}

#[cfg(test)]
mod nested_virt_tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn optional_nested_virt_capabilities_preserve_legacy_hello_and_validate_reasons() {
        let legacy = serde_json::to_value(DaemonCapabilities::default()).unwrap();
        for field in ["nestedVirt", "nestedVirtForOthers", "nestedVirtReason"] {
            assert!(legacy.get(field).is_none());
        }
        let parsed: DaemonCapabilities = serde_json::from_value(legacy.clone()).unwrap();
        assert!(!parsed.nested_virt && !parsed.nested_virt_for_others);
        for others in [false, true] {
            let mut raw = legacy.clone();
            raw["nestedVirt"] = json!(true);
            raw["nestedVirtForOthers"] = json!(others);
            let parsed: DaemonCapabilities = serde_json::from_value(raw).unwrap();
            assert!(parsed.nested_virt);
            assert_eq!(parsed.nested_virt_for_others, others);
        }
        for reason in [
            NestedVirtReason::NodePolicy,
            NestedVirtReason::RuntimeUnsupported,
            NestedVirtReason::KernelDisabled,
        ] {
            let mut raw = legacy.clone();
            raw["nestedVirtReason"] = json!(reason.as_str());
            let parsed: DaemonCapabilities = serde_json::from_value(raw).unwrap();
            assert_eq!(parsed.nested_virt_reason, Some(reason));
        }
        for (field, value) in [
            ("nestedVirt", Value::Null),
            ("nestedVirt", json!("true")),
            ("nestedVirtForOthers", json!(true)),
            ("nestedVirtReason", Value::Null),
            ("nestedVirtReason", json!("other")),
        ] {
            let mut raw = legacy.clone();
            raw[field] = value;
            assert!(
                !serde_json::from_value::<DaemonCapabilities>(raw)
                    .is_ok_and(|caps| caps.validate().is_ok())
            );
        }
        let mut contradictory = legacy;
        contradictory["nestedVirt"] = json!(true);
        contradictory["nestedVirtReason"] = json!("kernel_disabled");
        assert!(
            serde_json::from_value::<DaemonCapabilities>(contradictory)
                .unwrap()
                .validate()
                .is_err()
        );
    }
}
