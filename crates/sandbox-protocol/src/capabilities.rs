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
#[serde(rename_all = "camelCase", deny_unknown_fields)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<crate::ImageCapabilitiesV11>,
    /// Optional resolver refusal diagnostics.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub egress_refused_hints: bool,
    /// Optional template start and ready command support.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub template_startup: bool,
    /// Optional credential runtime features.
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_resume: Option<crate::TerminalResumeCapabilityV11>,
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
    /// Optional guest sudo runtime support.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disk_offload: bool,
    /// Optional preview tunnels: a hash-verified client is installed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<crate::TunnelCapabilityV11>,
    /// The daemon accepts a launch dispatch's `tunnelPorts` and compiles it
    /// into the sandbox's recorded plan (independent of an installed
    /// client). The control plane sends `tunnelPorts` only to such daemons.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tunnel_ports: bool,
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

/// Every `daemon.capabilities` key a released 1.5.x server's hello parser
/// knows (v1.5.0 `daemonCapabilitiesV11Schema` plus the relay's agent-policy
/// fields). That parser refuses any other key, at the top level and inside
/// the nested objects ([`STRICT_SERVER_NESTED_CAPABILITY_KEYS`]), so over a
/// socket whose server selected plain [`crate::SANDBOX_RELAY_SUBPROTOCOL`] the
/// daemon advertises only these ([`DaemonCapabilities::for_strict_server`]).
/// Frozen: servers from 1.6 on select [`crate::SANDBOX_RELAY_HELLO2_SUBPROTOCOL`]
/// and ignore keys they do not know, so a new capability is never added here.
/// Checked against the released parser by `pnpm test:released-server`.
pub const STRICT_SERVER_CAPABILITY_KEYS: &[&str] = &[
    "protocolVersion",
    "binaryFrames",
    "cancellation",
    "operationWal",
    "hostInventory",
    "maxBinaryChunkBytes",
    "streamWindowChunks",
    "runtimeKind",
    "egressPolicy",
    "terminal",
    "hostTerminal",
    "requireHostTerminalTotp",
    "policyRevision",
    "hostManagedSandboxCeiling",
    "maxLeaseMs",
    "image",
    "egressRefusedHints",
    "templateStartup",
    "credentials",
    "egress",
    "maxOutputChunkBytes",
    "quiesce",
    "censusEntryResults",
    "pendingReceipts",
    "expiryStatusResults",
    "expiryObservationStatus",
    "observationFence",
    "commandRetire",
    "guestSudo",
    "nestedVirt",
    "nestedVirtForOthers",
    "nestedVirtReason",
    "diskOffload",
    "terminalResume",
    "tunnel",
    "tunnelPorts",
    "channels",
    "hostCommands",
    "hostFiles",
    "hostCommandMaxMs",
    "agentPolicyRevision",
];

/// The keys a released 1.5.x server knows inside each nested capability
/// object (v1.5.0 `image-wire.ts`, `credential-wire.ts`, `egress-wire.ts`,
/// `tunnel-wire.ts`, `vm-size.ts`). Frozen like [`STRICT_SERVER_CAPABILITY_KEYS`].
pub const STRICT_SERVER_NESTED_CAPABILITY_KEYS: &[(&str, &[&str])] = &[
    (
        "image",
        &[
            "fetch",
            "serve",
            "publish",
            "capture",
            "acceptForeign",
            "leaseFromReady",
            "formats",
            "build",
            "acceptForeignBuilds",
        ],
    ),
    (
        "credentials",
        &[
            "files",
            "env",
            "proxy",
            "sealedReturn",
            "checkpoint",
            "specTransfer",
            "maxBundleBytes",
            "returnKeyEpoch",
        ],
    ),
    ("egress", &["open", "guard"]),
    ("tunnel", &["clientSha256", "maxTunnels", "allowForOthers"]),
    ("terminalResume", &["graceMs"]),
    ("channels", &["kinds"]),
];

impl DaemonCapabilities {
    /// These capabilities as a strict (released 1.5.x) server accepts them:
    /// an allowlist on the wire form, so a key added later is withheld by
    /// default. Withholding is always safe: a capability key is an offer, and
    /// an absent key means the daemon does not offer that feature. (Enum values
    /// and value ranges of known keys never widen; a widening is a new key.)
    pub fn for_strict_server(&self) -> Result<Self, serde_json::Error> {
        let mut wire = serde_json::to_value(self)?;
        if let Some(object) = wire.as_object_mut() {
            object.retain(|key, _| STRICT_SERVER_CAPABILITY_KEYS.contains(&key.as_str()));
            for (key, nested) in STRICT_SERVER_NESTED_CAPABILITY_KEYS {
                if let Some(inner) = object.get_mut(*key).and_then(|v| v.as_object_mut()) {
                    inner.retain(|key, _| nested.contains(&key.as_str()));
                }
            }
        }
        serde_json::from_value(wire)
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

pub(crate) fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

/// `bootIdentity` when present on the wire: exactly [`BOOT_IDENTITY_VERSION`]
/// (0 is encoded by omission), like `DaemonCapabilitiesV11` and the server.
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
    use crate::capacity_v11::DaemonCapabilitiesV11;
    use serde_json::{Value, json};

    #[test]
    fn a_strict_server_gets_only_the_frozen_keys_and_nothing_else_changes() {
        let mut full = DaemonCapabilities {
            boot_identity: BOOT_IDENTITY_VERSION,
            ..DaemonCapabilities::default()
        };
        full.host_commands = true;
        full.host_command_max_ms = Some(60_000);
        full.agent_policy_revision = 3;
        let strict = full.for_strict_server().unwrap();
        let wire = serde_json::to_value(&strict).unwrap();
        for key in wire.as_object().unwrap().keys() {
            assert!(
                STRICT_SERVER_CAPABILITY_KEYS.contains(&key.as_str()),
                "{key}"
            );
        }
        assert!(wire.get("bootIdentity").is_none());
        assert_eq!(
            strict,
            DaemonCapabilities {
                boot_identity: 0,
                ..full.clone()
            }
        );
        // Already-strict capabilities pass through unchanged.
        assert_eq!(strict.for_strict_server().unwrap(), strict);
        let mut keys = STRICT_SERVER_CAPABILITY_KEYS.to_vec();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), STRICT_SERVER_CAPABILITY_KEYS.len());
    }

    #[test]
    fn boot_identity_is_absent_or_exactly_one_in_both_parsers() {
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
            serde_json::from_value::<DaemonCapabilities>(one.clone())
                .unwrap()
                .boot_identity,
            BOOT_IDENTITY_VERSION
        );
        assert_eq!(
            serde_json::from_value::<DaemonCapabilitiesV11>(one)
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
                serde_json::from_value::<DaemonCapabilities>(raw.clone()).is_err(),
                "{bad}"
            );
            assert!(
                serde_json::from_value::<DaemonCapabilitiesV11>(raw).is_err(),
                "{bad}"
            );
        }
    }
}

#[cfg(test)]
mod nested_virt_tests {
    use super::*;
    use crate::capacity_v11::DaemonCapabilitiesV11;
    use serde_json::{Value, json};

    #[test]
    fn optional_nested_virt_capabilities_preserve_legacy_hello_and_validate_reasons() {
        let legacy = serde_json::to_value(DaemonCapabilities::default()).unwrap();
        for field in ["nestedVirt", "nestedVirtForOthers", "nestedVirtReason"] {
            assert!(legacy.get(field).is_none());
        }
        let parsed: DaemonCapabilitiesV11 = serde_json::from_value(legacy.clone()).unwrap();
        assert!(!parsed.nested_virt && !parsed.nested_virt_for_others);
        for others in [false, true] {
            let mut raw = legacy.clone();
            raw["nestedVirt"] = json!(true);
            raw["nestedVirtForOthers"] = json!(others);
            let parsed: DaemonCapabilitiesV11 = serde_json::from_value(raw).unwrap();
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
            let parsed: DaemonCapabilitiesV11 = serde_json::from_value(raw).unwrap();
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
            assert!(serde_json::from_value::<DaemonCapabilitiesV11>(raw).is_err());
        }
        let mut contradictory = legacy;
        contradictory["nestedVirt"] = json!(true);
        contradictory["nestedVirtReason"] = json!("kernel_disabled");
        assert!(serde_json::from_value::<DaemonCapabilitiesV11>(contradictory).is_err());
    }
}
