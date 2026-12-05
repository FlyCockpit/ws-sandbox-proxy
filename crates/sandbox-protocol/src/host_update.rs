//! Frozen update channel, independent of the relay protocol version.
use crate::{DaemonControlMessage, ServerControlMessage};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

pub const UPDATE_CHANNEL_VERSION: u32 = 1;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteUpdates {
    #[default]
    Allowed,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpdateMethod {
    SelfReplace,
    Homebrew,
    Cargo,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingActionKind {
    GuardInstall,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingAction {
    pub kind: PendingActionKind,
    pub binary: String,
    pub daemon_user: String,
    pub sha256: String,
    pub version: String,
}
impl PendingAction {
    pub fn is_valid(&self) -> bool {
        self.binary.starts_with('/')
            && (2..=1024).contains(&self.binary.len())
            && self
                .binary
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._/+@-".contains(&b))
            && self.binary.rsplit('/').next() == Some(format!("wssp-{}", self.version).as_str())
            && valid_daemon_user(&self.daemon_user)
            && valid_update_sha256(&self.sha256)
            && valid_update_version(&self.version)
    }
}

pub fn valid_daemon_user(user: &str) -> bool {
    (1..=32).contains(&user.len())
        && user
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelloUpdate {
    pub channel: u32,
    pub remote: RemoteUpdates,
    pub method: UpdateMethod,
    pub under_service: bool,
    pub target: String,
    pub guard_version: Option<u32>,
    pub pending_action: Option<PendingAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_reason: Option<String>,
}
impl HelloUpdate {
    pub fn is_valid(&self) -> bool {
        self.channel == UPDATE_CHANNEL_VERSION
            && self
                .disabled_reason
                .as_ref()
                .is_none_or(|s| s.encode_utf16().count() <= 200)
            && valid_update_target(&self.target)
            && self
                .pending_action
                .as_ref()
                .is_none_or(PendingAction::is_valid)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostUpdateOffer {
    pub update_id: String,
    pub version: String,
    pub sha256: String,
    pub required_guard_version: u32,
    pub rollback_after_secs: u32,
}
impl HostUpdateOffer {
    pub fn is_valid(&self) -> bool {
        valid_update_id(&self.update_id)
            && valid_update_version(&self.version)
            && valid_update_sha256(&self.sha256)
            && (60..=900).contains(&self.rollback_after_secs)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePhase {
    Refused,
    Downloading,
    Verifying,
    Quiescing,
    Armed,
    Swapped,
    Restarting,
    Confirmed,
    RolledBack,
    Failed,
}
impl UpdatePhase {
    pub fn terminal(self) -> bool {
        matches!(
            self,
            Self::Refused | Self::Confirmed | Self::RolledBack | Self::Failed
        )
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateReason {
    OptedOut,
    UnsupportedMethod,
    NotUnderService,
    Busy,
    ChecksumMismatch,
    DownloadFailed,
    VersionMismatch,
    AlreadyCurrent,
    Downgrade,
    InProgress,
    GuardUpgradeRequired,
    UpdateOnlyUnavailable,
    Internal,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostUpdateProgress {
    pub update_id: String,
    pub phase: UpdatePhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<UpdateReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}
impl HostUpdateProgress {
    pub fn is_valid(&self) -> bool {
        valid_update_id(&self.update_id)
            && (self.reason.is_some()
                == matches!(self.phase, UpdatePhase::Refused | UpdatePhase::Failed))
            && self
                .detail
                .as_ref()
                .is_none_or(|d| d.encode_utf16().count() <= 2000)
    }
}

pub fn valid_update_id(id: &str) -> bool {
    id.len() == 22
        && id
            .bytes()
            .take(21)
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && matches!(id.as_bytes()[21], b'A' | b'Q' | b'g' | b'w')
}
pub fn valid_update_target(target: &str) -> bool {
    !target.is_empty()
        && target.len() <= 64
        && target
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.-".contains(&b))
}
pub fn valid_update_sha256(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// Decimal components are compared as text: semver places no machine-integer limit on them.
fn numeric(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s.len() == 1 || !s.starts_with('0'))
}
fn parts(s: &str) -> Option<([&str; 3], Option<&str>)> {
    if s.is_empty() || s.len() > 64 {
        return None;
    }
    let (s, build) = s.split_once('+').map_or((s, None), |(a, b)| (a, Some(b)));
    let identifiers = |v: &str| {
        v.split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    };
    if build.is_some_and(|b| !identifiers(b)) {
        return None;
    }
    let (core, pre) = s.split_once('-').map_or((s, None), |(a, b)| (a, Some(b)));
    if pre.is_some_and(|p| {
        !identifiers(p)
            || p.split('.')
                .any(|n| n.bytes().all(|b| b.is_ascii_digit()) && !numeric(n))
    }) {
        return None;
    }
    let v: Vec<_> = core.split('.').collect();
    if v.len() != 3 || !v.iter().all(|p| numeric(p)) {
        return None;
    }
    Some(([v[0], v[1], v[2]], pre))
}
pub fn valid_update_version(s: &str) -> bool {
    parts(s).is_some()
}
pub fn compare_update_versions(a: &str, b: &str) -> Option<Ordering> {
    let (ac, ap) = parts(a)?;
    let (bc, bp) = parts(b)?;
    let num = |a: &str, b: &str| a.len().cmp(&b.len()).then_with(|| a.cmp(b));
    for (a, b) in ac.into_iter().zip(bc) {
        let c = num(a, b);
        if c != Ordering::Equal {
            return Some(c);
        }
    }
    match (ap, bp) {
        (None, None) => Some(Ordering::Equal),
        (None, Some(_)) => Some(Ordering::Greater),
        (Some(_), None) => Some(Ordering::Less),
        (Some(a), Some(b)) => {
            let mut a = a.split('.');
            let mut b = b.split('.');
            loop {
                match (a.next(), b.next()) {
                    (None, None) => return Some(Ordering::Equal),
                    (None, Some(_)) => return Some(Ordering::Less),
                    (Some(_), None) => return Some(Ordering::Greater),
                    (Some(a), Some(b)) => {
                        let an = a.bytes().all(|b| b.is_ascii_digit());
                        let bn = b.bytes().all(|b| b.is_ascii_digit());
                        let c = match (an, bn) {
                            (true, true) => num(a, b),
                            (true, false) => Ordering::Less,
                            (false, true) => Ordering::Greater,
                            _ => a.cmp(b),
                        };
                        if c != Ordering::Equal {
                            return Some(c);
                        }
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenHello {
    pub protocol_version: String,
    pub host_id: String,
    pub version: Option<String>,
    pub update: Option<HelloUpdate>,
}
/// Other relay fields, including future nested hello fields, are deliberately ignored.
pub fn parse_frozen_hello(json: &str) -> Result<FrozenHello, serde_json::Error> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Daemon {
        host_id: String,
        version: Option<String>,
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Raw {
        r#type: String,
        id: String,
        protocol_version: String,
        daemon: Daemon,
        update: Option<serde_json::Value>,
    }
    fn invalid() -> serde_json::Error {
        <serde_json::Error as serde::de::Error>::custom("invalid frozen hello")
    }
    let raw: Raw = serde_json::from_str(json)?;
    if raw.r#type != "hello"
        || !(1..=128).contains(&raw.id.encode_utf16().count())
        || !(1..=128).contains(&raw.daemon.host_id.encode_utf16().count())
        || raw
            .daemon
            .version
            .as_ref()
            .is_some_and(|v| v.encode_utf16().count() > 128)
        || !valid_protocol_version(&raw.protocol_version)
    {
        return Err(invalid());
    }
    let value = raw.update.ok_or_else(invalid)?;
    let update: HelloUpdate = serde_json::from_value(value)?;
    if !update.is_valid() {
        return Err(invalid());
    }
    let update = Some(update);
    Ok(FrozenHello {
        protocol_version: raw.protocol_version,
        host_id: raw.daemon.host_id,
        version: raw.daemon.version,
        update,
    })
}

/// Frozen daemon frames accepted during update-only sessions. In particular,
/// heartbeat never deserializes evolving full-relay telemetry.
pub fn parse_update_only_daemon_control(
    text: &str,
) -> Result<DaemonControlMessage, crate::control::ControlError> {
    use crate::control::ControlError;
    if text.len() > crate::HOST_CONTROL_MAX_BYTES {
        return Err(ControlError::TooLarge);
    }
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Heartbeat {
        id: String,
        sent_at: Option<String>,
    }
    let raw: serde_json::Value = serde_json::from_str(text).map_err(|_| ControlError::Parse)?;
    match raw.get("type").and_then(serde_json::Value::as_str) {
        Some("heartbeat") => {
            let hb: Heartbeat = serde_json::from_value(raw).map_err(|_| ControlError::Parse)?;
            if !(1..=128).contains(&hb.id.encode_utf16().count()) {
                return Err(ControlError::InvalidUpdate);
            }
            Ok(DaemonControlMessage::Heartbeat {
                id: hb.id,
                sent_at: hb.sent_at,
                policy_reconciler: None,
            })
        }
        Some("host.update.progress" | "host.update.state") => crate::parse_daemon_control(text),
        _ => Err(ControlError::InvalidUpdate),
    }
}

fn valid_protocol_version(version: &str) -> bool {
    version.len() <= 16
        && version.split_once('.').is_some_and(|(major, minor)| {
            !major.is_empty()
                && !minor.is_empty()
                && major
                    .bytes()
                    .chain(minor.bytes())
                    .all(|b| b.is_ascii_digit())
        })
}

pub(crate) fn valid_server(m: &ServerControlMessage) -> bool {
    match m {
        ServerControlMessage::HeartbeatPong { id, received_at } => {
            (1..=128).contains(&id.encode_utf16().count())
                && (1..=64).contains(&received_at.encode_utf16().count())
        }
        ServerControlMessage::HostUpdateOffer(o) => o.is_valid(),
        ServerControlMessage::HostUpdateAck { update_id } => valid_update_id(update_id),
        ServerControlMessage::HelloUpdateOnly {
            protocol_version,
            update_channel,
            server_version,
            connection_epoch,
        } => {
            valid_protocol_version(protocol_version)
                && *update_channel == UPDATE_CHANNEL_VERSION
                && valid_update_version(server_version)
                && *connection_epoch > 0
                && *connection_epoch <= i32::MAX as u32
        }
        _ => true,
    }
}
pub(crate) fn valid_daemon(m: &DaemonControlMessage) -> bool {
    match m {
        DaemonControlMessage::Heartbeat { id, .. } => !id.is_empty(),
        DaemonControlMessage::Hello { update, .. } => {
            update.as_deref().is_none_or(HelloUpdate::is_valid)
        }
        DaemonControlMessage::HostUpdateState { update } => update.is_valid(),
        DaemonControlMessage::HostUpdateProgress(p) => p.is_valid(),
        _ => true,
    }
}

#[cfg(test)]
#[path = "host_update_tests.rs"]
mod tests;

/// Strip only frozen-channel envelope additions. The ordinary relay stays strict.
pub(crate) fn tolerant_frame(text: &str) -> Result<Option<serde_json::Value>, serde_json::Error> {
    let mut value: serde_json::Value = serde_json::from_str(text)?;
    let keys: Option<&[&str]> = match value.get("type").and_then(serde_json::Value::as_str) {
        Some("host.update.offer") => Some(&[
            "type",
            "updateId",
            "version",
            "sha256",
            "requiredGuardVersion",
            "rollbackAfterSecs",
        ]),
        Some("host.update.ack") => Some(&["type", "updateId"]),
        Some("host.update.state") => Some(&["type", "update"]),
        Some("host.update.progress") => Some(&["type", "updateId", "phase", "reason", "detail"]),
        Some("hello.update_only") => Some(&[
            "type",
            "protocolVersion",
            "updateChannel",
            "serverVersion",
            "connectionEpoch",
        ]),
        Some("heartbeat.pong") => Some(&["type", "id", "receivedAt"]),
        Some("heartbeat") => Some(&["type", "id", "sentAt", "policyReconciler"]),
        _ => None,
    };
    if let Some(keys) = keys {
        if let Some(object) = value.as_object_mut() {
            object.retain(|key, _| keys.contains(&key.as_str()));
        }
        Ok(Some(value))
    } else {
        Ok(None)
    }
}
