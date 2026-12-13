//! Shared relay capacity and storage types.
use crate::vm_size::{VmCapacity, VmSize, VmSizeError, vm_size_limits};
use serde::{Deserialize, Serialize};

fn scalar(v: u64) -> bool {
    v <= 9_007_199_254_740_991
}
fn id(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}
fn name(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 63
        && v.as_bytes()[0].is_ascii_alphanumeric()
        && v.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}

fn wire_name(field: &str) -> String {
    let field = field.strip_prefix("r#").unwrap_or(field);
    let mut out = String::new();
    let mut upper = false;
    for c in field.chars() {
        if c == '_' {
            upper = true;
        } else if upper {
            out.push(c.to_ascii_uppercase());
            upper = false;
        } else {
            out.push(c);
        }
    }
    out
}
fn normalize_numbers(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(fields) => fields.values_mut().for_each(normalize_numbers),
        serde_json::Value::Array(values) => values.iter_mut().for_each(normalize_numbers),
        serde_json::Value::Number(n) => {
            if let Some(f) = n.as_f64()
                && (0.0..=9_007_199_254_740_991.0).contains(&f)
                && f.fract() == 0.0
            {
                *n = serde_json::Number::from(f as u64);
            }
        }
        _ => {}
    }
}
// One field definition for public serialization and private strict deserialization.
macro_rules! checked {
    ($public:ident, $raw:ident, { $( $field:ident : $ty:ty ),* $(,)? }, $v:ident, $valid:expr) => {
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(rename_all = "camelCase", try_from = "serde_json::Value")]
        pub struct $public {
            $(pub $field: $ty,)*
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct $raw { $($field: $ty,)* }
        impl $public {
            pub(crate) fn is_valid(&self) -> bool {
                let $v = self;
                $valid
            }
        }
        impl TryFrom<serde_json::Value> for $public {
            type Error = VmSizeError;
            fn try_from(mut value: serde_json::Value) -> Result<Self, Self::Error> {
                normalize_numbers(&mut value);
                // Nullable fields are required, rather than silently omitted.
                let object = value.as_object().ok_or(VmSizeError)?;
                $(if !object.contains_key(&wire_name(stringify!($field))) { return Err(VmSizeError); })*
                let raw: $raw = serde_json::from_value(value).map_err(|_| VmSizeError)?;
                let parsed = Self { $($field: raw.$field,)* };
                if parsed.is_valid() { Ok(parsed) } else { Err(VmSizeError) }
            }
        }
    }
}

checked!(VmSizeV11, RawVmSizeV11, {
    cpu_count: u32,
    memory_mi_b: u32,
    disk_gi_b: u32,
}, v, VmSize::new(v.cpu_count, v.memory_mi_b).is_ok() && crate::vm_size::vm_root_charge_gi_b(v.disk_gi_b).is_ok());

impl VmSizeV11 {
    pub fn defaults() -> Result<Self, VmSizeError> {
        let l = vm_size_limits()?;
        Ok(Self {
            cpu_count: l.cpu_count_default,
            memory_mi_b: l.memory_mi_b_default,
            disk_gi_b: l.disk_gi_b_default,
        })
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", try_from = "serde_json::Value")]
pub struct VmSizeOverridesV11 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_mi_b: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk_gi_b: Option<u32>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawOverrides {
    #[serde(default, deserialize_with = "crate::vm_size::optional_dimension")]
    cpu_count: Option<u32>,
    #[serde(default, deserialize_with = "crate::vm_size::optional_dimension")]
    memory_mi_b: Option<u32>,
    #[serde(default, deserialize_with = "crate::vm_size::optional_dimension")]
    disk_gi_b: Option<u32>,
}
impl TryFrom<serde_json::Value> for VmSizeOverridesV11 {
    type Error = VmSizeError;
    fn try_from(value: serde_json::Value) -> Result<Self, Self::Error> {
        if !value.is_object() {
            return Err(VmSizeError);
        }
        let raw: RawOverrides = serde_json::from_value(value).map_err(|_| VmSizeError)?;
        let value = Self {
            cpu_count: raw.cpu_count,
            memory_mi_b: raw.memory_mi_b,
            disk_gi_b: raw.disk_gi_b,
        };
        value.clone().resolve(VmSizeV11::defaults()?)?;
        Ok(value)
    }
}
impl VmSizeOverridesV11 {
    pub fn resolve(self, revision: VmSizeV11) -> Result<VmSizeV11, VmSizeError> {
        VmSize::new(revision.cpu_count, revision.memory_mi_b)?;
        crate::vm_size::vm_root_charge_gi_b(revision.disk_gi_b)?;
        let value = VmSizeV11 {
            cpu_count: self.cpu_count.unwrap_or(revision.cpu_count),
            memory_mi_b: self.memory_mi_b.unwrap_or(revision.memory_mi_b),
            disk_gi_b: self.disk_gi_b.unwrap_or(revision.disk_gi_b),
        };
        VmSize::new(value.cpu_count, value.memory_mi_b)?;
        crate::vm_size::vm_root_charge_gi_b(value.disk_gi_b)?;
        Ok(value)
    }
}

checked!(VmCapacityV11, RawVmCapacityV11, {
    memory_budget_mi_b: u32,
    max_cpu_count: u32,
    vcpu_budget: u32,
}, v, VmCapacity::new(v.memory_budget_mi_b, v.max_cpu_count).is_ok() && vm_size_limits().is_ok_and(|l| (l.host_vcpu_budget_min..=l.host_vcpu_budget_max).contains(&v.vcpu_budget)));

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CapacityReason {
    Ram,
    Vcpu,
    Disk,
    Storage,
    Ceiling,
    /// One sandbox holds the most non-terminal `command.run` receipts a host
    /// keeps for it (`max(64, max_concurrent_commands)`); stopping the
    /// sandbox frees them.
    #[serde(rename = "sandbox_receipts")]
    SandboxReceipts,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StorageHealth {
    Healthy,
    Unavailable,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StorageReason {
    Missing,
    Identity,
    Permission,
    Unsupported,
    Io,
    Incomplete,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CapacitySource {
    Implicit,
    Explicit,
}

fn valid_usage(total: Option<u64>, used: Option<u64>, free: Option<u64>) -> bool {
    match (total, used, free) {
        (None, None, None) => true,
        (Some(t), Some(u), Some(f)) => scalar(t) && t > 0 && u <= t && f == t - u,
        _ => false,
    }
}

checked!(StorageHealthV11, RawStorageHealthV11, {
    name: String,
    marker: String,
    health: StorageHealth,
    reason: Option<StorageReason>,
    total_bytes: Option<u64>,
    used_bytes: Option<u64>,
    free_bytes: Option<u64>,
}, v, name(&v.name) && id(&v.marker) && valid_usage(v.total_bytes, v.used_bytes, v.free_bytes));

checked!(StoragePoolV11, RawStoragePoolV11, {
    name: String,
    marker: String,
    health: StorageHealth,
    reason: Option<StorageReason>,
    total_bytes: Option<u64>,
    used_bytes: Option<u64>,
    free_bytes: Option<u64>,
    capacity_gi_b: u32,
    total_based_capacity_gi_b: Option<u64>,
    capacity_source: CapacitySource,
    derivation_total_bytes: Option<u64>,
    derivation_free_bytes: Option<u64>,
    derivation_committed_bytes: Option<u64>,
    derivation_actual_bytes: Option<u64>,
    derivation_headroom_bytes: Option<u64>,
    implicit_ceiling_gi_b: Option<u64>,
    draining: bool,
}, v, name(&v.name) && id(&v.marker) && valid_usage(v.total_bytes, v.used_bytes, v.free_bytes) && v.valid_derivation() && vm_size_limits().is_ok_and(|l| v.capacity_gi_b <= l.storage_capacity_gi_b_max));

impl StoragePoolV11 {
    fn valid_derivation(&self) -> bool {
        let inputs = [
            self.total_based_capacity_gi_b,
            self.derivation_total_bytes,
            self.derivation_free_bytes,
            self.derivation_committed_bytes,
            self.derivation_actual_bytes,
            self.derivation_headroom_bytes,
            self.implicit_ceiling_gi_b,
        ];
        if self.capacity_source == CapacitySource::Explicit {
            return self.capacity_gi_b > 0 && inputs.iter().all(Option::is_none);
        }
        if let [
            Some(b),
            Some(t),
            Some(f),
            Some(c),
            Some(a),
            Some(h),
            Some(p),
        ] = inputs
        {
            inputs.into_iter().flatten().all(scalar)
                && t > 0
                && f <= t
                && a <= c
                && h <= t
                && u64::from(self.capacity_gi_b) <= b.min(p)
        } else {
            false
        }
    }
}
pub(crate) fn unique_pools<'a>(pools: impl IntoIterator<Item = (&'a str, &'a str)>) -> bool {
    let mut names = std::collections::BTreeSet::new();
    let mut markers = std::collections::BTreeSet::new();
    pools
        .into_iter()
        .all(|(n, m)| names.insert(n) && markers.insert(m))
}

checked!(HostStaticCapacityV11, RawHostStaticCapacityV11, {
    vm_capacity: VmCapacityV11,
    storage_pools: Vec<StoragePoolV11>,
}, v, vm_size_limits().is_ok_and(|l| v.storage_pools.len() <= l.storage_pool_max) && unique_pools(v.storage_pools.iter().map(|p| (p.name.as_str(), p.marker.as_str()))));

checked!(PinnedAllocationV11, RawPinnedAllocationV11, {
    cpu_count: u32,
    memory_mi_b: u32,
    disk_gi_b: u32,
    storage_pool_name: String,
    storage_marker: String,
    charged_memory_mi_b: u32,
    charged_vcpu: u32,
    root_charge_gi_b: u32,
}, v, VmSize::new(v.cpu_count, v.memory_mi_b).is_ok() && crate::vm_size::vm_root_charge_gi_b(v.disk_gi_b).is_ok() && name(&v.storage_pool_name) && id(&v.storage_marker) && v.charged_memory_mi_b >= v.memory_mi_b && v.charged_memory_mi_b <= i32::MAX as u32 && v.charged_vcpu == v.cpu_count && v.root_charge_gi_b >= v.disk_gi_b && v.root_charge_gi_b <= i32::MAX as u32);

checked!(HostAdmissionV11, RawHostAdmissionV11, {
    r#type: String,
    journal_id: String,
    connection_epoch: u32,
    runtime_kind: crate::RuntimeKind,
    schedulable: bool,
    egress_policy: bool,
    terminal: bool,
    image: Option<crate::ImageAdmissionV11>,
    vm_capacity: VmCapacityV11,
    storage_pools: Vec<StoragePoolV11>,
}, v, v.r#type == "host.admission" && v.image.as_ref().is_none_or(crate::ImageAdmissionV11::is_valid) && crate::ids::valid_journal_identity(&v.journal_id) && v.connection_epoch > 0 && v.connection_epoch <= i32::MAX as u32 && vm_size_limits().is_ok_and(|l| v.storage_pools.len() <= l.storage_pool_max) && unique_pools(v.storage_pools.iter().map(|p| (p.name.as_str(), p.marker.as_str()))));

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Deserialize)]
    struct Case {
        name: String,
        kind: String,
        input: serde_json::Value,
        valid: bool,
        expected: Option<serde_json::Value>,
    }
    #[test]
    fn capacity_v11_ts_rust_parity() {
        let cases: Vec<Case> =
            serde_json::from_str(include_str!("../fixtures/capacity_cases.json")).unwrap();
        for c in cases {
            let result = match c.kind.as_str() {
                "size" => serde_json::from_value::<VmSizeV11>(c.input)
                    .map(|v| serde_json::to_value(v).unwrap()),
                "overrides" => serde_json::from_value::<VmSizeOverridesV11>(c.input)
                    .map(|v| serde_json::to_value(v).unwrap()),
                "revision" => serde_json::from_value::<VmSizeOverridesV11>(c.input).map(|v| {
                    serde_json::to_value(v.resolve(VmSizeV11::defaults().unwrap()).unwrap())
                        .unwrap()
                }),
                "capacity" => serde_json::from_value::<VmCapacityV11>(c.input)
                    .map(|v| serde_json::to_value(v).unwrap()),
                "pool" => serde_json::from_value::<StoragePoolV11>(c.input)
                    .map(|v| serde_json::to_value(v).unwrap()),
                "inventory" | "hello" => crate::parse_daemon_control(&c.input.to_string())
                    .and_then(|frame| crate::encode_daemon_control(&frame))
                    .map(|v| serde_json::from_str(&v).unwrap())
                    .map_err(serde::de::Error::custom),
                "allocation" => serde_json::from_value::<PinnedAllocationV11>(c.input)
                    .map(|v| serde_json::to_value(v).unwrap()),
                _ => panic!("unknown fixture kind"),
            };
            assert_eq!(result.is_ok(), c.valid, "{}: {:?}", c.name, result);
            if let Some(expected) = c.expected {
                assert_eq!(result.unwrap(), expected, "{}", c.name);
            }
        }
    }
    #[test]
    fn overrides_cannot_hide_an_invalid_revision() {
        let overrides: VmSizeOverridesV11 = serde_json::from_str(r#"{"diskGiB":32}"#).unwrap();
        let mut revision = VmSizeV11::defaults().unwrap();
        revision.disk_gi_b = 0;
        assert!(overrides.resolve(revision).is_err());
    }
    #[test]
    fn hello_incus_version_is_optional_bounded_display_metadata() {
        let mut hello: serde_json::Value =
            serde_json::from_str(include_str!("../fixtures/control_hello_daemon.json")).unwrap();
        hello["daemon"]["incusVersion"] = "7.7".into();
        let message = crate::parse_daemon_control_for_version(&hello.to_string(), "1.0").unwrap();
        let crate::DaemonControlMessage::Hello { daemon, .. } = &message else {
            panic!("not a hello");
        };
        assert_eq!(daemon.incus_version.as_deref(), Some("7.7"));
        for bad in [
            serde_json::json!(""),
            serde_json::json!("7.6 beta"),
            serde_json::json!("9".repeat(33)),
            serde_json::json!(null),
            serde_json::json!(7),
        ] {
            hello["daemon"]["incusVersion"] = bad.clone();
            assert!(
                crate::parse_daemon_control_for_version(&hello.to_string(), "1.0").is_err(),
                "{bad}"
            );
        }
    }
    #[test]
    fn capacity_v11_fixture_is_active() {
        let fixture = include_str!("../fixtures/control_hello_daemon.json");
        assert!(crate::known_protocol_version("1.0"));
        assert!(crate::parse_daemon_control_for_version(fixture, "1.0").is_ok());
        for reason in ["ram", "vcpu", "disk", "storage", "ceiling"] {
            serde_json::from_value::<CapacityReason>(serde_json::json!(reason)).unwrap();
        }
        assert!(serde_json::from_str::<CapacityReason>("\"path\"").is_err());
    }
}
