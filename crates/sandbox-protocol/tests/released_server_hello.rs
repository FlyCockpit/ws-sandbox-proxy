//! A newer daemon never locks itself out of an older server.
//!
//! Builds the most complete hellos this daemon can send (every field set, by
//! exhaustive struct literals: a new field does not compile until it is set
//! here), in both dialects:
//! - `hello2`: what a server that selected `SANDBOX_RELAY_HELLO2_SUBPROTOCOL`
//!   (1.6 and later) receives;
//! - `strict`: what a server that selected the plain relay token (released
//!   1.5.x) receives, i.e. `DaemonCapabilities::for_strict_server`.
//!
//! The result must equal `fixtures/released_server_hello.json`.
//! `pnpm test:released-server` parses the `strict` hellos with the parser of
//! the released server (built from its tag) and the `hello2` hellos with this
//! tree's server. Re-record after an intended change with
//! `WSSP_RECORD_RELEASED_SERVER_HELLO=1 cargo test -p sandbox-protocol --test released_server_hello`
//! (then `pnpm exec biome format --write` the fixture).

use sandbox_protocol::{
    BOOT_IDENTITY_VERSION, ChannelKind, ChannelsCapability, CredentialCapabilitiesV11,
    DaemonCapabilities, DaemonControlMessage, DaemonHello, EgressCapabilitiesV11, HelloUpdate,
    HostInventorySnapshot, ImageCapabilitiesV11, NestedVirtReason, RuntimeKind,
    SANDBOX_RELAY_OFFER, STRICT_SERVER_CAPABILITY_KEYS, STRICT_SERVER_NESTED_CAPABILITY_KEYS,
    TerminalResumeCapabilityV11, TunnelCapabilityV11, WireCodes,
    capacity_v11::{StoragePoolV11, VmCapacityV11},
};
use serde_json::{Value, json};
use std::collections::BTreeSet;

const FIXTURE: &str = "fixtures/released_server_hello.json";

/// Hello variants: together they send every `RuntimeKind` and
/// `NestedVirtReason` (enum domains are frozen by
/// `every_enum_a_hello_carries_keeps_its_released_domain`).
fn variants() -> Vec<(RuntimeKind, Option<NestedVirtReason>)> {
    vec![
        (RuntimeKind::IncusKvm, None),
        (RuntimeKind::Fake, Some(NestedVirtReason::KernelDisabled)),
        (
            RuntimeKind::Unsupported,
            Some(NestedVirtReason::RuntimeUnsupported),
        ),
        (RuntimeKind::IncusKvm, Some(NestedVirtReason::NodePolicy)),
    ]
}

/// The wire spelling of one enum value.
fn wire<T: serde::Serialize>(value: T) -> String {
    serde_json::to_value(value)
        .unwrap()
        .as_str()
        .unwrap()
        .to_owned()
}

/// Invariant: an enum a hello carries never gains a value, because a released
/// server (1.5.x strict, and 1.6+ for known keys) refuses an unknown value. A
/// widening is a new key instead. Each list is built by an exhaustive `match`
/// (a new variant does not compile until it is added here) and must equal the
/// domain the v1.5.0 server accepts.
#[test]
fn every_enum_a_hello_carries_keeps_its_released_domain() {
    use sandbox_protocol::capacity_v11::{CapacitySource, StorageHealth, StorageReason};
    use sandbox_protocol::{PendingActionKind, RemoteUpdates, UpdateMethod};
    fn domain<T: Clone + serde::Serialize>(all: &[T], check: fn(&T)) -> Vec<String> {
        all.iter().for_each(check);
        all.iter().cloned().map(wire).collect()
    }
    let cases: Vec<(&str, Vec<String>, &[&str])> = vec![
        (
            "runtimeKind",
            domain(
                &[
                    RuntimeKind::Fake,
                    RuntimeKind::IncusKvm,
                    RuntimeKind::Unsupported,
                ],
                |v| match v {
                    RuntimeKind::Fake | RuntimeKind::IncusKvm | RuntimeKind::Unsupported => {}
                },
            ),
            &["fake", "incus_kvm", "unsupported"],
        ),
        (
            "nestedVirtReason",
            domain(
                &[
                    NestedVirtReason::NodePolicy,
                    NestedVirtReason::RuntimeUnsupported,
                    NestedVirtReason::KernelDisabled,
                ],
                |v| match v {
                    NestedVirtReason::NodePolicy
                    | NestedVirtReason::RuntimeUnsupported
                    | NestedVirtReason::KernelDisabled => {}
                },
            ),
            &["node_policy", "runtime_unsupported", "kernel_disabled"],
        ),
        (
            "channels.kinds",
            domain(
                &[
                    ChannelKind::Pty,
                    ChannelKind::Exec,
                    ChannelKind::Tcp,
                    ChannelKind::Unix,
                ],
                |v| match v {
                    ChannelKind::Pty | ChannelKind::Exec | ChannelKind::Tcp | ChannelKind::Unix => {
                    }
                },
            ),
            &["pty", "exec", "tcp", "unix"],
        ),
        (
            "update.remote",
            domain(&[RemoteUpdates::Allowed, RemoteUpdates::Off], |v| match v {
                RemoteUpdates::Allowed | RemoteUpdates::Off => {}
            }),
            &["allowed", "off"],
        ),
        (
            "update.method",
            domain(
                &[
                    UpdateMethod::SelfReplace,
                    UpdateMethod::Homebrew,
                    UpdateMethod::Cargo,
                    UpdateMethod::Unknown,
                ],
                |v| match v {
                    UpdateMethod::SelfReplace
                    | UpdateMethod::Homebrew
                    | UpdateMethod::Cargo
                    | UpdateMethod::Unknown => {}
                },
            ),
            &["self-replace", "homebrew", "cargo", "unknown"],
        ),
        (
            "update.pendingAction.kind",
            domain(&[PendingActionKind::GuardInstall], |v| match v {
                PendingActionKind::GuardInstall => {}
            }),
            &["guard_install"],
        ),
        (
            "storagePools.health",
            domain(
                &[StorageHealth::Healthy, StorageHealth::Unavailable],
                |v| match v {
                    StorageHealth::Healthy | StorageHealth::Unavailable => {}
                },
            ),
            &["healthy", "unavailable"],
        ),
        (
            "storagePools.reason",
            domain(
                &[
                    StorageReason::Missing,
                    StorageReason::Identity,
                    StorageReason::Permission,
                    StorageReason::Unsupported,
                    StorageReason::Io,
                    StorageReason::Incomplete,
                ],
                |v| match v {
                    StorageReason::Missing
                    | StorageReason::Identity
                    | StorageReason::Permission
                    | StorageReason::Unsupported
                    | StorageReason::Io
                    | StorageReason::Incomplete => {}
                },
            ),
            &[
                "missing",
                "identity",
                "permission",
                "unsupported",
                "io",
                "incomplete",
            ],
        ),
        (
            "storagePools.capacitySource",
            domain(
                &[CapacitySource::Implicit, CapacitySource::Explicit],
                |v| match v {
                    CapacitySource::Implicit | CapacitySource::Explicit => {}
                },
            ),
            &["implicit", "explicit"],
        ),
    ];
    for (name, actual, released) in cases {
        assert_eq!(actual, released, "{name}: the released server's domain");
    }
}

/// Every capability on. Nested virtualization on excludes a reason, so the
/// variants with a reason have it off.
fn capabilities(runtime_kind: RuntimeKind, reason: Option<NestedVirtReason>) -> DaemonCapabilities {
    let nested_virt = reason.is_none();
    DaemonCapabilities {
        protocol_version: "1.0".into(),
        binary_frames: true,
        cancellation: true,
        operation_wal: true,
        host_inventory: true,
        max_binary_chunk_bytes: 1_048_576,
        stream_window_chunks: 4,
        runtime_kind,
        egress_policy: true,
        terminal: true,
        host_terminal: true,
        host_commands: true,
        host_files: true,
        host_command_max_ms: Some(60_000),
        agent_policy_revision: 7,
        require_host_terminal_totp: true,
        policy_revision: 3,
        host_managed_sandbox_ceiling: 250,
        max_lease_ms: Some(86_400_000),
        image: Some(ImageCapabilitiesV11 {
            fetch: true,
            serve: true,
            publish: true,
            capture: true,
            accept_foreign: true,
            lease_from_ready: true,
            formats: vec!["unified".into()],
            build: true,
            build_shrink: true,
            accept_foreign_builds: true,
        }),
        egress_refused_hints: true,
        template_startup: true,
        credentials: Some(CredentialCapabilitiesV11 {
            files: true,
            env: true,
            proxy: true,
            sealed_return: true,
            checkpoint: true,
            spec_transfer: true,
            max_bundle_bytes: 1_048_576,
            return_key_epoch: 2,
        }),
        egress: EgressCapabilitiesV11 {
            open: true,
            guard: true,
        },
        max_output_chunk_bytes: Some(65_536),
        census_entry_results: true,
        quiesce: true,
        terminal_resume: Some(TerminalResumeCapabilityV11 { grace_ms: 120_000 }),
        pending_receipts: true,
        expiry_status_results: true,
        expiry_observation_status: true,
        observation_fence: true,
        command_retire: true,
        guest_sudo: true,
        nested_virt,
        nested_virt_for_others: nested_virt,
        nested_virt_reason: reason,
        boot_identity: BOOT_IDENTITY_VERSION,
        disk_offload: true,
        tunnel: Some(TunnelCapabilityV11 {
            client_sha256: "ab".repeat(32),
            max_tunnels: 16,
            allow_for_others: true,
            live_ports: true,
        }),
        tunnel_ports: true,
        channels: Some(ChannelsCapability {
            kinds: vec![
                ChannelKind::Pty,
                ChannelKind::Exec,
                ChannelKind::Tcp,
                ChannelKind::Unix,
            ],
        }),
    }
}

/// The update channel block (index into `control_host_update.json`
/// `helloUpdate`), the VM capacity and the storage pools come from the shared
/// fixtures, which hold values valid in every release. Their structs are
/// destructured without `..`: a new field does not compile until this test
/// sets it (a strict 1.5.x server refuses unknown keys there too, and those
/// objects are strict on every server).
fn hello(capabilities: DaemonCapabilities, update: usize) -> Value {
    let base: Value =
        serde_json::from_str(include_str!("../fixtures/control_hello_daemon.json")).unwrap();
    let updates: Value =
        serde_json::from_str(include_str!("../fixtures/control_host_update.json")).unwrap();
    let update: HelloUpdate =
        serde_json::from_value(updates["helloUpdate"][update].clone()).unwrap();
    let HelloUpdate {
        channel: _,
        remote: _,
        method: _,
        under_service: _,
        target: _,
        guard_version: _,
        pending_action: _,
        disabled: _,
        disabled_reason: _,
    } = &update;
    let vm_capacity: VmCapacityV11 = serde_json::from_value(base["vmCapacity"].clone()).unwrap();
    let VmCapacityV11 {
        memory_budget_mi_b: _,
        max_cpu_count: _,
        vcpu_budget: _,
    } = &vm_capacity;
    let storage_pools: Vec<StoragePoolV11> =
        serde_json::from_value(base["storagePools"].clone()).unwrap();
    for pool in &storage_pools {
        let StoragePoolV11 {
            name: _,
            marker: _,
            health: _,
            reason: _,
            total_bytes: _,
            used_bytes: _,
            free_bytes: _,
            capacity_gi_b: _,
            total_based_capacity_gi_b: _,
            capacity_source: _,
            derivation_total_bytes: _,
            derivation_free_bytes: _,
            derivation_committed_bytes: _,
            derivation_actual_bytes: _,
            derivation_headroom_bytes: _,
            implicit_ceiling_gi_b: _,
            draining: _,
        } = pool;
    }
    let message = DaemonControlMessage::Hello {
        id: "hello-1".into(),
        protocol_version: "1.0".into(),
        supported_protocol_versions: vec!["1.0".into()],
        daemon: Box::new(DaemonHello {
            host_id: "host-fixture".into(),
            label: "Fixture host".into(),
            version: Some("1.6.0".into()),
            incus_version: Some("6.0.5".into()),
            capabilities,
        }),
        update: Some(Box::new(update)),
        inventory: HostInventorySnapshot {
            host_id: "host-fixture".into(),
            schedulable: true,
            sandbox_count: 0,
        },
        vm_capacity,
        storage_pools,
        quiescing: true,
    };
    // The daemon's own encoder (`sandbox_relay::plain_frame`).
    let text = WireCodes::CURRENT.encode(&message, None).unwrap().text;
    serde_json::from_str(&text).unwrap()
}

fn hellos() -> Value {
    // Update blocks: a pending action, then a disabled agent with its reason.
    let built: Vec<(DaemonCapabilities, usize)> = variants()
        .into_iter()
        .enumerate()
        .map(|(i, (runtime, reason))| (capabilities(runtime, reason), [1, 6][i % 2]))
        .collect();
    json!({
        // What the daemon offers at the upgrade, hello2 first.
        "offer": SANDBOX_RELAY_OFFER,
        "hello2": built.iter().map(|(c, u)| hello(c.clone(), *u)).collect::<Vec<_>>(),
        "strict": built
            .iter()
            .map(|(c, u)| hello(c.for_strict_server().unwrap(), *u))
            .collect::<Vec<_>>(),
    })
}

fn keys(value: &Value) -> BTreeSet<String> {
    value.as_object().unwrap().keys().cloned().collect()
}

#[test]
fn the_strict_hellos_use_exactly_the_frozen_keys_and_the_fixture_is_current() {
    let hellos = hellos();
    // Together the strict variants exercise every frozen key, top level and
    // nested, and nothing else.
    let mut top = BTreeSet::new();
    let mut nested = std::collections::BTreeMap::<String, BTreeSet<String>>::new();
    for hello in hellos["strict"].as_array().unwrap() {
        let capabilities = &hello["daemon"]["capabilities"];
        top.extend(keys(capabilities));
        for (key, _) in STRICT_SERVER_NESTED_CAPABILITY_KEYS {
            nested
                .entry((*key).into())
                .or_default()
                .extend(keys(&capabilities[*key]));
        }
    }
    let frozen: BTreeSet<String> = STRICT_SERVER_CAPABILITY_KEYS
        .iter()
        .map(|k| (*k).to_owned())
        .collect();
    assert_eq!(top, frozen);
    for (key, frozen) in STRICT_SERVER_NESTED_CAPABILITY_KEYS {
        let frozen: BTreeSet<String> = frozen.iter().map(|k| (*k).to_owned()).collect();
        assert_eq!(nested[*key], frozen, "{key}");
    }
    // The hello2 hellos withhold nothing: the strict ones are a projection.
    for (full, strict) in hellos["hello2"]
        .as_array()
        .unwrap()
        .iter()
        .zip(hellos["strict"].as_array().unwrap())
    {
        let mut projected = full.clone();
        let capabilities = projected["daemon"]["capabilities"].as_object_mut().unwrap();
        capabilities.retain(|key, _| STRICT_SERVER_CAPABILITY_KEYS.contains(&key.as_str()));
        for (key, nested) in STRICT_SERVER_NESTED_CAPABILITY_KEYS {
            if let Some(inner) = capabilities.get_mut(*key).and_then(|v| v.as_object_mut()) {
                inner.retain(|key, _| nested.contains(&key.as_str()));
            }
        }
        assert_eq!(&projected, strict);
        assert_eq!(full["daemon"]["capabilities"]["bootIdentity"], json!(1));
    }

    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE);
    if std::env::var_os("WSSP_RECORD_RELEASED_SERVER_HELLO").is_some() {
        std::fs::write(&path, serde_json::to_string_pretty(&hellos).unwrap() + "\n").unwrap();
    }
    let recorded: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        recorded, hellos,
        "{FIXTURE} is stale; re-record it (see this file's header)"
    );
}
