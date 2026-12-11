//! Preview tunnels: runtime tunnel-port changes (`tunnel_ports.rs`) against
//! the executable incus shim (no VM).

use std::sync::{Arc, Mutex};

use sandbox_protocol::{SandboxErrorCode, TunnelPortsOutcomeV11 as Outcome};

use super::client::IncusClient;
use super::network::{
    SandboxNetworkPlan, TUNNEL_INGRESS_RULE_TAG, sandbox_network_names, test_plan,
    with_tunnel_variant,
};
use super::shim_tests::{client_for, client_for_with_log};
use crate::egress::TunnelPortsPending;

fn tunnel_plan(ports: &[u16]) -> SandboxNetworkPlan {
    let mut plan = test_plan("sbx-1");
    let settings = plan.settings.as_mut().expect("settings");
    settings.tunnel_ports = Some(ports.to_vec());
    plan.rules = with_tunnel_variant(&plan.rules, plan.gateway, ports);
    plan
}

fn applied(client: &IncusClient, plan: &SandboxNetworkPlan) {
    let lock = client.sandbox_lock("sbx-1");
    let _guard = lock.lock().unwrap_or_else(|err| err.into_inner());
    client.apply_sandbox_network(plan).expect("apply");
    client.clear_pending_cleanup("sbx-1").expect("adopt");
}

/// The live ACL against the record (with the pending-variant tolerance),
/// as readiness and reconnect compare them; and, while nothing is pending,
/// a re-apply validates (instead of recreating) too.
fn live_matches_record(client: &IncusClient, plan: &SandboxNetworkPlan) -> bool {
    let matches = client.live_acl_matches_record("sbx-1");
    if matches
        && client
            .persisted_enforcement_plan("sbx-1")
            .unwrap()
            .settings
            .unwrap()
            .tunnel_pending
            .is_none()
    {
        let lock = client.sandbox_lock("sbx-1");
        let _guard = lock.lock().unwrap_or_else(|err| err.into_inner());
        client
            .apply_sandbox_network(plan)
            .expect("re-apply validates");
    }
    matches
}

/// The live tunnel rule's destination ports, or None without one.
fn live_tunnel_ports(client: &IncusClient) -> Option<String> {
    let (_, acl) = sandbox_network_names("sbx-1");
    let observed = client.read_sandbox_acl(&acl).expect("read").expect("acl");
    let tagged: Vec<_> = observed
        .ingress
        .iter()
        .filter(|rule| rule.description == TUNNEL_INGRESS_RULE_TAG)
        .collect();
    assert!(tagged.len() <= 1);
    if let Some(rule) = tagged.first() {
        assert_eq!(
            observed.ingress[0].description, TUNNEL_INGRESS_RULE_TAG,
            "the tunnel rule stays the first ingress rule"
        );
        return Some(rule.destination_port.clone());
    }
    None
}

fn recorded(client: &IncusClient) -> crate::egress::EgressSettings {
    client
        .persisted_enforcement_plan("sbx-1")
        .and_then(|plan| plan.settings)
        .expect("recorded settings")
}

fn update(
    client: &IncusClient,
    revision: u64,
    ports: &[u16],
) -> (crate::TunnelPortsUpdate, Vec<Vec<u16>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    let result = client
        .update_tunnel_ports("sbx-1", revision, ports, &move |kept: &[u16]| {
            sink.lock().unwrap().push(kept.to_vec());
        })
        .expect("update");
    let seen = seen.lock().unwrap().clone();
    (result, seen)
}

#[test]
fn ports_are_added_and_removed_in_the_acl_and_the_record_together() {
    let client = client_for("running");
    let plan = tunnel_plan(&[3000]);
    applied(&client, &plan);
    assert_eq!(live_tunnel_ports(&client).as_deref(), Some("3000"));

    // Add 4000: the client may keep forwarding only what both variants keep.
    let (result, kept) = update(&client, 1, &[3000, 4000]);
    assert_eq!(result.outcome, Outcome::Applied);
    assert_eq!(result.revision, 1);
    assert_eq!(kept, vec![vec![3000]]);
    assert_eq!(live_tunnel_ports(&client).as_deref(), Some("3000,4000"));
    let settings = recorded(&client);
    assert_eq!(settings.tunnel_ports, Some(vec![3000, 4000]));
    assert_eq!(settings.tunnel_revision, 1);
    assert_eq!(settings.tunnel_pending, None);
    assert!(live_matches_record(&client, &plan));

    // A stale or repeated revision changes nothing and reports the recorded one.
    let (result, kept) = update(&client, 1, &[9999]);
    assert_eq!((result.outcome, result.revision), (Outcome::Applied, 1));
    assert!(kept.is_empty(), "no client is touched for a stale revision");
    assert_eq!(live_tunnel_ports(&client).as_deref(), Some("3000,4000"));

    // Remove 3000: the client must stop forwarding it before the ACL changes.
    let (result, kept) = update(&client, 2, &[4000]);
    assert_eq!((result.outcome, result.revision), (Outcome::Applied, 2));
    assert_eq!(kept, vec![vec![4000]]);
    assert_eq!(live_tunnel_ports(&client).as_deref(), Some("4000"));
    assert!(live_matches_record(&client, &plan));

    // Remove every port: pinned, nothing admitted.
    let (result, kept) = update(&client, 3, &[]);
    assert_eq!((result.outcome, result.revision), (Outcome::Applied, 3));
    assert_eq!(kept, vec![Vec::<u16>::new()]);
    assert_eq!(live_tunnel_ports(&client), None);
    assert_eq!(recorded(&client).tunnel_ports, Some(vec![]));
    assert!(live_matches_record(&client, &plan));
    assert!(
        client
            .persisted_enforcement_plan("sbx-1")
            .unwrap()
            .pinned_guest_address()
            .is_some(),
        "a tunnel sandbox with no ports stays pinned"
    );

    // And back.
    let (result, _) = update(&client, 4, &[5173]);
    assert_eq!((result.outcome, result.revision), (Outcome::Applied, 4));
    assert_eq!(live_tunnel_ports(&client).as_deref(), Some("5173"));
    assert!(live_matches_record(&client, &plan));
}

#[test]
fn first_declaration_uses_the_existing_guest_pin() {
    let client = client_for("running");
    // No plan on this host.
    let (result, kept) = update(&client, 1, &[3000]);
    assert_eq!(result.outcome, Outcome::Absent);
    assert!(kept.is_empty());
    // An ordinary sandbox already has a pin and an ACL with no tunnel rule.
    let plain = test_plan("sbx-1");
    applied(&client, &plain);
    assert_eq!(live_tunnel_ports(&client), None);
    let (result, kept) = update(&client, 1, &[3000]);
    assert_eq!((result.outcome, result.revision), (Outcome::Applied, 1));
    assert_eq!(kept, vec![Vec::<u16>::new()]);
    let enabled = client.persisted_enforcement_plan("sbx-1").unwrap();
    assert_eq!(enabled.guest_ipv4(), plain.guest_ipv4());
    assert_eq!(
        enabled.rules,
        with_tunnel_variant(&plain.rules, plain.gateway, &[3000])
    );
    assert_eq!(live_tunnel_ports(&client).as_deref(), Some("3000"));
    assert!(live_matches_record(&client, &plain));
    let (result, _) = update(&client, 2, &[]);
    assert_eq!((result.outcome, result.revision), (Outcome::Applied, 2));
    assert_eq!(recorded(&client).tunnel_ports, Some(vec![]));
    assert_eq!(live_tunnel_ports(&client), None);
    assert!(live_matches_record(&client, &plain));
    // Malformed requests never reach the host's state.
    let err = client
        .update_tunnel_ports("sbx-1", 1, &[4000, 3000], &|_| {})
        .expect_err("unordered");
    assert_eq!(err.code, SandboxErrorCode::ProtocolError);
    let err = client
        .update_tunnel_ports("sbx-1", 0, &[3000], &|_| {})
        .expect_err("revision 0");
    assert_eq!(err.code, SandboxErrorCode::ProtocolError);
}

/// Write an unconfirmed change by hand: the record says pending, the live
/// ACL carries `live` (one of the variants, or another one).
fn leave_pending(client: &IncusClient, revision: u64, ports: &[u16], live: &[u16]) {
    let path = client.plans_dir().join("sbx-1.json");
    let mut record: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    if record["settings"]["tunnel_ports"].is_null() {
        record["settings"]["tunnel_ports"] = serde_json::json!([]);
        record[super::tunnel_ports::FIRST_ACTIVATION] = true.into();
    }
    record["settings"]["tunnel_pending"] = serde_json::to_value(TunnelPortsPending {
        revision,
        ports: ports.to_vec(),
    })
    .unwrap();
    std::fs::write(&path, record.to_string()).unwrap();
    let plan = client.persisted_enforcement_plan("sbx-1").unwrap();
    let (_, acl) = sandbox_network_names("sbx-1");
    client
        .update_acl(&acl, std::time::Duration::from_secs(10), |metadata| {
            let rules = with_tunnel_variant(&plan.rules, plan.gateway, live);
            metadata["ingress"] = rules
                .iter()
                .filter(|rule| rule.direction == super::network::AclDirection::Ingress)
                .map(super::acl::api_rule)
                .collect::<Vec<_>>()
                .into();
            Ok(())
        })
        .expect("seed the live ACL");
}

#[test]
fn first_declaration_recovers_with_a_fresh_client_on_either_side_of_the_acl_write() {
    for live in [&[][..], &[3000][..]] {
        let client = client_for("running");
        let plain = test_plan("sbx-1");
        applied(&client, &plain);
        // Interrupt the actual update after intent is durable and before
        // Incus receives the conditional write.
        let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            client.update_tunnel_ports("sbx-1", 1, &[3000], &|kept| {
                assert!(kept.is_empty());
                panic!("interrupted before the conditional write");
            })
        }));
        assert!(interrupted.is_err());
        assert_eq!(recorded(&client).tunnel_ports, Some(vec![]));
        assert_eq!(recorded(&client).tunnel_pending.unwrap().revision, 1);
        assert_eq!(live_tunnel_ports(&client), None);
        if !live.is_empty() {
            // Also cover the state left if Incus applied the conditional
            // write but the daemon died before committing the record.
            leave_pending(&client, 1, &[3000], live);
        }
        let mut restarted = IncusClient::new(client.binary.clone(), client.project.clone());
        restarted.state_dir = client.state_dir.clone();
        drop(client);
        assert!(live_matches_record(&restarted, &plain));
        let pending = restarted.persisted_enforcement_plan("sbx-1").unwrap();
        assert!(pending.tunnel_first_activation);
        assert!(!pending.tunnel_enabled());
        assert!(pending.tunnel_target_ports().is_empty());

        let (result, _) = update(&restarted, 1, &[3000]);
        assert_eq!((result.outcome, result.revision), (Outcome::Applied, 1));
        assert_eq!(live_tunnel_ports(&restarted).as_deref(), Some("3000"));
        let (replay, kept) = update(&restarted, 1, &[5173]);
        assert_eq!((replay.outcome, replay.revision), (Outcome::Applied, 1));
        assert!(kept.is_empty());
        assert_eq!(live_tunnel_ports(&restarted).as_deref(), Some("3000"));
        assert_eq!(recorded(&restarted).tunnel_pending, None);
        assert!(restarted.live_acl_matches_record("sbx-1"));
    }
}

#[test]
fn first_declaration_does_not_ratify_an_existing_unrecorded_rule() {
    let client = client_for("running");
    let plain = test_plan("sbx-1");
    applied(&client, &plain);
    let path = client.plans_dir().join("sbx-1.json");
    let committed = std::fs::read(&path).unwrap();
    leave_pending(&client, 1, &[3000], &[3000]);
    std::fs::write(path, committed).unwrap();

    let error = client
        .update_tunnel_ports("sbx-1", 1, &[3000], &|_| {})
        .expect_err("unrecorded tunnel rule");
    assert_eq!(error.code, SandboxErrorCode::IdempotencyConflict);
    assert_eq!(recorded(&client).tunnel_ports, None);
    assert_eq!(recorded(&client).tunnel_pending, None);
    assert!(!client.live_acl_matches_record("sbx-1"));
}

#[test]
fn older_inline_cli_keeps_compact_updates_and_refuses_an_unrecoverable_write() {
    let (client, log) = client_for_with_log("running");
    applied(&client, &tunnel_plan(&[]));
    let inline_cli = log.parent().unwrap().join("cli-without-data-file");
    std::fs::write(&inline_cli, "").unwrap();
    let mut restarted = IncusClient::new(client.binary.clone(), client.project.clone());
    restarted.state_dir = client.state_dir.clone();
    assert!(!restarted.supports_live_tunnel_ports());
    // A sandbox enabled at create can still change ports on the inline CLI.
    assert_eq!(update(&restarted, 1, &[3000]).0.outcome, Outcome::Applied);

    // Standalone DNS fences can grow an ACL past the inline argv limit.
    std::fs::remove_file(&inline_cli).unwrap();
    seed_large_dns_acl(&client);
    std::fs::write(&inline_cli, "").unwrap();
    let error = restarted
        .update_tunnel_ports("sbx-1", 2, &[5173], &|_| {
            panic!("must not prepare an oversized PUT")
        })
        .expect_err("too large for the inline CLI");
    assert_eq!(error.code, SandboxErrorCode::HostRuntimeUnsupported);
    assert_eq!(recorded(&restarted).tunnel_pending, None);
    assert_eq!(recorded(&restarted).tunnel_revision, 1);
    assert_eq!(live_tunnel_ports(&restarted).as_deref(), Some("3000"));
}

fn seed_large_dns_acl(client: &IncusClient) {
    let (_, acl) = sandbox_network_names("sbx-1");
    client
        .update_acl(&acl, std::time::Duration::from_secs(10), |metadata| {
            metadata["egress"] = (0..1000)
                .map(|index| {
                    serde_json::json!({
                        "action": "reject", "destination": "128.66.0.7/32", "state": "enabled",
                        "description": format!("wssp-dns-fence-{index:04}"),
                    })
                })
                .collect::<Vec<_>>()
                .into();
            Ok(())
        })
        .unwrap();
}

#[test]
fn oversized_pending_acl_rolls_back_on_a_cold_streaming_cli_without_a_hello() {
    let client = client_for("running");
    applied(&client, &test_plan("sbx-1"));
    seed_large_dns_acl(&client);
    leave_pending(&client, 1, &[3000], &[3000]);
    let mut restarted = IncusClient::new(client.binary.clone(), client.project.clone());
    restarted.state_dir = client.state_dir.clone();
    drop(client);
    {
        let lock = restarted.sandbox_lock("sbx-1");
        let _guard = lock.lock().unwrap_or_else(|err| err.into_inner());
        restarted.resolve_tunnel_pending_locked("sbx-1").unwrap();
    }
    assert_eq!(recorded(&restarted).tunnel_pending, None);
    assert_eq!(live_tunnel_ports(&restarted), None);
    let (_, acl) = sandbox_network_names("sbx-1");
    assert_eq!(
        restarted
            .read_sandbox_acl(&acl)
            .unwrap()
            .unwrap()
            .egress
            .len(),
        1000
    );
}

#[test]
fn a_query_that_dies_before_parsing_never_qualifies_the_cli() {
    let (client, log) = client_for_with_log("running");
    let fail_probe = log.parent().unwrap().join("cli-query-exits-before-parsing");
    std::fs::write(&fail_probe, "").unwrap();
    assert!(!client.supports_live_tunnel_ports());
    assert!(!client.supports_live_tunnel_ports());
    std::fs::remove_file(fail_probe).unwrap();
    assert!(client.supports_live_tunnel_ports());
}

#[test]
fn first_declaration_rollback_waits_for_streaming_and_restores_the_plain_plan() {
    let (client, log) = client_for_with_log("running");
    applied(&client, &test_plan("sbx-1"));
    let inline_cli = log.parent().unwrap().join("cli-without-data-file");
    let error = client
        .update_tunnel_ports("sbx-1", 1, &[3000], &|_| {
            std::fs::write(&inline_cli, "").unwrap();
        })
        .expect_err("first declaration cannot fall back to an inline request");
    assert_eq!(error.code, SandboxErrorCode::HostRuntimeUnsupported);
    assert_eq!(recorded(&client).tunnel_pending.unwrap().revision, 1);
    assert_eq!(recorded(&client).tunnel_ports, Some(vec![]));
    assert_eq!(live_tunnel_ports(&client), None);
    assert!(client.live_acl_matches_record("sbx-1"));
    // Also cover a landed PUT and restart while the CLI can only send inline.
    std::fs::remove_file(&inline_cli).unwrap();
    leave_pending(&client, 1, &[3000], &[3000]);
    std::fs::write(&inline_cli, "").unwrap();
    let mut restarted = IncusClient::new(client.binary.clone(), client.project.clone());
    restarted.state_dir = client.state_dir.clone();
    let lock = restarted.sandbox_lock("sbx-1");
    let _guard = lock.lock().unwrap();
    assert!(
        restarted.probe_atomic_acl_updates(),
        "the inline path works"
    );
    assert_eq!(
        restarted
            .resolve_tunnel_pending_locked("sbx-1")
            .unwrap_err()
            .code,
        SandboxErrorCode::HostRuntimeUnsupported
    );
    assert_eq!(recorded(&restarted).tunnel_pending.unwrap().revision, 1);
    assert_eq!(live_tunnel_ports(&restarted).as_deref(), Some("3000"));
    assert!(restarted.live_acl_matches_record("sbx-1"));
    std::fs::remove_file(&inline_cli).unwrap();
    restarted.resolve_tunnel_pending_locked("sbx-1").unwrap();
    assert_eq!(recorded(&restarted).tunnel_pending, None);
    assert_eq!(recorded(&restarted).tunnel_ports, None);
    assert_eq!(live_tunnel_ports(&restarted), None);
}

#[test]
fn first_declaration_marker_survives_legacy_rollback_and_is_ignored_after_legacy_commit() {
    let client = client_for("running");
    applied(&client, &test_plan("sbx-1"));
    leave_pending(&client, 1, &[3000], &[]);
    let path = client.plans_dir().join("sbx-1.json");
    let mut record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    // 1.6.0 can clear or settle its pending tuple and leaves the unknown envelope field alone.
    record["settings"]["tunnel_pending"] = serde_json::Value::Null;
    std::fs::write(&path, record.to_string()).unwrap();
    assert!(
        !client
            .persisted_enforcement_plan("sbx-1")
            .unwrap()
            .tunnel_enabled()
    );
    record["settings"]["tunnel_revision"] = 1.into();
    std::fs::write(path, record.to_string()).unwrap();
    assert!(
        client
            .persisted_enforcement_plan("sbx-1")
            .unwrap()
            .tunnel_enabled()
    );
}

#[test]
fn an_unconfirmed_change_is_tolerated_only_as_its_two_variants_and_rolled_back_first() {
    let client = client_for("running");
    let plan = tunnel_plan(&[3000]);
    applied(&client, &plan);

    // The write landed but the commit did not (a crash): no drift.
    leave_pending(&client, 1, &[3000, 4000], &[3000, 4000]);
    assert!(live_matches_record(&client, &plan));
    // The client may forward only what both variants admit.
    assert_eq!(
        client
            .persisted_enforcement_plan("sbx-1")
            .unwrap()
            .tunnel_target_ports(),
        vec![3000]
    );
    // The write never landed: no drift either.
    leave_pending(&client, 1, &[3000, 4000], &[3000]);
    assert!(live_matches_record(&client, &plan));
    // Any third variant is drift.
    leave_pending(&client, 1, &[3000, 4000], &[3000, 9999]);
    assert!(!live_matches_record(&client, &plan));
    // ... and the update refuses to launder it.
    let err = client
        .update_tunnel_ports("sbx-1", 2, &[5173], &|_| {})
        .expect_err("unknown live variant");
    assert_eq!(err.code, SandboxErrorCode::IdempotencyConflict);
    assert_eq!(live_tunnel_ports(&client).as_deref(), Some("3000,9999"));

    // A known variant is rolled back (confirmed) before the next change.
    leave_pending(&client, 1, &[3000, 4000], &[3000, 4000]);
    let (result, kept) = update(&client, 2, &[5173]);
    assert_eq!((result.outcome, result.revision), (Outcome::Applied, 2));
    assert_eq!(kept, vec![Vec::<u16>::new()], "3000 is not kept by 2");
    assert_eq!(live_tunnel_ports(&client).as_deref(), Some("5173"));
    let settings = recorded(&client);
    assert_eq!(settings.tunnel_ports, Some(vec![5173]));
    assert_eq!(settings.tunnel_pending, None);
    assert!(live_matches_record(&client, &plan));

    // Resolving on its own (the DNS refresh's entry) restores the committed
    // variant and clears the pending change.
    leave_pending(&client, 3, &[1234], &[1234]);
    {
        let lock = client.sandbox_lock("sbx-1");
        let _guard = lock.lock().unwrap_or_else(|err| err.into_inner());
        client
            .resolve_tunnel_pending_locked("sbx-1")
            .expect("resolve");
    }
    assert_eq!(live_tunnel_ports(&client).as_deref(), Some("5173"));
    assert_eq!(recorded(&client).tunnel_pending, None);
    assert_eq!(recorded(&client).tunnel_revision, 2);
}

#[test]
fn the_recorded_rule_keeps_its_gateway_and_pin_across_changes() {
    let client = client_for("running");
    applied(&client, &tunnel_plan(&[3000]));
    let before = client.persisted_enforcement_plan("sbx-1").unwrap();
    update(&client, 1, &[3000, 8080]);
    let after = client.persisted_enforcement_plan("sbx-1").unwrap();
    assert_eq!(after.gateway, before.gateway);
    assert_eq!(after.pinned_guest_address(), before.pinned_guest_address());
    let rule = after
        .rules
        .iter()
        .find(|rule| rule.description == TUNNEL_INGRESS_RULE_TAG)
        .expect("tunnel rule");
    assert_eq!(rule.source, Some(format!("{}/32", after.gateway)));
    assert_eq!(rule.destination_port.as_deref(), Some("3000,8080"));
    // Every other recorded rule is untouched, in order.
    let others = |plan: &SandboxNetworkPlan| {
        plan.rules
            .iter()
            .filter(|rule| rule.description != TUNNEL_INGRESS_RULE_TAG)
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(others(&after), others(&before));
}
