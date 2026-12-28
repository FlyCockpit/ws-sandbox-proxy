//! Security-critical: supported packet path checker (M14).

use serde_json::{Value, json};

use super::*;

/// A reference host's ruleset (Incus, iptables-nft, netbird, two test
/// bridges), taken before the guard was loaded; identifiers replaced with
/// documentation ranges.
const SAMPLE_HOST_RULESET: &str = include_str!("fixtures/ruleset-before.json");

fn incus_acl_items(bridge: &str) -> Vec<Value> {
    let acl = format!("acl.{bridge}");
    vec![
        json!({"chain":{"family":"inet","table":"incus","name":acl}}),
        json!({"chain":{"family":"inet","table":"incus","name":format!("aclin.{bridge}"),"type":"filter","hook":"input","prio":0,"policy":"accept"}}),
        json!({"chain":{"family":"inet","table":"incus","name":format!("aclout.{bridge}"),"type":"filter","hook":"output","prio":0,"policy":"accept"}}),
        json!({"chain":{"family":"inet","table":"incus","name":format!("aclfwd.{bridge}"),"type":"filter","hook":"forward","prio":0,"policy":"accept"}}),
        json!({"rule":{"family":"inet","table":"incus","chain":format!("aclin.{bridge}"),"expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":bridge}},
            {"jump":{"target":acl}}
        ]}}),
        json!({"rule":{"family":"inet","table":"incus","chain":format!("aclout.{bridge}"),"expr":[
            {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":bridge}},
            {"jump":{"target":acl}}
        ]}}),
        json!({"rule":{"family":"inet","table":"incus","chain":format!("aclfwd.{bridge}"),"expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":bridge}},
            {"jump":{"target":acl}}
        ]}}),
        json!({"rule":{"family":"inet","table":"incus","chain":format!("aclfwd.{bridge}"),"expr":[
            {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":bridge}},
            {"jump":{"target":acl}}
        ]}}),
        json!({"rule":{"family":"inet","table":"incus","chain":acl,"expr":[
            {"match":{"op":"in","left":{"ct":{"key":"state"}},"right":["established","related"]}},
            {"accept":null}
        ]}}),
        json!({"rule":{"family":"inet","table":"incus","chain":acl,"expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":bridge}},
            {"drop":null}
        ]}}),
        json!({"rule":{"family":"inet","table":"incus","chain":acl,"expr":[
            {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":bridge}},
            {"drop":null}
        ]}}),
    ]
}

fn sample_host_ruleset() -> Value {
    let mut ruleset: Value = serde_json::from_str(SAMPLE_HOST_RULESET).unwrap();
    let arr = ruleset["nftables"].as_array_mut().unwrap();
    arr.extend(incus_acl_items("wsn-0000000000"));
    arr.extend(incus_acl_items("wsn-0000000001"));
    ruleset
}

fn links() -> Value {
    json!([
        {"ifindex":1,"ifname":"lo"},
        {"ifindex":2,"ifname":"wlan0"},
        {"ifindex":3,"ifname":"wt0","linkinfo":{"info_kind":"wireguard"}},
        {"ifindex":4,"ifname":"incusbr0","linkinfo":{"info_kind":"bridge"}},
        {"ifindex":5,"ifname":"veth3ca695be","master":"incusbr0","linkinfo":{"info_kind":"veth"}},
        {"ifindex":6,"ifname":"tap517db40c","master":"incusbr0","linkinfo":{"info_kind":"tun"}},
        {"ifindex":7,"ifname":"wsn-0000000000","linkinfo":{"info_kind":"bridge"}},
        {"ifindex":8,"ifname":"tap00000001","master":"wsn-0000000000","linkinfo":{"info_kind":"tun"}},
        {"ifindex":9,"ifname":"wsn-0000000001","linkinfo":{"info_kind":"bridge"}}
    ])
}

fn addrs() -> Value {
    json!([
        {"ifname":"lo","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8}]},
        {"ifname":"wlan0","addr_info":[{"family":"inet","local":"192.0.2.88","prefixlen":24}]},
        {"ifname":"wt0","addr_info":[{"family":"inet","local":"100.64.0.10","prefixlen":16}]},
        {"ifname":"incusbr0","addr_info":[{"family":"inet","local":"10.71.136.1","prefixlen":24}]},
        {"ifname":"wsn-0000000000","addr_info":[{"family":"inet","local":"10.250.77.1","prefixlen":24}]},
        {"ifname":"wsn-0000000001","addr_info":[{"family":"inet","local":"10.250.78.1","prefixlen":24}]}
    ])
}

fn qdiscs() -> Value {
    json!([
        {"kind":"noqueue","handle":"0:","dev":"lo","root":true},
        {"kind":"fq_codel","handle":"0:","dev":"wlan0","root":true},
        {"kind":"noqueue","handle":"0:","dev":"wsn-0000000000","root":true}
    ])
}

fn uplinks() -> Vec<String> {
    vec!["wlan0".into()]
}

fn run(ruleset: &Value, links: &Value, addrs: &Value, qdiscs: &Value) -> PathReport {
    check(&PathInputs {
        ruleset,
        links,
        addresses: addrs,
        qdiscs,
        uplinks: &uplinks(),
    })
    .unwrap()
}

fn with_items(extra: Vec<Value>) -> Value {
    let mut ruleset = sample_host_ruleset();
    ruleset["nftables"].as_array_mut().unwrap().extend(extra);
    ruleset
}

fn healthy() -> PathReport {
    run(&sample_host_ruleset(), &links(), &addrs(), &qdiscs())
}

#[test]
fn sample_host_shape_is_healthy() {
    let report = healthy();
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert!(report.excluded.is_empty());
    assert_eq!(
        report.bridges,
        [
            GatewayPair {
                bridge: "wsn-0000000000".into(),
                gateway: "10.250.77.1".parse().unwrap()
            },
            GatewayPair {
                bridge: "wsn-0000000001".into(),
                gateway: "10.250.78.1".parse().unwrap()
            }
        ]
    );
    assert_eq!(
        report.anti_spoof,
        [AntiSpoofPort {
            port: "tap00000001".into(),
            ifindex: 8,
            bridge: "wsn-0000000000".into(),
            allow: Some(AntiSpoofAllow {
                mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x00],
                guest_ip: "10.250.77.2".parse().unwrap(),
                gateway: "10.250.77.1".parse().unwrap(),
            }),
        }]
    );
    assert!(report.foreign_incus_chains.is_empty());
    let subnets: Vec<String> = report
        .sandbox_subnets
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(subnets, ["10.250.77.0/24", "10.250.78.0/24"]);
}

#[test]
fn our_own_chains_never_count_as_early_or_foreign_netdev() {
    let report = run(
        &with_items(vec![
            json!({"chain":{"family":"inet","table":"wssp_guard","name":"pre","hook":"prerouting","prio":-310,"type":"filter","policy":"accept"}}),
            json!({"chain":{"family":"inet","table":"wssp_guard","name":"input","hook":"input","prio":-300,"type":"filter","policy":"accept"}}),
            json!({"chain":{"family":"netdev","table":"wssp_guard","name":"ingress_tap00000001","hook":"ingress","prio":-310,"type":"filter","policy":"drop","dev":"tap00000001"}}),
            // nft 1.0.9 omits `"dev"` on our own netdev table; still ours (verified by verify_netdev_readback).
            json!({"chain":{"family":"netdev","table":"wssp_guard","name":"ingress_tap00000001","hook":"ingress","prio":-310,"type":"filter","policy":"drop"}}),
            json!({"table":{"family":"bridge","name":"wssp_guard"}}),
            json!({"chain":{"family":"bridge","table":"wssp_guard","name":"pre","hook":"prerouting","prio":-310,"type":"filter","policy":"accept"}}),
            json!({"chain":{"family":"bridge","table":"wssp_guard","name":"input","hook":"input","prio":-310,"type":"filter","policy":"accept"}}),
        ]),
        &links(),
        &addrs(),
        &qdiscs(),
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn each_unsupported_path_is_a_finding() {
    let cases: Vec<(Value, &str)> = vec![
        (
            json!({"flowtable":{"family":"inet","table":"qual","name":"ft","hook":"ingress","prio":0,"dev":"lo"}}),
            "flowtable:inet/qual/ft",
        ),
        (
            json!({"flowtable":{"family":"ip","table":"x","name":"hw","flags":["offload"]}}),
            "flowtable:ip/x/hw",
        ),
        (
            json!({"rule":{"family":"inet","table":"fw","chain":"fwd","expr":[{"flow":{"op":"add","flowtable":"@ft"}}]}}),
            "flow_offload:inet/fw/fwd",
        ),
        (
            json!({"chain":{"family":"ip","table":"raw","name":"PREROUTING","hook":"prerouting","prio":-310,"type":"filter"}}),
            "early_chain:ip/raw/PREROUTING@-310",
        ),
        (
            json!({"chain":{"family":"inet","table":"x","name":"early","hook":"forward","prio":-400,"type":"filter"}}),
            "early_chain:inet/x/early@-400",
        ),
        (
            json!({"chain":{"family":"inet","table":"x","name":"nat","hook":"input","prio":-300,"type":"nat"}}),
            "early_chain:inet/x/nat@-300",
        ),
        (
            json!({"chain":{"family":"netdev","table":"n","name":"in","hook":"ingress","prio":0,"dev":"wsn-0000000000"}}),
            "netdev_chain:n/in/ingress",
        ),
        (
            json!({"chain":{"family":"netdev","table":"n","name":"port","hook":"egress","prio":0,"dev":["eth9","tap00000001"]}}),
            "netdev_chain:n/port/egress",
        ),
        (
            // Incus 7.7 `netdev incus` srcmac chain on a sandbox tap stays a finding: the guard owns anti-spoofing.
            json!({"chain":{"family":"netdev","table":"incus","name":"srcmac.wssp_wssp-sbx-11da0bbc-617e-4396-bd99-89da9aecea99.eth0","hook":"ingress","prio":-100,"type":"filter","policy":"accept","dev":"tap00000001"}}),
            "netdev_chain:incus/srcmac.wssp_wssp-sbx-11da0bbc-617e-4396-bd99-89da9aecea99.eth0/ingress",
        ),
        (
            json!({"chain":{"family":"netdev","table":"n","name":"up","hook":"ingress","prio":0,"dev":"wlan0"}}),
            "netdev_chain:n/up/ingress",
        ),
        (
            // An apparently "off-path" foreign netdev chain on enp193s0 can `fwd to`
            // directly into a sandbox tap and MUST still be a finding.
            json!({"chain":{"family":"netdev","table":"n","name":"other","hook":"ingress","prio":0,"dev":"enp193s0"}}),
            "netdev_chain:n/other/ingress",
        ),
        (
            json!({"chain":{"family":"inet","table":"n","name":"ing","hook":"ingress","prio":0,"dev":"enp193s0"}}),
            "inet_chain:n/ing/ingress",
        ),
        (
            json!({"table":{"family":"bridge","name":"docker"}}),
            "bridge_table:docker",
        ),
        (
            // A bridge prerouting (broute) chain inside `bridge incus` is a finding.
            json!({"chain":{"family":"bridge","table":"incus","name":"broute","hook":"prerouting","prio":-300,"type":"filter","policy":"accept"}}),
            "bridge_chain:incus/broute/prerouting",
        ),
        (
            // A policy-drop chain inside `bridge incus` is not positively off-path.
            json!({"chain":{"family":"bridge","table":"incus","name":"in.other","hook":"input","prio":-200,"type":"filter","policy":"drop"}}),
            "bridge_chain:incus/in.other/input",
        ),
        (
            // A `bridge incus` rule referencing a sandbox tap port is a finding (guard owns anti-spoofing).
            json!({"rule":{"family":"bridge","table":"incus","chain":"in.wssp_wssp-sbx-1.eth0","expr":[
                {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"tap00000001"}},
                {"drop":null}
            ]}}),
            "bridge_chain:incus/in.wssp_wssp-sbx-1.eth0",
        ),
        (
            // A `bridge incus` rule matching a set `@sandbox_ports` is not positively off-path.
            json!({"rule":{"family":"bridge","table":"incus","chain":"in.other.eth0","expr":[
                {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"@sandbox_ports"}},
                {"drop":null}
            ]}}),
            "bridge_chain:incus/in.other.eth0",
        ),
        (
            // An unconditional/MAC-only `bridge incus` rule lacks positive non-sandbox iifname scoping.
            json!({"rule":{"family":"bridge","table":"incus","chain":"in.other.eth0","expr":[
                {"match":{"op":"==","left":{"payload":{"protocol":"ether","field":"saddr"}},"right":"02:00:00:00:00:01"}},
                {"drop":null}
            ]}}),
            "bridge_chain:incus/in.other.eth0",
        ),
        (
            // A non-filter statement (mangle/fwd/dup) inside `bridge incus` is a finding.
            json!({"rule":{"family":"bridge","table":"incus","chain":"in.other.eth0","expr":[
                {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"tap517db40c"}},
                {"mangle":{"key":{"meta":{"key":"mark"}},"value":1}}
            ]}}),
            "bridge_chain:incus/in.other.eth0",
        ),
    ];
    for (item, want) in cases {
        let report = run(
            &with_items(vec![item.clone()]),
            &links(),
            &addrs(),
            &qdiscs(),
        );
        assert_eq!(report.findings, [want.to_string()], "{item}");
    }
}

#[test]
fn chains_strictly_after_the_guard_or_off_path_are_fine() {
    let report = run(
        &with_items(vec![
            json!({"chain":{"family":"ip","table":"raw","name":"PREROUTING","hook":"prerouting","prio":-300,"type":"filter"}}),
            json!({"chain":{"family":"inet","table":"x","name":"out","hook":"output","prio":-500,"type":"filter"}}),
            json!({"chain":{"family":"ip6","table":"x","name":"pre","hook":"prerouting","prio":-500,"type":"filter"}}),
            json!({"table":{"family":"bridge","name":"incus"}}),
            json!({"table":{"family":"bridge","name":"wssp_guard"}}),
        ]),
        &links(),
        &addrs(),
        &qdiscs(),
    );
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn only_off_path_verdict_rules_are_tolerated_in_unrelated_incus_base_chains() {
    for (iface, op, verdict, tolerated) in [
        ("wt0", "==", json!({"accept":null}), true),
        ("wlan0", "==", json!({"accept":null}), false),
        ("wsn-000000000a", "==", json!({"accept":null}), false),
        ("tap00000001", "==", json!({"accept":null}), false),
        ("wt*", "==", json!({"accept":null}), false),
        ("wt0", "!=", json!({"accept":null}), false),
        ("wt0", "==", json!({"jump":{"target":"acl.wsn-gq0"}}), false),
        (
            "wt0",
            "==",
            json!({"mangle":{"key":{"meta":{"key":"mark"}},"value":1}}),
            false,
        ),
    ] {
        let rules = with_items(vec![
            json!({"chain":{"family":"inet","table":"incus","name":"in.incusbr0","hook":"input","prio":0,"type":"filter","policy":"accept"}}),
            json!({"rule":{"family":"inet","table":"incus","chain":"in.incusbr0","expr":[
                {"match":{"op":op,"left":{"meta":{"key":"iifname"}},"right":iface}}, verdict
            ]}}),
        ]);
        let report = run(&rules, &links(), &addrs(), &qdiscs());
        assert_eq!(
            report.foreign_incus_chains.is_empty(),
            tolerated,
            "{iface}, {op}, {verdict}"
        );
        assert_eq!(!report.off_path_incus_chains.is_empty(), tolerated);
    }
}

#[test]
fn foreign_accept_rules_in_inet_incus_are_detected() {
    // NetBird injects `iifname "wt0" counter accept` into every foreign inet
    // input/forward filter base chain, including `inet incus` ACL chains.
    let netbird_in_incus = with_items(vec![
        json!({"rule":{"family":"inet","table":"incus","chain":"aclfwd.wsn-gq0","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wt0"}},
            {"counter":{"packets":0,"bytes":0}},
            {"accept":null}
        ]}}),
        json!({"rule":{"family":"inet","table":"incus","chain":"fwd.incusbr0","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"wt0"}},
            {"match":{"op":"in","left":{"ct":{"key":"state"}},"right":["established","related"]}},
            {"counter":{"packets":0,"bytes":0}},
            {"accept":null}
        ]}}),
    ]);
    let report = run(&netbird_in_incus, &links(), &addrs(), &qdiscs());
    assert_eq!(report.foreign_incus_chains, ["inet/incus/aclfwd.wsn-gq0"]);

    assert_eq!(report.off_path_incus_chains, ["inet/incus/fwd.incusbr0"]);

    // Unconditional accept inserted into non-base `acl.wsn-gq0` chain is detected.
    let acl_body_bypass = with_items(vec![
        json!({"rule":{"family":"inet","table":"incus","chain":"acl.wsn-gq0","expr":[
            {"accept":null}
        ]}}),
    ]);
    assert_eq!(
        run(&acl_body_bypass, &links(), &addrs(), &qdiscs()).foreign_incus_chains,
        ["inet/incus/acl.wsn-gq0"]
    );

    // Bridge-scoped `accept` inserted directly into `aclfwd.wsn-gq0` (which only jumps to `acl.wsn-gq0`) is detected.
    let aclfwd_bypass = with_items(vec![
        json!({"rule":{"family":"inet","table":"incus","chain":"aclfwd.wsn-gq0","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wsn-gq0"}},
            {"accept":null}
        ]}}),
    ]);
    assert_eq!(
        run(&aclfwd_bypass, &links(), &addrs(), &qdiscs()).foreign_incus_chains,
        ["inet/incus/aclfwd.wsn-gq0"]
    );

    // Bare `oifname "<bridge>" accept` inserted into `aclout.wsn-gq0` is detected.
    let aclout_bypass = with_items(vec![
        json!({"rule":{"family":"inet","table":"incus","chain":"aclout.wsn-gq0","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"wsn-gq0"}},
            {"accept":null}
        ]}}),
    ]);
    assert_eq!(
        run(&aclout_bypass, &links(), &addrs(), &qdiscs()).foreign_incus_chains,
        ["inet/incus/aclout.wsn-gq0"]
    );

    // ACL-skipping `return` inserted into `aclin.wsn-gq0` is detected.
    let aclin_return_bypass = with_items(vec![
        json!({"rule":{"family":"inet","table":"incus","chain":"aclin.wsn-gq0","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wsn-gq0"}},
            {"return":null}
        ]}}),
    ]);
    assert_eq!(
        run(&aclin_return_bypass, &links(), &addrs(), &qdiscs()).foreign_incus_chains,
        ["inet/incus/aclin.wsn-gq0"]
    );

    // Moving `aclfwd.wsn-gq0` off the `forward` hook (e.g. to a regular chain) is detected.
    let mut moved_aclfwd = sample_host_ruleset();
    for item in moved_aclfwd["nftables"].as_array_mut().unwrap() {
        if item.pointer("/chain/table").and_then(Value::as_str) == Some("incus")
            && item.pointer("/chain/name").and_then(Value::as_str) == Some("aclfwd.wsn-gq0")
        {
            item["chain"].as_object_mut().unwrap().remove("hook");
        }
    }
    assert_eq!(
        run(&moved_aclfwd, &links(), &addrs(), &qdiscs()).foreign_incus_chains,
        ["inet/incus/aclfwd.wsn-gq0"]
    );

    // Bridge-scoped `return` inside `acl.wsn-gq0` (skipping terminal drop) is detected.
    let acl_body_return = with_items(vec![
        json!({"rule":{"family":"inet","table":"incus","chain":"acl.wsn-gq0","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wsn-gq0"}},
            {"return":null}
        ]}}),
    ]);
    assert_eq!(
        run(&acl_body_return, &links(), &addrs(), &qdiscs()).foreign_incus_chains,
        ["inet/incus/acl.wsn-gq0"]
    );

    // Non-infrastructure `tcp dport 22 accept` in `aclin.wsn-gq0` is detected.
    let aclin_ssh_accept = with_items(vec![
        json!({"rule":{"family":"inet","table":"incus","chain":"aclin.wsn-gq0","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wsn-gq0"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":22}},
            {"accept":null}
        ]}}),
    ]);
    assert_eq!(
        run(&aclin_ssh_accept, &links(), &addrs(), &qdiscs()).foreign_incus_chains,
        ["inet/incus/aclin.wsn-gq0"]
    );

    // Flushed `aclfwd.wsn-gq0` (missing its two ACL jump rules) is detected.
    let mut flushed_aclfwd = sample_host_ruleset();
    flushed_aclfwd["nftables"]
        .as_array_mut()
        .unwrap()
        .retain(|item| {
            !(item.pointer("/rule/table").and_then(Value::as_str) == Some("incus")
                && item.pointer("/rule/chain").and_then(Value::as_str) == Some("aclfwd.wsn-gq0"))
        });
    assert_eq!(
        run(&flushed_aclfwd, &links(), &addrs(), &qdiscs()).foreign_incus_chains,
        ["inet/incus/aclfwd.wsn-gq0"]
    );

    // Nested verdict map (`vmap { tcp : return }`) inside `acl.wsn-gq0` is detected.
    let acl_vmap_bypass = with_items(vec![
        json!({"rule":{"family":"inet","table":"incus","chain":"acl.wsn-gq0","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wsn-gq0"}},
            {"vmap":{"key":{"meta":{"key":"l4proto"}},"data":{"set":[["tcp",{"return":null}]]}}}
        ]}}),
    ]);
    assert_eq!(
        run(&acl_vmap_bypass, &links(), &addrs(), &qdiscs()).foreign_incus_chains,
        ["inet/incus/acl.wsn-gq0"]
    );

    // Flushed `acl.wsn-gq0` (missing its terminal directional drops) is detected.
    let mut flushed_acl_body = sample_host_ruleset();
    flushed_acl_body["nftables"]
        .as_array_mut()
        .unwrap()
        .retain(|item| {
            !(item.pointer("/rule/table").and_then(Value::as_str) == Some("incus")
                && item.pointer("/rule/chain").and_then(Value::as_str) == Some("acl.wsn-gq0"))
        });
    assert_eq!(
        run(&flushed_acl_body, &links(), &addrs(), &qdiscs()).foreign_incus_chains,
        ["inet/incus/acl.wsn-gq0"]
    );

    // Non-string member in an ICMP set (e.g. numeric type 42) in `aclin.wsn-gq0` is detected.
    let icmp_numeric_bypass = with_items(vec![
        json!({"rule":{"family":"inet","table":"incus","chain":"aclin.wsn-gq0","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wsn-gq0"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"icmp","field":"type"}},"right":{"set":["destination-unreachable",42]}}},
            {"accept":null}
        ]}}),
    ]);
    assert_eq!(
        run(&icmp_numeric_bypass, &links(), &addrs(), &qdiscs()).foreign_incus_chains,
        ["inet/incus/aclin.wsn-gq0"]
    );

    // Wrong-direction ICMPv6 `nd-router-advert` in `aclin.wsn-gq0` is detected.
    let icmpv6_dir_bypass = with_items(vec![
        json!({"rule":{"family":"inet","table":"incus","chain":"aclin.wsn-gq0","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wsn-gq0"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"icmpv6","field":"type"}},"right":"nd-router-advert"}},
            {"accept":null}
        ]}}),
    ]);
    assert_eq!(
        run(&icmpv6_dir_bypass, &links(), &addrs(), &qdiscs()).foreign_incus_chains,
        ["inet/incus/aclin.wsn-gq0"]
    );

    // Dormant `table inet incus` is detected.
    let mut dormant_incus = sample_host_ruleset();
    for item in dormant_incus["nftables"].as_array_mut().unwrap() {
        if item.pointer("/table/family").and_then(Value::as_str) == Some("inet")
            && item.pointer("/table/name").and_then(Value::as_str) == Some("incus")
        {
            item["table"]["flags"] = json!(["dormant"]);
        }
    }
    assert_eq!(
        run(&dormant_incus, &links(), &addrs(), &qdiscs()).foreign_incus_chains,
        ["inet/incus"]
    );

    // Prepending a bare bridge-scoped `accept` (or wildcard `0.0.0.0/0` accept)
    // to a sandbox `acl.<wsn-*>` chain is detected.
    let bare_accept = with_items(vec![
        json!({"rule":{"family":"inet","table":"incus","chain":"acl.wsn-0000000000","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wsn-0000000000"}},
            {"accept":null}
        ]}}),
    ]);
    assert_eq!(
        run(&bare_accept, &links(), &addrs(), &qdiscs()).foreign_incus_chains,
        ["inet/incus/acl.wsn-0000000000"]
    );
    let wildcard_accept = with_items(vec![
        json!({"rule":{"family":"inet","table":"incus","chain":"acl.wsn-0000000000","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wsn-0000000000"}},
            {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":{"prefix":{"addr":"0.0.0.0","len":0}}}},
            {"accept":null}
        ]}}),
    ]);
    assert_eq!(
        run(&wildcard_accept, &links(), &addrs(), &qdiscs()).foreign_incus_chains,
        ["inet/incus/acl.wsn-0000000000"]
    );

    // Deleting an entire sandbox bridge's ACL chain group excludes that bridge
    // fail-closed (`missing_incus_acl`, drop-all anti-spoof) without affecting
    // other healthy sandbox bridges.
    let mut missing_acl_group = sample_host_ruleset();
    missing_acl_group["nftables"]
        .as_array_mut()
        .unwrap()
        .retain(|item| {
            let chain_name = item
                .pointer("/chain/name")
                .or_else(|| item.pointer("/rule/chain"))
                .and_then(Value::as_str);
            !matches!(
                chain_name,
                Some(
                    "acl.wsn-0000000000"
                        | "aclin.wsn-0000000000"
                        | "aclout.wsn-0000000000"
                        | "aclfwd.wsn-0000000000"
                )
            )
        });
    let missing_report = run(&missing_acl_group, &links(), &addrs(), &qdiscs());
    assert!(missing_report.foreign_incus_chains.is_empty());
    assert_eq!(
        missing_report.excluded,
        [ExcludedBridge {
            bridge: "wsn-0000000000".into(),
            reason: "missing_incus_acl".into(),
        }]
    );
    assert_eq!(missing_report.bridges.len(), 1);
    assert_eq!(missing_report.bridges[0].bridge, "wsn-0000000001");
    assert_eq!(missing_report.anti_spoof[0].allow, None);

    // Unrelated Incus bridges (e.g. `incusbr0`) with default-allow or logged
    // drops must NOT false-positive into `foreign_incus_chains`.
    let unrelated_incus_acl = with_items(vec![
        json!({"chain":{"family":"inet","table":"incus","name":"acl.incusbr0"}}),
        json!({"chain":{"family":"inet","table":"incus","name":"aclin.incusbr0","type":"filter","hook":"input","prio":0,"policy":"accept"}}),
        json!({"chain":{"family":"inet","table":"incus","name":"aclout.incusbr0","type":"filter","hook":"output","prio":0,"policy":"accept"}}),
        json!({"chain":{"family":"inet","table":"incus","name":"aclfwd.incusbr0","type":"filter","hook":"forward","prio":0,"policy":"accept"}}),
        json!({"rule":{"family":"inet","table":"incus","chain":"aclin.incusbr0","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"incusbr0"}},
            {"jump":{"target":"acl.incusbr0"}}
        ]}}),
        json!({"rule":{"family":"inet","table":"incus","chain":"aclout.incusbr0","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"incusbr0"}},
            {"jump":{"target":"acl.incusbr0"}}
        ]}}),
        json!({"rule":{"family":"inet","table":"incus","chain":"aclfwd.incusbr0","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"incusbr0"}},
            {"jump":{"target":"acl.incusbr0"}}
        ]}}),
        json!({"rule":{"family":"inet","table":"incus","chain":"aclfwd.incusbr0","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"incusbr0"}},
            {"jump":{"target":"acl.incusbr0"}}
        ]}}),
        json!({"rule":{"family":"inet","table":"incus","chain":"acl.incusbr0","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"incusbr0"}},
            {"accept":null}
        ]}}),
        json!({"rule":{"family":"inet","table":"incus","chain":"acl.incusbr0","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"incusbr0"}},
            {"log":{"prefix":"incusbr0-drop"}},
            {"drop":null}
        ]}}),
    ]);
    let unrelated_report = run(&unrelated_incus_acl, &links(), &addrs(), &qdiscs());
    assert!(
        unrelated_report.foreign_incus_chains.is_empty(),
        "unrelated incusbr0 default-allow/logged ACL must not quarantine: {:?}",
        unrelated_report.foreign_incus_chains
    );
}

#[test]
fn xdp_and_tc_ingress_on_the_sandbox_path() {
    let mut l = links();
    l.as_array_mut().unwrap()[1]["xdp"] = json!({"mode":1,"prog":{"id":7}});
    let report = run(&sample_host_ruleset(), &l, &addrs(), &qdiscs());
    assert_eq!(report.findings, ["xdp:wlan0"]);

    let mut q = qdiscs();
    q.as_array_mut()
        .unwrap()
        .push(json!({"kind":"clsact","handle":"ffff:","dev":"tap00000001","parent":"ffff:fff1"}));
    let report = run(&sample_host_ruleset(), &links(), &addrs(), &q);
    assert_eq!(report.findings, ["tc_clsact:tap00000001"]);

    let mut q = qdiscs();
    q.as_array_mut()
        .unwrap()
        .push(json!({"kind":"ingress","handle":"ffff:","dev":"wsn-0000000001"}));
    assert_eq!(
        run(&sample_host_ruleset(), &links(), &addrs(), &q).findings,
        ["tc_ingress:wsn-0000000001"]
    );

    // Off-path devices are not the guard's concern.
    let mut q = qdiscs();
    q.as_array_mut()
        .unwrap()
        .push(json!({"kind":"clsact","handle":"ffff:","dev":"docker0"}));
    assert!(
        run(&sample_host_ruleset(), &links(), &addrs(), &q)
            .findings
            .is_empty()
    );
}

fn excluded_reason(links: &Value, addrs: &Value) -> Vec<(String, String)> {
    let report = run(&sample_host_ruleset(), links, addrs, &qdiscs());
    assert!(report.findings.is_empty());
    // wsn-0000000001 is untouched in every case: one bad bridge never affects another.
    assert!(report.bridges.iter().any(|p| p.bridge == "wsn-0000000001"));
    report
        .excluded
        .into_iter()
        .map(|e| (e.bridge, e.reason))
        .collect()
}

#[test]
fn malformed_bridges_are_excluded_alone() {
    let gq0 = |reason: &str| vec![("wsn-0000000000".to_string(), reason.to_string())];

    let mut a = addrs();
    a[4]["addr_info"]
        .as_array_mut()
        .unwrap()
        .push(json!({"family":"inet","local":"10.250.77.250","prefixlen":24}));
    assert_eq!(
        excluded_reason(&links(), &a),
        gq0("multiple_ipv4_addresses")
    );

    let mut a = addrs();
    a[4]["addr_info"][0]["prefixlen"] = json!(23);
    assert_eq!(excluded_reason(&links(), &a), gq0("prefix_not_24"));

    let mut a = addrs();
    a[4]["addr_info"][0]["local"] = json!("10.250.77.2");
    assert_eq!(excluded_reason(&links(), &a), gq0("gateway_not_dot1"));

    let mut a = addrs();
    a.as_array_mut().unwrap().remove(4);
    assert_eq!(excluded_reason(&links(), &a), gq0("no_ipv4_address"));

    let mut l = links();
    l.as_array_mut()
        .unwrap()
        .push(json!({"ifname":"veth9","master":"wsn-0000000000","linkinfo":{"info_kind":"veth"}}));
    assert_eq!(excluded_reason(&l, &addrs()), gq0("foreign_port:veth9"));

    // Multiple tap ports on one sandbox bridge are excluded and both ports get drop-all anti-spoof.
    let mut l = links();
    l.as_array_mut().unwrap().push(
        json!({"ifindex":10,"ifname":"tap00000002","master":"wsn-0000000000","linkinfo":{"info_kind":"tun"}}),
    );
    let report = run(&sample_host_ruleset(), &l, &addrs(), &qdiscs());
    assert_eq!(
        report.excluded,
        [ExcludedBridge {
            bridge: "wsn-0000000000".into(),
            reason: "multiple_ports".into(),
        }]
    );
    assert_eq!(
        report.anti_spoof,
        [
            AntiSpoofPort {
                port: "tap00000001".into(),
                ifindex: 8,
                bridge: "wsn-0000000000".into(),
                allow: None,
            },
            AntiSpoofPort {
                port: "tap00000002".into(),
                ifindex: 10,
                bridge: "wsn-0000000000".into(),
                allow: None,
            },
        ]
    );

    // A tap port without a kernel ifindex excludes its bridge so the bridge gate cannot fail open.
    let mut l = links();
    l[7].as_object_mut().unwrap().remove("ifindex");
    assert_eq!(excluded_reason(&l, &addrs()), gq0("missing_port_ifindex"));

    // Non-canonical `wsn-*` bridge name is excluded with unsupported_name.
    let mut l = links();
    l[6]["ifname"] = json!("wsn-nonhex");
    l[7]["master"] = json!("wsn-nonhex");
    let mut a = addrs();
    a[4]["ifname"] = json!("wsn-nonhex");
    assert_eq!(
        excluded_reason(&l, &a),
        vec![("wsn-nonhex".into(), "unsupported_name".into())]
    );

    let mut l = links();
    l[6]["linkinfo"]["info_kind"] = json!("dummy");
    assert_eq!(excluded_reason(&l, &addrs()), gq0("not_a_bridge"));
}

#[test]
fn malformed_listings_are_errors() {
    let bad_inputs = [
        (json!({}), links(), addrs(), qdiscs()),
        (sample_host_ruleset(), json!({}), addrs(), qdiscs()),
        (
            sample_host_ruleset(),
            links(),
            json!([{"addr_info":[]}]),
            qdiscs(),
        ),
        (
            sample_host_ruleset(),
            links(),
            addrs(),
            json!([{"dev":"x"}]),
        ),
        (
            with_items(vec![
                json!({"chain":{"family":"ip","table":"t","name":"c","hook":"input"}}),
            ]),
            links(),
            addrs(),
            qdiscs(),
        ),
        (
            sample_host_ruleset(),
            links(),
            json!([{"ifname":"wsn-gq0","addr_info":[{"family":"inet","local":"nope","prefixlen":24}]}]),
            qdiscs(),
        ),
    ];
    for (ruleset, links, addrs, qdiscs) in bad_inputs {
        assert!(
            check(&PathInputs {
                ruleset: &ruleset,
                links: &links,
                addresses: &addrs,
                qdiscs: &qdiscs,
                uplinks: &uplinks(),
            })
            .is_err()
        );
    }
}

/// Review P1-1: a tc `mirred` redirect on the UPLINK transmits straight into
/// a sandbox port, past every netfilter hook; it is a finding like one on
/// the bridge or its ports.
#[test]
fn tc_ingress_or_clsact_on_an_uplink_is_a_finding() {
    for kind in ["ingress", "clsact"] {
        let mut q = qdiscs();
        q.as_array_mut()
            .unwrap()
            .push(json!({"kind":kind,"handle":"ffff:","dev":"wlan0"}));
        assert_eq!(
            run(&sample_host_ruleset(), &links(), &addrs(), &q).findings,
            [format!("tc_{kind}:wlan0")]
        );
    }
}

#[test]
fn fence_targets_are_sandbox_bridges_and_their_ports() {
    let listing = json!([
        {"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP"]},
        {"ifindex":2,"ifname":"wlan0","flags":["UP"]},
        {"ifindex":5,"ifname":"incusbr0","flags":["UP"]},
        {"ifindex":6,"ifname":"veth3ca695be","master":"incusbr0","flags":["UP"]},
        {"ifindex":9,"ifname":"wsn-gq0","flags":["BROADCAST","UP","LOWER_UP"]},
        {"ifindex":10,"ifname":"tap517db40c","master":"wsn-gq0","flags":["UP"]},
        {"ifindex":11,"ifname":"wsn-gq1","flags":["BROADCAST"]}
    ]);
    let targets = sandbox_links(&listing).unwrap();
    let names: Vec<(&str, u64, bool, bool)> = targets
        .iter()
        .map(|l| (l.name.as_str(), l.ifindex, l.bridge, l.up))
        .collect();
    assert_eq!(
        names,
        [
            ("tap517db40c", 10, false, true),
            ("wsn-gq0", 9, true, true),
            ("wsn-gq1", 11, true, false),
        ]
    );
    // A target without identity or flags is an error, never skipped.
    assert!(sandbox_links(&json!([{"ifname":"wsn-x","flags":["UP"]}])).is_err());
    assert!(sandbox_links(&json!([{"ifindex":3,"ifname":"wsn-x"}])).is_err());
    assert!(sandbox_links(&json!({})).is_err());
}

#[test]
fn sandbox_subnets_come_from_the_address_listing_alone() {
    let subnets: Vec<String> = sandbox_subnets(&addrs())
        .unwrap()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(subnets, ["10.250.77.0/24", "10.250.78.0/24"]);
    assert!(sandbox_subnets(&json!({})).is_err());
}

fn base_chain(family: &str, table: &str, name: &str, hook: &str, policy: &str) -> Value {
    json!({"chain":{"family":family,"table":table,"name":name,"hook":hook,"prio":0,"type":"filter","policy":policy}})
}

fn rule(family: &str, table: &str, chain: &str, expr: Value) -> Value {
    json!({"rule":{"family":family,"table":table,"chain":chain,"expr":expr}})
}

fn ufw_allow_wsn(chain: &str) -> Value {
    rule(
        "ip",
        "filter",
        chain,
        json!([
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wsn*"}},
            {"counter":{"packets":0,"bytes":0}},
            {"accept":null}
        ]),
    )
}

/// E1-A-01: a host's ufw (`DEFAULT_INPUT_POLICY="DROP"`) dropped every
/// sandbox's DHCP while the guard reported healthy.
#[test]
fn a_drop_policy_host_firewall_without_a_wsn_allow_blocks_sandboxes() {
    // The sample host (ufw disabled, policies accept): nothing to report.
    assert!(healthy().host_firewall.is_empty());

    let ufw = vec![
        base_chain("ip", "filter", "ufw-input", "input", "drop"),
        base_chain("ip", "filter", "ufw-forward", "forward", "drop"),
        rule(
            "ip",
            "filter",
            "ufw-input",
            json!([{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lo"}},{"accept":null}]),
        ),
    ];
    let report = run(&with_items(ufw.clone()), &links(), &addrs(), &qdiscs());
    assert_eq!(
        report.host_firewall,
        ["ip/filter/ufw-forward", "ip/filter/ufw-input"]
    );
    // Never a packet-path finding: it cannot let a packet skip the guard.
    assert!(report.findings.is_empty(), "{:?}", report.findings);

    // `ufw allow in on wsn+` (+ route rules) admits the bridges.
    let mut fixed = ufw.clone();
    fixed.push(ufw_allow_wsn("ufw-user-input"));
    let report = run(&with_items(fixed), &links(), &addrs(), &qdiscs());
    assert!(
        report.host_firewall.is_empty(),
        "{:?}",
        report.host_firewall
    );

    // An accept in another table does not help (every base chain sees it).
    let mut other_table = ufw.clone();
    other_table.push(rule(
        "inet",
        "mine",
        "x",
        json!([{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wsn*"}},{"accept":null}]),
    ));
    let report = run(&with_items(other_table), &links(), &addrs(), &qdiscs());
    assert_eq!(report.host_firewall.len(), 2);

    // A negated match is not an allow.
    let mut negated = ufw;
    negated.push(rule(
        "ip",
        "filter",
        "ufw-input",
        json!([{"match":{"op":"!=","left":{"meta":{"key":"iifname"}},"right":"wsn*"}},{"accept":null}]),
    ));
    let report = run(&with_items(negated), &links(), &addrs(), &qdiscs());
    assert_eq!(report.host_firewall.len(), 2);
}

#[test]
fn a_firewalld_style_final_reject_counts_and_a_trusted_zone_goto_admits() {
    let firewalld = vec![
        base_chain("inet", "firewalld", "filter_INPUT", "input", "accept"),
        rule(
            "inet",
            "firewalld",
            "filter_INPUT",
            json!([{"jump":{"target":"filter_INPUT_ZONES"}}]),
        ),
        rule(
            "inet",
            "firewalld",
            "filter_INPUT",
            json!([{"reject":{"type":"icmpx","expr":"admin-prohibited"}}]),
        ),
    ];
    let report = run(
        &with_items(firewalld.clone()),
        &links(),
        &addrs(),
        &qdiscs(),
    );
    assert_eq!(report.host_firewall, ["inet/firewalld/filter_INPUT"]);

    let mut trusted = firewalld;
    trusted.push(rule(
        "inet",
        "firewalld",
        "filter_INPUT_ZONES",
        json!([{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":{"set":["wsn*"]}}},{"goto":{"target":"filter_IN_trusted"}}]),
    ));
    let report = run(&with_items(trusted), &links(), &addrs(), &qdiscs());
    assert!(
        report.host_firewall.is_empty(),
        "{:?}",
        report.host_firewall
    );
}

#[test]
fn incus_and_guard_tables_and_non_filter_hooks_are_never_host_firewalls() {
    let report = run(
        &with_items(vec![
            base_chain("inet", "incus", "aclin.wsn-gq0", "input", "drop"),
            base_chain("inet", "wssp_guard", "input", "input", "drop"),
            base_chain("ip", "filter", "OUTPUT", "output", "drop"),
            base_chain("ip6", "filter", "INPUT", "input", "drop"),
            // A conditional final drop is not a default drop.
            base_chain("ip", "filter", "INPUT2", "input", "accept"),
            rule(
                "ip",
                "filter",
                "INPUT2",
                json!([{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":23}},{"drop":null}]),
            ),
        ]),
        &links(),
        &addrs(),
        &qdiscs(),
    );
    assert!(
        report.host_firewall.is_empty(),
        "{:?}",
        report.host_firewall
    );
}

#[test]
fn create_and_dnsmasq_update_acl_race_excludes_portless_bridge_without_quarantine() {
    // Reproduces the exact Incus `network create` + `PATCH raw.dnsmasq`
    // (`bridge.Update` -> `NetworkClear` + `NetworkSetup` + `FirewallApplyACLRules`)
    // sequence observed on Halo 1. `wsn-0000000000` is an unrelated live
    // sandbox (with `tap00000001`); `wsn-0000000001` is a brand-new portless
    // sandbox bridge.
    let new_bridge = "wsn-0000000001";
    let survivor = "wsn-0000000000";
    let base_without_new_acl = || {
        let mut ruleset = sample_host_ruleset();
        ruleset["nftables"].as_array_mut().unwrap().retain(|item| {
            let chain_name = item
                .pointer("/chain/name")
                .or_else(|| item.pointer("/rule/chain"))
                .and_then(Value::as_str);
            !matches!(
                chain_name,
                Some(
                    "acl.wsn-0000000001"
                        | "aclin.wsn-0000000001"
                        | "aclout.wsn-0000000001"
                        | "aclfwd.wsn-0000000001"
                )
            )
        });
        ruleset
    };
    let with_live_bridges = |mut ruleset: Value, live: &[&str]| {
        let elems: Vec<Value> = live
            .iter()
            .map(|name| json!({"elem":{"val":name,"timeout":30,"expires":29}}))
            .collect();
        ruleset["nftables"].as_array_mut().unwrap().push(json!({
            "set": {
                "family": "inet",
                "name": "live_bridges",
                "table": "wssp_guard",
                "type": "ifname",
                "flags": ["timeout"],
                "elem": elems
            }
        }));
        ruleset
    };
    let assert_excluded_without_quarantine =
        |label: &str, ruleset: &Value, expected_detached: &[&str]| {
            let report = run(ruleset, &links(), &addrs(), &qdiscs());
            assert!(report.findings.is_empty(), "{label}: {:?}", report.findings);
            assert!(
                report.foreign_incus_chains.is_empty(),
                "{label}: unexpected foreign_incus_chains {:?}",
                report.foreign_incus_chains
            );
            assert_eq!(
                report.detached_incus_chains,
                expected_detached
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect::<Vec<_>>(),
                "{label}"
            );
            assert_eq!(
                report.excluded,
                [ExcludedBridge {
                    bridge: new_bridge.into(),
                    reason: "missing_incus_acl".into(),
                }],
                "{label}"
            );
            assert_eq!(report.bridges.len(), 1, "{label}");
            assert_eq!(report.bridges[0].bridge, survivor, "{label}");
            assert!(
                report
                    .anti_spoof
                    .iter()
                    .all(|p| p.bridge == survivor && p.allow.is_some()),
                "{label}"
            );
        };

    // 1. Before `NetworkSetup`: none of the new bridge's ACL chains exist.
    assert_excluded_without_quarantine(
        "before_network_setup",
        &with_live_bridges(base_without_new_acl(), &[survivor]),
        &[],
    );

    // 2. Right after `NetworkSetup` (`nftablesNetACLSetup`), before `FirewallApplyACLRules`:
    // `acl.<new>` exists empty (no terminal drops), `aclin`/`aclout`/`aclfwd` have jumps.
    let mut after_network_setup = base_without_new_acl();
    let new_items: Vec<Value> = incus_acl_items(new_bridge)
        .into_iter()
        .filter(|item| {
            item.pointer("/rule/chain").and_then(Value::as_str) != Some("acl.wsn-0000000001")
        })
        .collect();
    after_network_setup["nftables"]
        .as_array_mut()
        .unwrap()
        .extend(new_items.clone());
    assert_excluded_without_quarantine(
        "after_network_setup_pre_admit",
        &with_live_bridges(after_network_setup.clone(), &[survivor]),
        &["inet/incus/acl.wsn-0000000001"],
    );

    // 3. Complete after `network create` -> guard admits `new_bridge` into `live_bridges`.
    let complete = with_live_bridges(sample_host_ruleset(), &[survivor, new_bridge]);
    let report = run(&complete, &links(), &addrs(), &qdiscs());
    assert!(report.foreign_incus_chains.is_empty());
    assert!(report.excluded.is_empty());
    assert_eq!(report.bridges.len(), 2);

    // 4-6. `PATCH raw.dnsmasq` (`publish_recorded_dnsmasq_base` / `publish_initial_answers`)
    // triggers Incus `bridge.Update` -> `NetworkClear`, which deletes chains one by one in
    // order: `aclin`, `aclout`, `aclfwd`, then `acl` — while `new_bridge` is ALREADY in
    // `live_bridges`.
    let drop_chains = |names: &[&str]| {
        let mut r = complete.clone();
        r["nftables"].as_array_mut().unwrap().retain(|item| {
            let chain_name = item
                .pointer("/chain/name")
                .or_else(|| item.pointer("/rule/chain"))
                .and_then(Value::as_str);
            !chain_name.is_some_and(|c| names.contains(&c))
        });
        r
    };
    assert_excluded_without_quarantine(
        "network_clear_after_aclin_deleted",
        &drop_chains(&["aclin.wsn-0000000001"]),
        &["inet/incus/aclin.wsn-0000000001"],
    );
    assert_excluded_without_quarantine(
        "network_clear_after_aclout_deleted",
        &drop_chains(&["aclin.wsn-0000000001", "aclout.wsn-0000000001"]),
        &[
            "inet/incus/aclin.wsn-0000000001",
            "inet/incus/aclout.wsn-0000000001",
        ],
    );
    // Exact Halo 1 quarantine snapshot: `acl.<new>` remains with valid drops while
    // `aclfwd`/`aclin`/`aclout` are all absent and `new_bridge` is still in `live_bridges`.
    assert_excluded_without_quarantine(
        "network_clear_after_aclfwd_deleted_halo1_snapshot",
        &drop_chains(&[
            "aclin.wsn-0000000001",
            "aclout.wsn-0000000001",
            "aclfwd.wsn-0000000001",
        ]),
        &[
            "inet/incus/aclfwd.wsn-0000000001",
            "inet/incus/aclin.wsn-0000000001",
            "inet/incus/aclout.wsn-0000000001",
        ],
    );

    // 7. Flushed dispatch chains (empty `aclfwd`/`aclin`/`aclout`, missing jumps) while
    // `new_bridge` is portless and still in `live_bridges`.
    let mut flushed_dispatch = complete.clone();
    flushed_dispatch["nftables"]
        .as_array_mut()
        .unwrap()
        .retain(|item| {
            !matches!(
                item.pointer("/rule/chain").and_then(Value::as_str),
                Some("aclfwd.wsn-0000000001" | "aclin.wsn-0000000001" | "aclout.wsn-0000000001")
            )
        });
    assert_excluded_without_quarantine(
        "flushed_dispatch_chains_portless",
        &flushed_dispatch,
        &[
            "inet/incus/aclfwd.wsn-0000000001",
            "inet/incus/aclin.wsn-0000000001",
            "inet/incus/aclout.wsn-0000000001",
        ],
    );

    // 8. `NetworkSetup` during rebuild while `new_bridge` is still in `live_bridges`:
    // empty `acl.<new>` before `FirewallApplyACLRules`.
    assert_excluded_without_quarantine(
        "after_network_setup_during_rebuild",
        &with_live_bridges(after_network_setup, &[survivor, new_bridge]),
        &["inet/incus/acl.wsn-0000000001"],
    );
}

#[test]
fn attached_incomplete_acl_and_portless_foreign_rules_still_quarantine() {
    // 1. An active bridge WITH an enslaved tap (`wsn-0000000000` -> `tap00000001`)
    // losing its `aclfwd`/`aclin`/`aclout` chains MUST still quarantine.
    let mut active_missing_dispatch = sample_host_ruleset();
    active_missing_dispatch["nftables"]
        .as_array_mut()
        .unwrap()
        .retain(|item| {
            !matches!(
                item.pointer("/chain/name")
                    .or_else(|| item.pointer("/rule/chain"))
                    .and_then(Value::as_str),
                Some("aclfwd.wsn-0000000000" | "aclin.wsn-0000000000" | "aclout.wsn-0000000000")
            )
        });
    assert_eq!(
        run(&active_missing_dispatch, &links(), &addrs(), &qdiscs()).foreign_incus_chains,
        [
            "inet/incus/aclfwd.wsn-0000000000",
            "inet/incus/aclin.wsn-0000000000",
            "inet/incus/aclout.wsn-0000000000",
        ]
    );

    // 2. Active bridge with empty `acl.<bridge>` (missing terminal drops) MUST still quarantine.
    let mut active_empty_acl = sample_host_ruleset();
    active_empty_acl["nftables"]
        .as_array_mut()
        .unwrap()
        .retain(|item| {
            item.pointer("/rule/chain").and_then(Value::as_str) != Some("acl.wsn-0000000000")
        });
    assert_eq!(
        run(&active_empty_acl, &links(), &addrs(), &qdiscs()).foreign_incus_chains,
        ["inet/incus/acl.wsn-0000000000"]
    );

    // 3. Truly foreign rules in a portless bridge's `aclfwd.wsn-0000000001` MUST quarantine:
    // both off-bridge (`wt0 accept`) and bridge-scoped bare `accept` / `return`.
    for foreign_expr in [
        json!([
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wt0"}},
            {"counter":{"packets":0,"bytes":0}},
            {"accept":null}
        ]),
        json!([
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wsn-0000000001"}},
            {"accept":null}
        ]),
        json!([
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wsn-0000000001"}},
            {"return":null}
        ]),
    ] {
        let rules = with_items(vec![json!({
            "rule": {
                "family": "inet",
                "table": "incus",
                "chain": "aclfwd.wsn-0000000001",
                "expr": foreign_expr
            }
        })]);
        assert_eq!(
            run(&rules, &links(), &addrs(), &qdiscs()).foreign_incus_chains,
            ["inet/incus/aclfwd.wsn-0000000001"],
            "foreign rule in portless aclfwd must quarantine: {foreign_expr}"
        );
    }

    // 4. Unknown chain kind on `forward` hook with a rule MUST quarantine.
    let unknown_chain = with_items(vec![
        json!({"chain":{"family":"inet","table":"incus","name":"bogus.wsn-0000000001","type":"filter","hook":"forward","prio":0,"policy":"accept"}}),
        json!({"rule":{"family":"inet","table":"incus","chain":"bogus.wsn-0000000001","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wsn-0000000001"}},
            {"accept":null}
        ]}}),
    ]);
    assert_eq!(
        run(&unknown_chain, &links(), &addrs(), &qdiscs()).foreign_incus_chains,
        ["inet/incus/bogus.wsn-0000000001"]
    );

    // 5. Invalid chain header on portless `aclfwd.wsn-0000000001` MUST quarantine.
    let mut bad_header = sample_host_ruleset();
    for item in bad_header["nftables"].as_array_mut().unwrap() {
        if item.pointer("/chain/name").and_then(Value::as_str) == Some("aclfwd.wsn-0000000001") {
            item["chain"]["policy"] = json!("drop");
        }
    }
    assert_eq!(
        run(&bad_header, &links(), &addrs(), &qdiscs()).foreign_incus_chains,
        ["inet/incus/aclfwd.wsn-0000000001"]
    );
}

/// The guard's holding mark on one bridge during an announced rebuild: the
/// partial rule sets Incus produces (`NetworkClear` deletes the dispatch
/// chains one by one, `NetworkSetup` installs the empty `acl` body) are not
/// foreign while the mark is present — only that bridge is excluded — and a
/// positively foreign rule on the held bridge still quarantines.
#[test]
fn held_bridge_incompleteness_is_not_foreign_but_foreign_rules_still_are() {
    let held_links = || {
        let mut l = links();
        for entry in l.as_array_mut().unwrap() {
            if entry["ifname"] == "wsn-0000000000" {
                entry["ifalias"] = json!(HOLDING_BRIDGE_ALIAS);
            }
        }
        l
    };
    let drop_chains = |names: &[&str]| {
        let mut r = sample_host_ruleset();
        r["nftables"].as_array_mut().unwrap().retain(|item| {
            let chain_name = item
                .pointer("/chain/name")
                .or_else(|| item.pointer("/rule/chain"))
                .and_then(Value::as_str);
            !chain_name.is_some_and(|c| names.contains(&c))
        });
        r
    };

    // 1. `NetworkClear` in progress: aclin/aclout/aclfwd gone, `acl` remains.
    let ruleset = drop_chains(&[
        "aclin.wsn-0000000000",
        "aclout.wsn-0000000000",
        "aclfwd.wsn-0000000000",
    ]);
    let report = run(&ruleset, &held_links(), &addrs(), &qdiscs());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert!(
        report.foreign_incus_chains.is_empty(),
        "{:?}",
        report.foreign_incus_chains
    );
    assert_eq!(
        report.held_incus_chains,
        [
            "inet/incus/aclfwd.wsn-0000000000",
            "inet/incus/aclin.wsn-0000000000",
            "inet/incus/aclout.wsn-0000000000",
        ]
    );
    assert_eq!(
        report.excluded,
        [ExcludedBridge {
            bridge: "wsn-0000000000".into(),
            reason: "bridge_held".into(),
        }]
    );
    assert_eq!(report.bridges.len(), 1);
    assert_eq!(report.bridges[0].bridge, "wsn-0000000001");

    // 2. `NetworkSetup` done, ACL rules not yet applied: empty `acl` body
    //    (no terminal drops) with the dispatch jumps present.
    let mut after_setup = drop_chains(&["acl.wsn-0000000000"]);
    after_setup["nftables"].as_array_mut().unwrap().push(json!(
        {"chain":{"family":"inet","table":"incus","name":"acl.wsn-0000000000"}}
    ));
    let report = run(&after_setup, &held_links(), &addrs(), &qdiscs());
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert!(
        report.foreign_incus_chains.is_empty(),
        "{:?}",
        report.foreign_incus_chains
    );
    assert_eq!(report.held_incus_chains, ["inet/incus/acl.wsn-0000000000"]);
    assert_eq!(
        report.excluded,
        [ExcludedBridge {
            bridge: "wsn-0000000000".into(),
            reason: "bridge_held".into(),
        }]
    );

    // 3. Flushed dispatch chains (jumps gone) on the held bridge: tolerated.
    let report = run(
        &drop_chains(&[
            "aclfwd.wsn-0000000000",
            "aclin.wsn-0000000000",
            "aclout.wsn-0000000000",
        ]),
        &held_links(),
        &addrs(),
        &qdiscs(),
    );
    assert!(
        report.foreign_incus_chains.is_empty(),
        "{:?}",
        report.foreign_incus_chains
    );
    assert_eq!(
        report.excluded,
        [ExcludedBridge {
            bridge: "wsn-0000000000".into(),
            reason: "bridge_held".into(),
        }]
    );

    // 4. A positively foreign rule on the held bridge still quarantines at
    //    once (`iifname wt0 accept` inside aclfwd).
    let mut foreign = drop_chains(&["aclfwd.wsn-0000000000"]);
    foreign["nftables"].as_array_mut().unwrap().extend([
        json!({"chain":{"family":"inet","table":"incus","name":"aclfwd.wsn-0000000000","type":"filter","hook":"forward","prio":0,"policy":"accept"}}),
        json!({"rule":{"family":"inet","table":"incus","chain":"aclfwd.wsn-0000000000","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wt0"}},
            {"counter":{"packets":0,"bytes":0}},
            {"accept":null}
        ]}}),
    ]);
    let report = run(&foreign, &held_links(), &addrs(), &qdiscs());
    assert_eq!(
        report.foreign_incus_chains,
        ["inet/incus/aclfwd.wsn-0000000000"]
    );

    // 5. A bare `return` in the held bridge's `acl` body quarantines too.
    let mut with_return = drop_chains(&["acl.wsn-0000000000"]);
    with_return["nftables"].as_array_mut().unwrap().extend([
        json!({"chain":{"family":"inet","table":"incus","name":"acl.wsn-0000000000"}}),
        json!({"rule":{"family":"inet","table":"incus","chain":"acl.wsn-0000000000","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wsn-0000000000"}},
            {"return":null}
        ]}}),
    ]);
    let report = run(&with_return, &held_links(), &addrs(), &qdiscs());
    assert_eq!(
        report.foreign_incus_chains,
        ["inet/incus/acl.wsn-0000000000"]
    );

    // 6. Non-canonical names are never held: the mark on a malformed bridge
    //    keeps the classification foreign.
    let mut bogus = links();
    bogus.as_array_mut().unwrap().push(json!(
        {"ifindex":12,"ifname":"wsn-short","linkinfo":{"info_kind":"bridge"},"ifalias":HOLDING_BRIDGE_ALIAS}
    ));
    let report = run(
        &drop_chains(&["aclin.wsn-0000000000"]),
        &bogus,
        &addrs(),
        &qdiscs(),
    );
    assert_eq!(
        report.foreign_incus_chains,
        ["inet/incus/aclin.wsn-0000000000"],
        "a held mark only excuses canonical sandbox bridges"
    );
}

/// The same partial rule sets WITHOUT the holding mark keep quarantining, as
/// on main.
#[test]
fn attached_incompleteness_without_the_hold_still_quarantines() {
    let mut ruleset = sample_host_ruleset();
    ruleset["nftables"].as_array_mut().unwrap().retain(|item| {
        let chain_name = item
            .pointer("/chain/name")
            .or_else(|| item.pointer("/rule/chain"))
            .and_then(Value::as_str);
        chain_name != Some("aclin.wsn-0000000000")
    });
    let report = run(&ruleset, &links(), &addrs(), &qdiscs());
    assert_eq!(
        report.foreign_incus_chains,
        ["inet/incus/aclin.wsn-0000000000"]
    );
}
