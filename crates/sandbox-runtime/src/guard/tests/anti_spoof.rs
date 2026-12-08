//! Security-critical: guard-owned per-sandbox L2/L3 anti-spoofing compiler,
//! readback verifier (nft 1.0.9 + 1.1.6 shapes) and packet model.

use std::net::Ipv4Addr;

use serde_json::{Value, json};

use super::*;

fn sample_allow() -> AntiSpoofAllow {
    let gateway: Ipv4Addr = "10.250.42.1".parse().unwrap();
    AntiSpoofAllow {
        mac: sandbox_bridge_mac("wsn-6961135ea9").unwrap(),
        guest_ip: sandbox_guest_ipv4(gateway),
        gateway,
    }
}

fn sample_port() -> AntiSpoofPort {
    AntiSpoofPort {
        port: "tap517db40c".into(),
        ifindex: 4,
        bridge: "wsn-6961135ea9".into(),
        allow: Some(sample_allow()),
    }
}

fn sample_readback_json(include_dev: bool) -> Value {
    let mut chain = json!({
        "family": "netdev",
        "table": "wssp_guard",
        "name": "ingress_tap517db40c",
        "handle": 1,
        "type": "filter",
        "hook": "ingress",
        "prio": -310,
        "policy": "drop"
    });
    if include_dev {
        chain["dev"] = json!("tap517db40c");
    }
    json!({
        "nftables": [
            {"metainfo": {"version": "1.1.6", "json_schema_version": 1}},
            {"table": {"family": "netdev", "name": "wssp_guard", "handle": 1}},
            {"chain": chain},
            {"rule": {"family": "netdev", "table": "wssp_guard", "chain": "ingress_tap517db40c", "handle": 2, "comment": "spoof: ether saddr", "expr": [
                {"match": {"op": "!=", "left": {"payload": {"protocol": "ether", "field": "saddr"}}, "right": "02:69:61:13:5e:a9"}},
                {"counter": {"packets": 0, "bytes": 0}},
                {"drop": null}
            ]}},
            {"rule": {"family": "netdev", "table": "wssp_guard", "chain": "ingress_tap517db40c", "handle": 10, "comment": "spoof: non-arp-ip", "expr": [
                {"match": {"op": "!=", "left": {"payload": {"protocol": "ether", "field": "type"}}, "right": {"set": ["ip", "arp"]}}},
                {"counter": {"packets": 0, "bytes": 0}},
                {"drop": null}
            ]}},
            {"rule": {"family": "netdev", "table": "wssp_guard", "chain": "ingress_tap517db40c", "handle": 3, "expr": [
                {"match": {"op": "==", "left": {"payload": {"protocol": "arp", "field": "htype"}}, "right": 1}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "arp", "field": "ptype"}}, "right": "ip"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "arp", "field": "hlen"}}, "right": 6}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "arp", "field": "plen"}}, "right": 4}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "arp", "field": "saddr ether"}}, "right": "02:69:61:13:5e:a9"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "arp", "field": "saddr ip"}}, "right": "10.250.42.2"}},
                {"accept": null}
            ]}},
            {"rule": {"family": "netdev", "table": "wssp_guard", "chain": "ingress_tap517db40c", "handle": 4, "expr": [
                {"match": {"op": "==", "left": {"&": [{"payload": {"protocol": "ip", "field": "frag-off"}}, 16383]}, "right": 0}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "0.0.0.0"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "255.255.255.255"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "sport"}}, "right": 68}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 67}},
                {"match": {"op": "==", "left": {"payload": {"base": "th", "offset": 288, "len": 48}}, "right": 2651623481001_u64}},
                {"accept": null}
            ]}},
            {"rule": {"family": "netdev", "table": "wssp_guard", "chain": "ingress_tap517db40c", "handle": 5, "comment": "spoof: dhcp frag", "expr": [
                {"match": {"op": "!=", "left": {"&": [{"payload": {"protocol": "ip", "field": "frag-off"}}, 16383]}, "right": 0}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "protocol"}}, "right": "udp"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": {"set": ["10.250.42.1", "255.255.255.255"]}}},
                {"counter": {"packets": 0, "bytes": 0}},
                {"drop": null}
            ]}},
            {"rule": {"family": "netdev", "table": "wssp_guard", "chain": "ingress_tap517db40c", "handle": 6, "comment": "spoof: dhcp short", "expr": [
                {"match": {"op": "==", "left": {"payload": {"protocol": "ether", "field": "type"}}, "right": "ip"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 67}},
                {"match": {"op": "<", "left": {"payload": {"protocol": "udp", "field": "length"}}, "right": 42}},
                {"counter": {"packets": 0, "bytes": 0}},
                {"drop": null}
            ]}},
            {"rule": {"family": "netdev", "table": "wssp_guard", "chain": "ingress_tap517db40c", "handle": 7, "comment": "spoof: dhcp chaddr", "expr": [
                {"match": {"op": "==", "left": {"payload": {"protocol": "ether", "field": "type"}}, "right": "ip"}},
                {"match": {"op": "==", "left": {"payload": {"protocol": "udp", "field": "dport"}}, "right": 67}},
                {"match": {"op": "!=", "left": {"payload": {"base": "th", "offset": 288, "len": 48}}, "right": 2651623481001_u64}},
                {"counter": {"packets": 0, "bytes": 0}},
                {"drop": null}
            ]}},
            {"rule": {"family": "netdev", "table": "wssp_guard", "chain": "ingress_tap517db40c", "handle": 8, "expr": [
                {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "10.250.42.2"}},
                {"accept": null}
            ]}},
            {"rule": {"family": "netdev", "table": "wssp_guard", "chain": "ingress_tap517db40c", "handle": 9, "comment": "spoof: default drop", "expr": [
                {"counter": {"packets": 0, "bytes": 0}},
                {"drop": null}
            ]}}
        ]
    })
}

const SAMPLE_TEXT_LISTING: &str = r#"table netdev wssp_guard {
	chain ingress_tap517db40c {
		type filter hook ingress device "tap517db40c" priority -310; policy drop;
	}
}
"#;

#[test]
fn canonical_bridge_and_deterministic_identity() {
    assert!(is_canonical_sandbox_bridge("wsn-6961135ea9"));
    assert!(is_canonical_sandbox_bridge("wsn-0000000000"));
    for bad in [
        "wsn-gq0",
        "wsn-6961135EA9",
        "wsn-6961135ea",
        "wsn-6961135ea90",
        "incusbr0",
        "wsn-6961135eg9",
    ] {
        assert!(!is_canonical_sandbox_bridge(bad), "{bad}");
        assert_eq!(sandbox_bridge_mac(bad), None, "{bad}");
    }
    let mac = sandbox_bridge_mac("wsn-6961135ea9").unwrap();
    assert_eq!(mac, [0x02, 0x69, 0x61, 0x13, 0x5e, 0xa9]);
    // Locally administered (bit 1 = 1), unicast (bit 0 = 0).
    assert_eq!(mac[0] & 0x03, 0x02);
    assert_eq!(format_mac(mac), "02:69:61:13:5e:a9");
    assert_eq!(mac_u64(mac), 0x0269_6113_5ea9);
    assert_eq!(
        sandbox_guest_ipv4("10.250.42.1".parse().unwrap()),
        "10.250.42.2".parse::<Ipv4Addr>().unwrap()
    );
}

#[test]
fn compile_and_readback_verify_both_nft_109_and_116_shapes() {
    let ports = vec![sample_port()];
    let compiled = compile_netdev(&ports).unwrap();
    assert!(compiled.contains("table netdev wssp_guard {"));
    assert!(
        compiled.contains(
            r#"type filter hook ingress device "tap517db40c" priority -310; policy drop;"#
        )
    );
    assert!(compiled.contains("ether saddr != 02:69:61:13:5e:a9 counter drop"));
    assert!(compiled.contains("arp saddr ip 10.250.42.2 accept"));
    assert!(compiled.contains("@th,288,48 0x026961135ea9 accept"));
    assert!(compiled.contains("ip saddr 10.250.42.2 accept"));

    // nft 1.1.6 shape: JSON carries `"dev": "tap517db40c"`.
    verify_netdev_readback(&ports, &sample_readback_json(true), None).unwrap();

    // nft 1.0.9 shape: JSON omits `"dev"`, so text listing is required.
    let listing_109 = sample_readback_json(false);
    assert!(
        verify_netdev_readback(&ports, &listing_109, None).is_err(),
        "omitted dev without text fallback must fail closed"
    );
    verify_netdev_readback(&ports, &listing_109, Some(SAMPLE_TEXT_LISTING)).unwrap();

    // Empty table (no sandboxes running).
    let empty_text = compile_netdev(&[]).unwrap();
    assert!(empty_text.contains("table netdev wssp_guard {\n}"));
    let empty_listing = json!({
        "nftables": [
            {"metainfo": {"version": "1.1.6", "json_schema_version": 1}},
            {"table": {"family": "netdev", "name": "wssp_guard", "handle": 1}}
        ]
    });
    verify_netdev_readback(&[], &empty_listing, None).unwrap();

    // In-place netdev update emits flush chain + add rule with zero NEW_TABLE/NEW_CHAIN.
    let in_place = compile_netdev_in_place_update(&ports).unwrap();
    assert!(!in_place.contains("delete table"));
    assert!(!in_place.contains("table netdev wssp_guard"));
    assert!(in_place.contains("flush chain netdev wssp_guard ingress_tap517db40c"));
    assert!(in_place.contains("add rule netdev wssp_guard ingress_tap517db40c ether saddr !="));
}

#[test]
fn bridge_gate_compiles_refreshes_in_place_and_verifies_live_ifindex() {
    let ports = vec![sample_port()];
    let full = compile_bridge_gate(&ports).unwrap();
    assert!(full.contains("table bridge wssp_guard {"));
    assert!(full.contains("set admitted_ifindexes {"));
    assert!(full.contains("type iface_index"));
    assert!(full.contains("elements = { 4 }"));
    assert!(full.contains(r#"ibrname != "wsn-*" return"#));
    assert!(full.contains("iif @admitted_ifindexes return"));

    let refresh = compile_bridge_gate_set_refresh(&ports).unwrap();
    assert!(!refresh.contains("delete table"));
    assert!(!refresh.contains("table bridge wssp_guard"));
    assert!(refresh.contains("flush set bridge wssp_guard admitted_ifindexes"));
    assert!(refresh.contains("add element bridge wssp_guard admitted_ifindexes { 4 }"));

    // Real-kernel nft 1.0.9 JSON shape: live ifindex 4 resolves to "tap517db40c",
    // enforcing admission at BOTH bridge `prerouting` and `input` (link-local).
    let live_listing = json!({
        "nftables": [
            {"metainfo": {"version": "1.0.9", "json_schema_version": 1}},
            {"table": {"family": "bridge", "name": "wssp_guard", "handle": 4}},
            {"set": {"family": "bridge", "name": "admitted_ifindexes", "table": "wssp_guard", "type": "iface_index", "handle": 2, "elem": ["tap517db40c"]}},
            {"chain": {"family": "bridge", "table": "wssp_guard", "name": "pre", "handle": 1, "type": "filter", "hook": "prerouting", "prio": -310, "policy": "accept"}},
            {"rule": {"family": "bridge", "table": "wssp_guard", "chain": "pre", "handle": 3, "expr": [{"match": {"op": "!=", "left": {"meta": {"key": "ibrname"}}, "right": "wsn-*"}}, {"return": null}]}},
            {"rule": {"family": "bridge", "table": "wssp_guard", "chain": "pre", "handle": 4, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iif"}}, "right": "@admitted_ifindexes"}}, {"return": null}]}},
            {"rule": {"family": "bridge", "table": "wssp_guard", "chain": "pre", "handle": 5, "comment": "spoof: unadmitted port", "expr": [{"counter": {"packets": 0, "bytes": 0}}, {"drop": null}]}},
            {"chain": {"family": "bridge", "table": "wssp_guard", "name": "input", "handle": 6, "type": "filter", "hook": "input", "prio": -310, "policy": "accept"}},
            {"rule": {"family": "bridge", "table": "wssp_guard", "chain": "input", "handle": 7, "expr": [{"match": {"op": "!=", "left": {"meta": {"key": "ibrname"}}, "right": "wsn-*"}}, {"return": null}]}},
            {"rule": {"family": "bridge", "table": "wssp_guard", "chain": "input", "handle": 8, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iif"}}, "right": "@admitted_ifindexes"}}, {"return": null}]}},
            {"rule": {"family": "bridge", "table": "wssp_guard", "chain": "input", "handle": 9, "comment": "spoof: unadmitted port", "expr": [{"counter": {"packets": 0, "bytes": 0}}, {"drop": null}]}}
        ]
    });
    assert!(full.contains("type filter hook input priority -310; policy accept;"));
    verify_bridge_gate_readback(&ports, &live_listing).unwrap();

    // Missing bridge `input` chain fails closed (link-local multicast gap).
    let mut missing_input = live_listing.clone();
    missing_input["nftables"]
        .as_array_mut()
        .unwrap()
        .truncate(7);
    assert!(verify_bridge_gate_readback(&ports, &missing_input).is_err());

    // After same-name tap delete+recreate (old ifindex 4 gone), nft emits ["4"]: must FAIL CLOSED!
    let mut stale = live_listing.clone();
    stale["nftables"][2]["set"]["elem"] = json!(["4"]);
    assert!(verify_bridge_gate_readback(&ports, &stale).is_err());

    // Dormant bridge table must FAIL CLOSED.
    let mut dormant = live_listing.clone();
    dormant["nftables"][1]["table"]["flags"] = json!(["dormant"]);
    assert!(verify_bridge_gate_readback(&ports, &dormant).is_err());

    // Quarantined port (allow: None) must NOT be in admitted_ifindexes.
    let quarantined = vec![AntiSpoofPort {
        allow: None,
        ..sample_port()
    }];
    assert!(verify_bridge_gate_readback(&quarantined, &live_listing).is_err());
    let mut empty = live_listing.clone();
    empty["nftables"][2]["set"]
        .as_object_mut()
        .unwrap()
        .remove("elem");
    verify_bridge_gate_readback(&quarantined, &empty).unwrap();
    verify_bridge_gate_empty(&empty).unwrap();
    assert!(verify_bridge_gate_empty(&live_listing).is_err());

    // Zero ifindex with allow: Some(...) is refused.
    let mut zero_idx = sample_port();
    zero_idx.ifindex = 0;
    assert!(compile_bridge_gate(&[zero_idx]).is_err());

    // Uninstall netdev readback verifier: accepts policy-drop zero-rule chains,
    // rejects surviving rules, accept policy, or dormant table flags.
    let clean_flushed = json!({
        "nftables": [
            {"metainfo": {"version": "1.1.6", "json_schema_version": 1}},
            {"table": {"family": "netdev", "name": "wssp_guard", "handle": 1}},
            {"chain": {"family": "netdev", "table": "wssp_guard", "name": "ingress_tap517db40c", "handle": 1, "type": "filter", "hook": "ingress", "prio": -310, "policy": "drop", "dev": "tap517db40c"}}
        ]
    });
    verify_netdev_all_drop_empty(&clean_flushed).unwrap();
    assert!(verify_netdev_all_drop_empty(&sample_readback_json(true)).is_err());
    let mut bad_policy = clean_flushed.clone();
    bad_policy["nftables"][2]["chain"]["policy"] = json!("accept");
    assert!(verify_netdev_all_drop_empty(&bad_policy).is_err());
    let mut dormant_netdev = clean_flushed;
    dormant_netdev["nftables"][1]["table"]["flags"] = json!(["dormant"]);
    assert!(verify_netdev_all_drop_empty(&dormant_netdev).is_err());
}

#[test]
fn readback_detects_every_anti_spoof_drift() {
    let ports = vec![sample_port()];
    let base = sample_readback_json(true);

    let mutate = |f: &dyn Fn(&mut Value)| {
        let mut copy = base.clone();
        f(&mut copy);
        verify_netdev_readback(&ports, &copy, None)
    };

    // Wrong policy (`accept` instead of `drop`).
    assert!(mutate(&|v| v["nftables"][2]["chain"]["policy"] = json!("accept")).is_err());
    // Wrong device.
    assert!(mutate(&|v| v["nftables"][2]["chain"]["dev"] = json!("tapother")).is_err());
    // Multiple devices.
    assert!(
        mutate(&|v| v["nftables"][2]["chain"]["dev"] = json!(["tap517db40c", "eth0"])).is_err()
    );
    // Hardware offload flag added on chain, or dormant flag added on table.
    assert!(mutate(&|v| v["nftables"][2]["chain"]["flags"] = json!(["offload"])).is_err());
    assert!(mutate(&|v| v["nftables"][1]["table"]["flags"] = json!(["dormant"])).is_err());
    // Wrong MAC in ether saddr rule.
    assert!(
        mutate(
            &|v| v["nftables"][3]["rule"]["expr"][0]["match"]["right"] = json!("02:00:00:00:00:01")
        )
        .is_err()
    );
    // Wrong IPv4 in ip saddr accept rule.
    assert!(
        mutate(&|v| v["nftables"][10]["rule"]["expr"][0]["match"]["right"] = json!("10.250.42.9"))
            .is_err()
    );
    // Foreign accept inserted at top of chain.
    assert!(
        mutate(&|v| {
            v["nftables"].as_array_mut().unwrap().insert(
                3,
                json!({"rule": {"family": "netdev", "table": "wssp_guard", "chain": "ingress_tap517db40c", "expr": [{"accept": null}]}}),
            );
        })
        .is_err()
    );
    // Quarantined / excluded drop-all port rejects a permissive table.
    let quarantined = vec![AntiSpoofPort {
        allow: None,
        ..sample_port()
    }];
    assert!(verify_netdev_readback(&quarantined, &base, None).is_err());

    // Quarantined drop-all table verifies cleanly.
    let q_listing = json!({
        "nftables": [
            {"metainfo": {"version": "1.1.6", "json_schema_version": 1}},
            {"table": {"family": "netdev", "name": "wssp_guard", "handle": 1}},
            {"chain": {"family": "netdev", "table": "wssp_guard", "name": "ingress_tap517db40c", "handle": 1, "type": "filter", "hook": "ingress", "prio": -310, "policy": "drop", "dev": "tap517db40c"}},
            {"rule": {"family": "netdev", "table": "wssp_guard", "chain": "ingress_tap517db40c", "handle": 2, "comment": "spoof: quarantined", "expr": [{"counter": {"packets": 0, "bytes": 0}}, {"drop": null}]}}
        ]
    });
    verify_netdev_readback(&quarantined, &q_listing, None).unwrap();
}

#[test]
fn compile_netdev_refuses_invalid_ports_or_mismatched_identities() {
    let mut bad_mac = sample_port();
    bad_mac.allow.as_mut().unwrap().mac[5] ^= 0xff;
    assert!(compile_netdev(&[bad_mac]).is_err());

    let mut bad_ip = sample_port();
    bad_ip.allow.as_mut().unwrap().guest_ip = "10.250.42.9".parse().unwrap();
    assert!(compile_netdev(&[bad_ip]).is_err());

    let mut bad_gw = sample_port();
    bad_gw.allow.as_mut().unwrap().gateway = "10.250.42.5".parse().unwrap();
    assert!(compile_netdev(&[bad_gw]).is_err());

    let mut bad_ifname = sample_port();
    bad_ifname.port = "tap0\"; flush ruleset; \"".into();
    assert!(compile_netdev(&[bad_ifname]).is_err());

    // Duplicate port with conflicting allow state is refused.
    let p1 = sample_port();
    let p2 = AntiSpoofPort {
        allow: None,
        ..sample_port()
    };
    assert!(compile_netdev(&[p1, p2]).is_err());
}

// ---------------------------------------------------------------------------
// Frame-level anti-spoof packet model: mirrors `expected_rules` in order.
// ---------------------------------------------------------------------------

enum FramePayload {
    Arp {
        htype: u16,
        ptype: u16,
        hlen: u8,
        plen: u8,
        sha: [u8; 6],
        spa: Ipv4Addr,
    },
    Ipv4 {
        saddr: Ipv4Addr,
        daddr: Ipv4Addr,
        frag_off: u16,
        udp: Option<(u16, u16, u16, Option<[u8; 6]>)>, // (sport, dport, udp_len, chaddr)
    },
    Ipv6,
    Vlan8021Q,
    Other(#[expect(dead_code, reason = "documents the rejected ethertype in test cases")] u16),
}

struct Frame {
    eth_saddr: [u8; 6],
    payload: FramePayload,
}

/// `Some(reason)` when `netdev wssp_guard` drops the frame at tap ingress.
fn netdev_drops(port: &AntiSpoofPort, frame: &Frame) -> Option<&'static str> {
    let Some(allow) = &port.allow else {
        return Some("spoof: quarantined");
    };
    if frame.eth_saddr != allow.mac {
        return Some("spoof: ether saddr");
    }
    match &frame.payload {
        FramePayload::Arp {
            htype,
            ptype,
            hlen,
            plen,
            sha,
            spa,
        } => {
            if *htype == 1
                && *ptype == 0x0800
                && *hlen == 6
                && *plen == 4
                && *sha == allow.mac
                && *spa == allow.guest_ip
            {
                None
            } else {
                Some("spoof: default drop")
            }
        }
        FramePayload::Ipv4 {
            saddr,
            daddr,
            frag_off,
            udp,
        } => {
            let unfragmented = (*frag_off & 0x3fff) == 0;
            if let Some((sport, dport, udp_len, chaddr)) = *udp
                && unfragmented
                && *saddr == Ipv4Addr::UNSPECIFIED
                && *daddr == Ipv4Addr::BROADCAST
                && sport == 68
                && dport == 67
                && udp_len >= 42
                && chaddr == Some(allow.mac)
            {
                return None;
            }
            if udp.is_some()
                && !unfragmented
                && (*daddr == allow.gateway || *daddr == Ipv4Addr::BROADCAST)
            {
                return Some("spoof: dhcp frag");
            }
            if let Some((_, dport, udp_len, chaddr)) = *udp
                && dport == 67
            {
                if udp_len < 42 {
                    return Some("spoof: dhcp short");
                }
                if chaddr != Some(allow.mac) {
                    return Some("spoof: dhcp chaddr");
                }
            }
            if *saddr == allow.guest_ip {
                None
            } else {
                Some("spoof: default drop")
            }
        }
        FramePayload::Ipv6 | FramePayload::Vlan8021Q | FramePayload::Other(_) => {
            Some("spoof: non-arp-ip")
        }
    }
}

#[test]
fn anti_spoof_packet_model_drops_every_spoof_and_admits_valid_frames() {
    let port = sample_port();
    let allow = port.allow.as_ref().unwrap();
    let mac = allow.mac;
    let fake_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    let guest_ip = allow.guest_ip;
    let gw = allow.gateway;
    let public: Ipv4Addr = "93.184.216.34".parse().unwrap();

    // Valid ARP.
    assert_eq!(
        netdev_drops(
            &port,
            &Frame {
                eth_saddr: mac,
                payload: FramePayload::Arp {
                    htype: 1,
                    ptype: 0x0800,
                    hlen: 6,
                    plen: 4,
                    sha: mac,
                    spa: guest_ip,
                },
            }
        ),
        None
    );
    // Spoofed Ethernet MAC on ARP or IPv4.
    assert_eq!(
        netdev_drops(
            &port,
            &Frame {
                eth_saddr: fake_mac,
                payload: FramePayload::Ipv4 {
                    saddr: guest_ip,
                    daddr: public,
                    frag_off: 0,
                    udp: None,
                },
            }
        ),
        Some("spoof: ether saddr")
    );
    // Spoofed ARP sender MAC.
    assert_eq!(
        netdev_drops(
            &port,
            &Frame {
                eth_saddr: mac,
                payload: FramePayload::Arp {
                    htype: 1,
                    ptype: 0x0800,
                    hlen: 6,
                    plen: 4,
                    sha: fake_mac,
                    spa: guest_ip,
                },
            }
        ),
        Some("spoof: default drop")
    );
    // Spoofed ARP sender IP (gateway spoofing).
    assert_eq!(
        netdev_drops(
            &port,
            &Frame {
                eth_saddr: mac,
                payload: FramePayload::Arp {
                    htype: 1,
                    ptype: 0x0800,
                    hlen: 6,
                    plen: 4,
                    sha: mac,
                    spa: gw,
                },
            }
        ),
        Some("spoof: default drop")
    );
    // Valid DHCPv4 discover.
    assert_eq!(
        netdev_drops(
            &port,
            &Frame {
                eth_saddr: mac,
                payload: FramePayload::Ipv4 {
                    saddr: Ipv4Addr::UNSPECIFIED,
                    daddr: Ipv4Addr::BROADCAST,
                    frag_off: 0,
                    udp: Some((68, 67, 300, Some(mac))),
                },
            }
        ),
        None
    );
    // Spoofed DHCP chaddr (discover AND unicast renew).
    assert_eq!(
        netdev_drops(
            &port,
            &Frame {
                eth_saddr: mac,
                payload: FramePayload::Ipv4 {
                    saddr: Ipv4Addr::UNSPECIFIED,
                    daddr: Ipv4Addr::BROADCAST,
                    frag_off: 0,
                    udp: Some((68, 67, 300, Some(fake_mac))),
                },
            }
        ),
        Some("spoof: dhcp chaddr")
    );
    assert_eq!(
        netdev_drops(
            &port,
            &Frame {
                eth_saddr: mac,
                payload: FramePayload::Ipv4 {
                    saddr: guest_ip,
                    daddr: gw,
                    frag_off: 0,
                    udp: Some((68, 67, 300, Some(fake_mac))),
                },
            }
        ),
        Some("spoof: dhcp chaddr")
    );
    // Fragmented DHCP discover/renew.
    assert_eq!(
        netdev_drops(
            &port,
            &Frame {
                eth_saddr: mac,
                payload: FramePayload::Ipv4 {
                    saddr: guest_ip,
                    daddr: gw,
                    frag_off: 0x2000,
                    udp: Some((68, 67, 300, Some(mac))),
                },
            }
        ),
        Some("spoof: dhcp frag")
    );
    // Truncated DHCP packet (< 42 bytes UDP).
    assert_eq!(
        netdev_drops(
            &port,
            &Frame {
                eth_saddr: mac,
                payload: FramePayload::Ipv4 {
                    saddr: Ipv4Addr::UNSPECIFIED,
                    daddr: Ipv4Addr::BROADCAST,
                    frag_off: 0,
                    udp: Some((68, 67, 20, None)),
                },
            }
        ),
        Some("spoof: dhcp short")
    );
    // Valid IPv4 egress.
    assert_eq!(
        netdev_drops(
            &port,
            &Frame {
                eth_saddr: mac,
                payload: FramePayload::Ipv4 {
                    saddr: guest_ip,
                    daddr: public,
                    frag_off: 0,
                    udp: None,
                },
            }
        ),
        None
    );
    // Spoofed IPv4 source IP (gateway, another IP in /24, host IP, public IP).
    for spoof_ip in ["10.250.42.1", "10.250.42.9", "192.0.2.88", "8.8.8.8"] {
        assert_eq!(
            netdev_drops(
                &port,
                &Frame {
                    eth_saddr: mac,
                    payload: FramePayload::Ipv4 {
                        saddr: spoof_ip.parse().unwrap(),
                        daddr: public,
                        frag_off: 0,
                        udp: None,
                    },
                }
            ),
            Some("spoof: default drop"),
            "{spoof_ip}"
        );
    }
    // IPv6, 802.1Q VLAN, raw non-ARP/IPv4 frames all dropped.
    for payload in [
        FramePayload::Ipv6,
        FramePayload::Vlan8021Q,
        FramePayload::Other(0x88cc),
    ] {
        assert_eq!(
            netdev_drops(
                &port,
                &Frame {
                    eth_saddr: mac,
                    payload,
                }
            ),
            Some("spoof: non-arp-ip")
        );
    }
    // Quarantined / excluded bridge drops even valid frames.
    let quarantined = AntiSpoofPort {
        allow: None,
        ..port
    };
    assert_eq!(
        netdev_drops(
            &quarantined,
            &Frame {
                eth_saddr: mac,
                payload: FramePayload::Ipv4 {
                    saddr: guest_ip,
                    daddr: public,
                    frag_off: 0,
                    udp: None,
                },
            }
        ),
        Some("spoof: quarantined")
    );
}
