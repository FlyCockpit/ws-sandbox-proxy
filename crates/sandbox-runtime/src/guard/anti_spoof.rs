//! Guard-owned per-sandbox L2/L3 anti-spoofing (`table netdev wssp_guard`).
//!
//! Every sandbox bridge `wsn-<10 lowercase hex>` carries at most one VM tap
//! port. The guard derives the sandbox's pinned guest MAC (`02:<10 hex>`) from
//! the bridge name and its pinned guest IPv4 (`<gateway>.2`) from the bridge's
//! `.1/24` gateway, then installs a fail-closed (`policy drop`) `netdev`
//! `ingress` chain on that tap port at priority −310. Because the guard owns
//! anti-spoofing directly, `wssp` turns off Incus's `security.mac_filtering`,
//! `security.ipv4_filtering` and `security.ipv6_filtering` and never depends on
//! how Incus implements per-NIC filtering across versions.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::Ipv4Addr;

use serde_json::Value;

use super::{BRIDGE_PREFIX, PRE_PRIORITY, RulesetError, TABLE, valid_ifname};

/// Length of the lowercase hex suffix in `wsn-<10 hex>`.
const BRIDGE_HEX_LEN: usize = 10;

/// Locally-administered unicast MAC prefix (`02:xx:xx:xx:xx:xx`).
const SANDBOX_MAC_PREFIX: u8 = 0x02;

/// Priority of `netdev wssp_guard` ingress chains and `bridge wssp_guard` pre chain.
pub const NETDEV_PRIORITY: i32 = PRE_PRIORITY;

/// Set in `table bridge wssp_guard` holding the kernel `ifindex` of every
/// sandbox tap port whose `netdev wssp_guard` ingress chain is verified.
/// Any port enslaved to a `wsn-*` bridge whose `ifindex` is not in this set
/// (including a brand-new or recreated tap before `wssp-guard` attaches) is
/// dropped at L2 bridge prerouting without needing `br_netfilter`.
pub const BRIDGE_ADMITTED_SET: &str = "admitted_ifindexes";

/// Whether `name` is a canonical sandbox bridge (`wsn-` + 10 lowercase hex).
pub fn is_canonical_sandbox_bridge(name: &str) -> bool {
    let Some(hex) = name.strip_prefix(BRIDGE_PREFIX) else {
        return false;
    };
    hex.len() == BRIDGE_HEX_LEN
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Deterministic locally-administered unicast MAC (`02:<5 bytes>`) for a
/// canonical `wsn-<10 lowercase hex>` sandbox bridge.
pub fn sandbox_bridge_mac(bridge: &str) -> Option<[u8; 6]> {
    if !is_canonical_sandbox_bridge(bridge) {
        return None;
    }
    let hex = bridge.strip_prefix(BRIDGE_PREFIX)?;
    let mut mac = [0u8; 6];
    mac[0] = SANDBOX_MAC_PREFIX;
    let (chunks, _) = hex.as_bytes().as_chunks::<2>();
    for (slot, chunk) in mac[1..].iter_mut().zip(chunks) {
        let pair = std::str::from_utf8(chunk).ok()?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(mac)
}

/// Lowercase colon-separated MAC (`02:69:61:13:5e:a9`).
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// 48-bit big-endian integer value of `mac` (matches nftables `@th,288,48`).
pub fn mac_u64(mac: [u8; 6]) -> u64 {
    u64::from_be_bytes([0, 0, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]])
}

/// Pinned guest IPv4 address for a sandbox `/24` gateway (`<a.b.c>.2`).
pub fn sandbox_guest_ipv4(gateway: Ipv4Addr) -> Ipv4Addr {
    let [a, b, c, _] = gateway.octets();
    Ipv4Addr::new(a, b, c, 2)
}

/// Pinned L2/L3 identity admitted on a healthy sandbox tap port.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AntiSpoofAllow {
    pub mac: [u8; 6],
    pub guest_ip: Ipv4Addr,
    pub gateway: Ipv4Addr,
}

/// One sandbox bridge port enforced by `table netdev wssp_guard` and gated by
/// `table bridge wssp_guard`. `allow: None` installs a drop-all ingress chain
/// and keeps the port excluded from `@admitted_ifindexes`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AntiSpoofPort {
    pub port: String,
    #[serde(default)]
    pub ifindex: u32,
    pub bridge: String,
    pub allow: Option<AntiSpoofAllow>,
}

/// Chain name in `table netdev wssp_guard` for a tap port.
pub fn chain_name(port: &str) -> String {
    format!("ingress_{port}")
}

fn validate_ports(ports: &[AntiSpoofPort]) -> Result<Vec<AntiSpoofPort>, RulesetError> {
    let mut canonical = ports.to_vec();
    canonical.sort();
    canonical.dedup();
    let mut seen_ports = BTreeSet::new();
    let mut seen_ifindexes = BTreeSet::new();
    for entry in &canonical {
        if !valid_ifname(&entry.port) {
            return Err(RulesetError(format!(
                "invalid anti-spoof port `{}`",
                entry.port
            )));
        }
        if !valid_ifname(&entry.bridge) || !entry.bridge.starts_with(BRIDGE_PREFIX) {
            return Err(RulesetError(format!(
                "invalid anti-spoof bridge `{}`",
                entry.bridge
            )));
        }
        if !seen_ports.insert(entry.port.as_str()) {
            return Err(RulesetError(format!(
                "duplicate anti-spoof port `{}`",
                entry.port
            )));
        }
        if entry.ifindex > 0 && !seen_ifindexes.insert(entry.ifindex) {
            return Err(RulesetError(format!(
                "duplicate anti-spoof ifindex `{}`",
                entry.ifindex
            )));
        }
        if let Some(allow) = &entry.allow {
            if entry.ifindex == 0 {
                return Err(RulesetError(format!(
                    "anti-spoof allow for `{}` requires non-zero ifindex",
                    entry.port
                )));
            }
            let expected_mac = sandbox_bridge_mac(&entry.bridge).ok_or_else(|| {
                RulesetError(format!(
                    "anti-spoof allow requires canonical bridge name, got `{}`",
                    entry.bridge
                ))
            })?;
            if allow.mac != expected_mac {
                return Err(RulesetError(format!(
                    "anti-spoof MAC does not match bridge `{}`",
                    entry.bridge
                )));
            }
            if allow.gateway.octets()[3] != 1 {
                return Err(RulesetError(format!(
                    "anti-spoof gateway `{}` is not .1",
                    allow.gateway
                )));
            }
            if allow.guest_ip != sandbox_guest_ipv4(allow.gateway) {
                return Err(RulesetError(format!(
                    "anti-spoof guest IP `{}` does not match gateway `{}`",
                    allow.guest_ip, allow.gateway
                )));
            }
        }
    }
    Ok(canonical)
}

fn expected_rules(entry: &AntiSpoofPort) -> Vec<(String, String)> {
    match &entry.allow {
        None => vec![(
            r#"counter drop comment "spoof: quarantined""#.into(),
            "counter; drop # spoof: quarantined".into(),
        )],
        Some(allow) => {
            let mac = format_mac(allow.mac);
            let mac_int = mac_u64(allow.mac);
            let mac_hex = format!("0x{mac_int:012x}");
            let guest_ip = allow.guest_ip;
            let gateway = allow.gateway;
            let mut dhcp_daddrs = [gateway.to_string(), "255.255.255.255".to_string()];
            dhcp_daddrs.sort();
            let dhcp_daddr_sig = dhcp_daddrs.join(",");
            vec![
                (
                    format!(r#"ether saddr != {mac} counter drop comment "spoof: ether saddr""#),
                    format!("ether.saddr != {mac}; counter; drop # spoof: ether saddr"),
                ),
                (
                    r#"ether type != { arp, ip } counter drop comment "spoof: non-arp-ip""#.into(),
                    "ether.type != {arp,ip}; counter; drop # spoof: non-arp-ip".into(),
                ),
                (
                    format!(
                        "arp htype 1 arp ptype ip arp hlen 6 arp plen 4 arp saddr ether {mac} arp saddr ip {guest_ip} accept"
                    ),
                    format!(
                        "arp.htype == 1; arp.ptype == ip; arp.hlen == 6; arp.plen == 4; arp.saddr ether == {mac}; arp.saddr ip == {guest_ip}; accept"
                    ),
                ),
                (
                    format!(
                        "ip frag-off & 0x3fff == 0 ip saddr 0.0.0.0 ip daddr 255.255.255.255 udp sport 68 udp dport 67 @th,288,48 {mac_hex} accept"
                    ),
                    format!(
                        "(ip.frag-off & 16383) == 0; ip.saddr == 0.0.0.0; ip.daddr == 255.255.255.255; udp.sport == 68; udp.dport == 67; @th,288,48 == {mac_int}; accept"
                    ),
                ),
                (
                    format!(
                        r#"ip frag-off & 0x3fff != 0 ip protocol udp ip daddr {{ {gateway}, 255.255.255.255 }} counter drop comment "spoof: dhcp frag""#
                    ),
                    format!(
                        "(ip.frag-off & 16383) != 0; ip.protocol == udp; ip.daddr == {{{dhcp_daddr_sig}}}; counter; drop # spoof: dhcp frag"
                    ),
                ),
                (
                    r#"ether type ip udp dport 67 udp length < 42 counter drop comment "spoof: dhcp short""#.into(),
                    "ether.type == ip; udp.dport == 67; udp.length < 42; counter; drop # spoof: dhcp short".into(),
                ),
                (
                    format!(
                        r#"ether type ip udp dport 67 @th,288,48 != {mac_hex} counter drop comment "spoof: dhcp chaddr""#
                    ),
                    format!(
                        "ether.type == ip; udp.dport == 67; @th,288,48 != {mac_int}; counter; drop # spoof: dhcp chaddr"
                    ),
                ),
                (
                    format!("ip saddr {guest_ip} accept"),
                    format!("ip.saddr == {guest_ip}; accept"),
                ),
                (
                    r#"counter drop comment "spoof: default drop""#.into(),
                    "counter; drop # spoof: default drop".into(),
                ),
            ]
        }
    }
}

/// Compile the whole `table netdev wssp_guard` transaction.
/// When `ports` is empty, an empty `table netdev wssp_guard {}` is installed
/// so readback always sees a well-formed table with zero chains.
pub fn compile_netdev(ports: &[AntiSpoofPort]) -> Result<String, RulesetError> {
    let ports = validate_ports(ports)?;
    let mut out = String::new();
    out.push_str("# wssp egress guard netdev anti-spoof: generated, do not edit\n");
    let _ = writeln!(out, "table netdev {TABLE}\ndelete table netdev {TABLE}\n");
    let _ = writeln!(out, "table netdev {TABLE} {{");
    for (index, entry) in ports.iter().enumerate() {
        let name = chain_name(&entry.port);
        let _ = writeln!(out, "\tchain {name} {{");
        let _ = writeln!(
            out,
            "\t\ttype filter hook ingress device \"{}\" priority {}; policy drop;",
            entry.port, NETDEV_PRIORITY
        );
        for (text, _) in expected_rules(entry) {
            let _ = writeln!(out, "\t\t{text}");
        }
        out.push_str("\t}\n");
        if index + 1 < ports.len() {
            out.push('\n');
        }
    }
    out.push_str("}\n");
    Ok(out)
}

/// Atomic in-place rule update for `table netdev wssp_guard` when the exact
/// set of port chains is unchanged (for example switching ports to drop-all on
/// quarantine and back to pinned identity on recovery). Emits no `NEW_TABLE`
/// or `NEW_CHAIN` events.
pub fn compile_netdev_in_place_update(ports: &[AntiSpoofPort]) -> Result<String, RulesetError> {
    let ports = validate_ports(ports)?;
    let mut out = String::new();
    out.push_str("# wssp egress guard netdev anti-spoof: in-place chain update\n");
    for entry in &ports {
        let name = chain_name(&entry.port);
        let _ = writeln!(out, "flush chain netdev {TABLE} {name}");
        for (text, _) in expected_rules(entry) {
            let _ = writeln!(out, "add rule netdev {TABLE} {name} {text}");
        }
    }
    Ok(out)
}

const BRIDGE_GATE_RULES: &[(&str, &str)] = &[
    (
        r#"ibrname != "wsn-*" return"#,
        "meta:ibrname != wsn-*; return",
    ),
    (
        "iif @admitted_ifindexes return",
        "meta:iif == @admitted_ifindexes; return",
    ),
    (
        r#"counter drop comment "spoof: unadmitted port""#,
        "counter; drop # spoof: unadmitted port",
    ),
];

/// Compile `table bridge wssp_guard`, the L2 unadmitted-port gate at bridge
/// prerouting (−310). Drops every frame from any port enslaved to a `wsn-*`
/// bridge whose kernel `ifindex` is not in `@admitted_ifindexes`, closing the
/// tap-creation and same-name tap-recreation TOCTOU window without needing
/// `br_netfilter`.
pub fn compile_bridge_gate(ports: &[AntiSpoofPort]) -> Result<String, RulesetError> {
    let ports = validate_ports(ports)?;
    let admitted: Vec<String> = ports
        .iter()
        .filter(|entry| entry.allow.is_some())
        .map(|entry| entry.ifindex.to_string())
        .collect();
    let mut out = String::new();
    out.push_str("# wssp egress guard bridge port gate: generated, do not edit\n");
    let _ = writeln!(out, "table bridge {TABLE}\ndelete table bridge {TABLE}\n");
    let _ = writeln!(out, "table bridge {TABLE} {{");
    let _ = writeln!(out, "\tset {BRIDGE_ADMITTED_SET} {{");
    out.push_str("\t\ttype iface_index\n");
    if !admitted.is_empty() {
        let _ = writeln!(out, "\t\telements = {{ {} }}", admitted.join(", "));
    }
    out.push_str("\t}\n\n");
    out.push_str("\tchain pre {\n");
    let _ = writeln!(
        out,
        "\t\ttype filter hook prerouting priority {NETDEV_PRIORITY}; policy accept;"
    );
    for (text, _) in BRIDGE_GATE_RULES {
        let _ = writeln!(out, "\t\t{text}");
    }
    out.push_str("\t}\n\n");
    out.push_str("\tchain input {\n");
    let _ = writeln!(
        out,
        "\t\ttype filter hook input priority {NETDEV_PRIORITY}; policy accept;"
    );
    for (text, _) in BRIDGE_GATE_RULES {
        let _ = writeln!(out, "\t\t{text}");
    }
    out.push_str("\t}\n");
    out.push_str("}\n");
    Ok(out)
}

/// Atomic in-place refresh of `bridge wssp_guard` `@admitted_ifindexes`
/// (`flush set` + `add element`), emitting zero `NEW_TABLE`/`NEW_CHAIN` events.
pub fn compile_bridge_gate_set_refresh(ports: &[AntiSpoofPort]) -> Result<String, RulesetError> {
    let ports = validate_ports(ports)?;
    let admitted: Vec<String> = ports
        .iter()
        .filter(|entry| entry.allow.is_some())
        .map(|entry| entry.ifindex.to_string())
        .collect();
    let mut out = String::new();
    out.push_str("# wssp egress guard bridge port gate: in-place set refresh\n");
    let _ = writeln!(out, "flush set bridge {TABLE} {BRIDGE_ADMITTED_SET}");
    if !admitted.is_empty() {
        let _ = writeln!(
            out,
            "add element bridge {TABLE} {BRIDGE_ADMITTED_SET} {{ {} }}",
            admitted.join(", ")
        );
    }
    Ok(out)
}

fn bridge_gate_expr_operand(value: &Value) -> String {
    if let Some(meta) = value.as_object().and_then(|m| m.get("meta"))
        && let Some(key) = meta.get("key").and_then(Value::as_str)
    {
        return format!("meta:{key}");
    }
    netdev_expr_operand(value)
}

fn bridge_gate_rule_signature(rule: &Value) -> String {
    let mut parts = Vec::new();
    for expr in rule["expr"].as_array().into_iter().flatten() {
        let Some(map) = expr.as_object() else {
            parts.push("!expr".to_string());
            continue;
        };
        if map.len() != 1 {
            parts.push("!multi".to_string());
            continue;
        }
        let (key, body) = map.iter().next().unwrap();
        parts.push(match key.as_str() {
            "match" => format!(
                "{} {} {}",
                bridge_gate_expr_operand(&body["left"]),
                body["op"].as_str().unwrap_or("?"),
                bridge_gate_expr_operand(&body["right"])
            ),
            "counter" => "counter".into(),
            "drop" if body.is_null() => "drop".into(),
            "return" if body.is_null() => "return".into(),
            other => format!("!{other}"),
        });
    }
    let mut sig = parts.join("; ");
    if let Some(comment) = rule["comment"].as_str() {
        let _ = write!(sig, " # {comment}");
    }
    sig
}

/// Verify `nft -j list table bridge wssp_guard` against `expected`.
/// Because `nft -j` resolves live `iface_index` elements to their current
/// interface name and prints numeric strings only for deleted/stale ifindexes,
/// requiring exact live port names fails closed if a tap was deleted and
/// recreated with a new `ifindex` between apply and readback.
pub fn verify_bridge_gate_readback(
    expected: &[AntiSpoofPort],
    listing: &Value,
) -> Result<(), RulesetError> {
    let expected = validate_ports(expected)?;
    let fail = |message: String| {
        Err(RulesetError(format!(
            "bridge gate readback mismatch: {message}"
        )))
    };
    let Some(items) = listing["nftables"].as_array() else {
        return fail("listing has no `nftables` array".into());
    };
    let mut tables = 0usize;
    let mut sets = BTreeMap::new();
    let mut chains = BTreeMap::new();
    let mut rules: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            return fail("listing item is not an object".into());
        };
        if obj.len() != 1 {
            return fail("listing item has multiple keys".into());
        }
        let (kind, body) = obj.iter().next().unwrap();
        if kind == "metainfo" {
            continue;
        }
        if body["family"] != "bridge" || (kind != "table" && body["table"] != TABLE) {
            return fail(format!("foreign {kind} in the bridge gate listing"));
        }
        match kind.as_str() {
            "table" if body["name"] == TABLE => {
                if has_nonempty_flags(body) {
                    return fail("bridge gate table has unexpected flags".into());
                }
                tables += 1;
            }
            "set" => {
                let name = body["name"].as_str().unwrap_or_default().to_string();
                if sets.insert(name.clone(), body.clone()).is_some() {
                    return fail(format!("duplicate set `{name}`"));
                }
            }
            "chain" => {
                let name = body["name"].as_str().unwrap_or_default().to_string();
                if chains.insert(name.clone(), body.clone()).is_some() {
                    return fail(format!("duplicate chain `{name}`"));
                }
            }
            "rule" => rules
                .entry(body["chain"].as_str().unwrap_or_default().to_string())
                .or_default()
                .push(bridge_gate_rule_signature(body)),
            other => return fail(format!("unexpected `{other}` object")),
        }
    }
    if tables != 1 {
        return fail(format!("{tables} bridge gate tables"));
    }
    if sets.len() != 1 || !sets.contains_key(BRIDGE_ADMITTED_SET) {
        return fail("unexpected bridge gate sets".into());
    }
    let set = &sets[BRIDGE_ADMITTED_SET];
    if set["type"] != "iface_index" || has_nonempty_flags(set) {
        return fail("set `admitted_ifindexes` type or flags".into());
    }
    let mut actual_ports = BTreeSet::new();
    if let Some(elems) = set.get("elem") {
        let Some(arr) = elems.as_array() else {
            return fail("set `admitted_ifindexes` elem is not an array".into());
        };
        for elem in arr {
            let Some(name) = elem.as_str() else {
                return fail("set `admitted_ifindexes` contains non-string element".into());
            };
            if !actual_ports.insert(name.to_string()) {
                return fail(format!("duplicate admitted port `{name}`"));
            }
        }
    }
    let want_ports: BTreeSet<String> = expected
        .iter()
        .filter(|entry| entry.allow.is_some())
        .map(|entry| entry.port.clone())
        .collect();
    if actual_ports != want_ports {
        return fail(format!(
            "admitted_ifindexes mismatch (got {actual_ports:?}, want {want_ports:?})"
        ));
    }
    let want_chains = BTreeSet::from(["pre".to_string(), "input".to_string()]);
    let actual_chains: BTreeSet<String> = chains.keys().cloned().collect();
    if actual_chains != want_chains {
        return fail(format!("unexpected bridge gate chains {actual_chains:?}"));
    }
    if rules.keys().any(|chain| !chains.contains_key(chain)) {
        return fail("rule in unknown bridge gate chain".into());
    }
    let want_rules: Vec<String> = BRIDGE_GATE_RULES
        .iter()
        .map(|(_, sig)| (*sig).to_string())
        .collect();
    for (name, hook) in [("pre", "prerouting"), ("input", "input")] {
        let chain = &chains[name];
        if chain["type"] != "filter"
            || chain["hook"] != hook
            || chain["prio"].as_i64() != Some(i64::from(NETDEV_PRIORITY))
            || chain["policy"] != "accept"
            || has_nonempty_flags(chain)
        {
            return fail(format!("chain `{name}` header"));
        }
        let actual_rules = rules.get(name).cloned().unwrap_or_default();
        if actual_rules != want_rules {
            return fail(format!("chain `{name}` rules"));
        }
    }
    Ok(())
}

/// Verify `table bridge wssp_guard` is structurally intact with zero admitted
/// ports (used by `wssp host guard uninstall`).
pub fn verify_bridge_gate_empty(listing: &Value) -> Result<(), RulesetError> {
    verify_bridge_gate_readback(&[], listing)
}

/// Verify `table netdev wssp_guard` after uninstall flush: table is active
/// (no dormant/unexpected flags), every chain is `filter`/`ingress`/`-310`/
/// `policy drop` with no unexpected flags, and zero rules remain so every tap
/// chain drops 100% of guest-originated frames.
pub fn verify_netdev_all_drop_empty(listing: &Value) -> Result<(), RulesetError> {
    let fail = |message: String| {
        Err(RulesetError(format!(
            "netdev uninstall readback mismatch: {message}"
        )))
    };
    let Some(items) = listing["nftables"].as_array() else {
        return fail("listing has no `nftables` array".into());
    };
    let mut tables = 0usize;
    for item in items {
        let Some(obj) = item.as_object() else {
            return fail("listing item is not an object".into());
        };
        if obj.len() != 1 {
            return fail("listing item has multiple keys".into());
        }
        let (kind, body) = obj.iter().next().unwrap();
        if kind == "metainfo" {
            continue;
        }
        if body["family"] != "netdev" || (kind != "table" && body["table"] != TABLE) {
            return fail(format!("foreign {kind} in the netdev guard listing"));
        }
        match kind.as_str() {
            "table" if body["name"] == TABLE => {
                if has_nonempty_flags(body) {
                    return fail("netdev guard table has unexpected flags".into());
                }
                tables += 1;
            }
            "chain" => {
                let name = body["name"].as_str().unwrap_or("?");
                if body["type"] != "filter"
                    || body["hook"] != "ingress"
                    || body["prio"].as_i64() != Some(i64::from(NETDEV_PRIORITY))
                    || body["policy"] != "drop"
                    || has_nonempty_flags(body)
                {
                    return fail(format!(
                        "chain `{name}` is not an active policy-drop ingress chain"
                    ));
                }
            }
            "rule" => {
                return fail("rule survived uninstall flush in `netdev wssp_guard`".into());
            }
            other => return fail(format!("unexpected `{other}` object")),
        }
    }
    if tables != 1 {
        return fail(format!("{tables} netdev guard tables"));
    }
    Ok(())
}

fn netdev_expr_operand(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Object(map) => {
            if let Some(payload) = map.get("payload") {
                if let (Some(proto), Some(field)) = (
                    payload.get("protocol").and_then(Value::as_str),
                    payload.get("field").and_then(Value::as_str),
                ) {
                    return format!("{proto}.{field}");
                }
                if let (Some(base), Some(offset), Some(len)) = (
                    payload.get("base").and_then(Value::as_str),
                    payload.get("offset").and_then(Value::as_u64),
                    payload.get("len").and_then(Value::as_u64),
                ) {
                    return format!("@{base},{offset},{len}");
                }
            }
            if let Some(Value::Array(parts)) = map.get("&")
                && parts.len() == 2
            {
                return format!(
                    "({} & {})",
                    netdev_expr_operand(&parts[0]),
                    netdev_expr_operand(&parts[1])
                );
            }
            if let Some(Value::Array(items)) = map.get("set") {
                let mut items: Vec<String> = items.iter().map(netdev_expr_operand).collect();
                items.sort();
                return format!("{{{}}}", items.join(","));
            }
            format!("?{}", map.keys().cloned().collect::<Vec<_>>().join("+"))
        }
        other => format!("?{other}"),
    }
}

/// Canonical signature of one rule in `table netdev wssp_guard`.
pub fn netdev_rule_signature(rule: &Value) -> String {
    let mut parts = Vec::new();
    for expr in rule["expr"].as_array().into_iter().flatten() {
        let Some(map) = expr.as_object() else {
            parts.push("!expr".to_string());
            continue;
        };
        if map.len() != 1 {
            parts.push("!multi".to_string());
            continue;
        }
        let (key, body) = map.iter().next().unwrap();
        parts.push(match key.as_str() {
            "match" => format!(
                "{} {} {}",
                netdev_expr_operand(&body["left"]),
                body["op"].as_str().unwrap_or("?"),
                netdev_expr_operand(&body["right"])
            ),
            "counter" => "counter".into(),
            "drop" if body.is_null() => "drop".into(),
            "accept" if body.is_null() => "accept".into(),
            other => format!("!{other}"),
        });
    }
    let mut sig = parts.join("; ");
    if let Some(comment) = rule["comment"].as_str() {
        let _ = write!(sig, " # {comment}");
    }
    sig
}

fn has_nonempty_flags(object: &Value) -> bool {
    object
        .get("flags")
        .is_some_and(|f| !f.is_null() && f.as_array().is_none_or(|items| !items.is_empty()))
}

fn json_chain_devices(chain: &Value) -> Result<Option<Vec<String>>, RulesetError> {
    let dev = chain.get("dev");
    let devs = chain.get("devs");
    if dev.is_some() && devs.is_some() {
        return Err(RulesetError("chain carries both `dev` and `devs`".into()));
    }
    let Some(raw) = dev.or(devs) else {
        return Ok(None);
    };
    match raw {
        Value::String(name) => Ok(Some(vec![name.clone()])),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(name) = item.as_str() else {
                    return Err(RulesetError("non-string chain device".into()));
                };
                out.push(name.to_string());
            }
            Ok(Some(out))
        }
        _ => Err(RulesetError("malformed chain device".into())),
    }
}

/// Extract `chain <name> { type filter hook ingress device "<dev>" priority -310; policy drop; }`
/// device bindings from `nft list table netdev wssp_guard` text output.
/// Needed on nftables 1.0.9 where `nft -j list table` omits `"dev"`.
fn text_chain_devices(text: &str) -> BTreeMap<String, String> {
    let mut devices = BTreeMap::new();
    let mut duplicate = BTreeSet::new();
    let mut in_table = false;
    let mut current_chain: Option<String> = None;
    let table_header = format!("table netdev {TABLE} {{");
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line == table_header {
            in_table = true;
            current_chain = None;
            continue;
        }
        if !in_table {
            continue;
        }
        if let Some(rest) = line.strip_prefix("chain ")
            && let Some(name) = rest.strip_suffix('{').map(str::trim)
        {
            current_chain = Some(name.to_string());
            continue;
        }
        if line == "}" {
            if current_chain.is_some() {
                current_chain = None;
            } else {
                in_table = false;
            }
            continue;
        }
        if let Some(chain) = current_chain.as_deref()
            && let Some(rest) = line.strip_prefix("type filter hook ingress device ")
            && let Some(dev_part) =
                rest.strip_suffix(&format!(" priority {NETDEV_PRIORITY}; policy drop;"))
        {
            let dev = dev_part.trim();
            let unquoted = dev
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(dev);
            if valid_ifname(unquoted)
                && !unquoted.contains(char::is_whitespace)
                && devices
                    .insert(chain.to_string(), unquoted.to_string())
                    .is_some()
            {
                duplicate.insert(chain.to_string());
            }
        }
    }
    for dup in duplicate {
        devices.remove(&dup);
    }
    devices
}

/// Verify `nft -j list table netdev wssp_guard` against the expected sandbox
/// tap ports. `text_listing` is required only when `nft -j` omits `"dev"`
/// (as nftables 1.0.9 does); when `"dev"` is omitted and `text_listing` does
/// not prove the exact device binding, verification fails closed.
pub fn verify_netdev_readback(
    expected: &[AntiSpoofPort],
    listing: &Value,
    text_listing: Option<&str>,
) -> Result<(), RulesetError> {
    let expected = validate_ports(expected)?;
    let fail = |message: String| Err(RulesetError(format!("netdev readback mismatch: {message}")));
    let Some(items) = listing["nftables"].as_array() else {
        return fail("listing has no `nftables` array".into());
    };
    let mut tables = 0usize;
    let mut chains = BTreeMap::new();
    let mut rules: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            return fail("listing item is not an object".into());
        };
        if obj.len() != 1 {
            return fail("listing item has multiple keys".into());
        }
        let (kind, body) = obj.iter().next().unwrap();
        if kind == "metainfo" {
            continue;
        }
        if body["family"] != "netdev" || (kind != "table" && body["table"] != TABLE) {
            return fail(format!("foreign {kind} in the netdev guard listing"));
        }
        match kind.as_str() {
            "table" if body["name"] == TABLE => {
                if has_nonempty_flags(body) {
                    return fail("netdev guard table has unexpected flags".into());
                }
                tables += 1;
            }
            "chain" => {
                let name = body["name"].as_str().unwrap_or_default().to_string();
                if chains.insert(name.clone(), body.clone()).is_some() {
                    return fail(format!("duplicate chain `{name}`"));
                }
            }
            "rule" => rules
                .entry(body["chain"].as_str().unwrap_or_default().to_string())
                .or_default()
                .push(netdev_rule_signature(body)),
            other => return fail(format!("unexpected `{other}` object")),
        }
    }
    if tables != 1 {
        return fail(format!("{tables} netdev guard tables"));
    }
    let want_chains: BTreeSet<String> = expected.iter().map(|p| chain_name(&p.port)).collect();
    let actual_chains: BTreeSet<String> = chains.keys().cloned().collect();
    if actual_chains != want_chains {
        return fail(format!("chains {actual_chains:?}"));
    }
    let text_devices = text_listing.map(text_chain_devices);
    for entry in &expected {
        let name = chain_name(&entry.port);
        let chain = &chains[&name];
        if chain["type"] != "filter"
            || chain["hook"] != "ingress"
            || chain["prio"].as_i64() != Some(i64::from(NETDEV_PRIORITY))
            || chain["policy"] != "drop"
        {
            return fail(format!("chain `{name}` header"));
        }
        if has_nonempty_flags(chain) {
            return fail(format!("chain `{name}` has unexpected flags"));
        }
        match json_chain_devices(chain)? {
            Some(devs) => {
                if devs != [entry.port.as_str()] {
                    return fail(format!("chain `{name}` device {devs:?}"));
                }
            }
            None => {
                let matched = text_devices
                    .as_ref()
                    .and_then(|map| map.get(&name))
                    .is_some_and(|dev| dev == &entry.port);
                if !matched {
                    return fail(format!("chain `{name}` device binding unverified"));
                }
            }
        }
        let want: Vec<String> = expected_rules(entry)
            .into_iter()
            .map(|(_, sig)| sig)
            .collect();
        let actual = rules.get(&name).cloned().unwrap_or_default();
        if actual != want {
            return fail(format!("chain `{name}` rules"));
        }
    }
    if rules.keys().any(|chain| !chains.contains_key(chain)) {
        return fail("rule in an unknown chain".into());
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/anti_spoof.rs"]
mod tests;
