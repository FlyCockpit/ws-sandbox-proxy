//! Supported packet path checker.
//!
//! Inputs: `nft -j list ruleset`, `ip -j -d link show`, `ip -j -4 addr show`
//! and `tc -j qdisc show`. Anything that could let a sandbox packet skip or
//! precede the guard is a node-level finding (health false, quarantine,
//! conntrack deletion for the sandbox subnets):
//!
//! - any flowtable, in any family, and any rule with a `flow` statement;
//! - an `ip`/`inet` base chain on prerouting/input/forward at or below the
//!   guard's priority (other than the guard's own);
//! - any `netdev` chain (other than the guard's own `netdev wssp_guard`) or
//!   any `inet` ingress chain (regardless of bound device, because `fwd to` can
//!   inject frames straight into a sandbox tap), any `bridge` table other than
//!   the guard's own `bridge wssp_guard` and Incus's `bridge incus`, and any
//!   `bridge incus` chain/rule that is not positively scoped to a non-sandbox
//!   interface with filter-only statements;
//! - foreign rules in `inet incus` sandbox ACL chains, with narrow exceptions
//!   for incomplete ACL groups on canonical sandbox bridges (during
//!   create/update/teardown races; the bridge itself stays excluded
//!   fail-closed) and for off-path verdict rules in unrelated bridges' base
//!   chains. A *transient-shaped* incomplete ACL group — every present chain,
//!   header and rule positively valid, only chains/jumps/terminal drops
//!   missing — is reported in `rebuilding_incus_chains` (not foreign) so the
//!   guard re-checks with a fresh snapshot before quarantining the host; any
//!   positively-foreign rule (invalid header, off-bridge accept, bare
//!   accept/return, vmap/goto/jump misuse) is never tolerated;
//! - XDP or an `ingress`/`clsact` qdisc on a sandbox bridge, a port or an
//!   uplink (a tc `mirred` or XDP redirect transmits straight to its target
//!   device, past every netfilter hook, so the guard's table cannot stop it;
//!   only the quarantine fence, which takes the sandbox links down, does).
//!
//! Separately, a host firewall that drops sandbox traffic (ufw, firewalld,
//! Docker's FORWARD policy) is reported in [`PathReport::host_firewall`]: it
//! cannot let a packet skip the guard, but it silently drops the sandboxes'
//! DHCP, DNS and forwarding, so a sandbox would boot with no network. The
//! guard reports it as unhealthy (`host_firewall_blocks_sandboxes`).
//!
//! A malformed `wsn-*` bridge (non-canonical name, not a bridge, zero or
//! several IPv4 addresses, not a /24, gateway not `.1`, a non-`tap` port, or
//! multiple ports) is only excluded: it gets no `live_bridges`/`gateways`
//! entry and any port enslaved to it gets a drop-all `netdev` ingress chain;
//! other bridges are unaffected.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde_json::Value;

use super::anti_spoof::{
    AntiSpoofAllow, AntiSpoofPort, is_canonical_sandbox_bridge, sandbox_bridge_mac,
    sandbox_guest_ipv4,
};
use super::net::Ipv4Net;
use super::ruleset::{GatewayPair, is_sandbox_bridge, valid_ifname};
use super::{FORWARD_PRIORITY, INPUT_PRIORITY, PRE_PRIORITY, TABLE};

pub struct PathInputs<'a> {
    pub ruleset: &'a Value,
    pub links: &'a Value,
    pub addresses: &'a Value,
    pub qdiscs: &'a Value,
    pub uplinks: &'a [String],
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExcludedBridge {
    pub bridge: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathReport {
    /// Node-level unsupported-packet-path findings (`what`, without the
    /// `unsupported_packet_path:` prefix).
    pub findings: Vec<String>,
    /// Well-formed sandbox bridges: their `(bridge, .1)` pair.
    pub bridges: Vec<GatewayPair>,
    /// Per-port L2/L3 anti-spoof rules to enforce in `table netdev wssp_guard`
    /// (pinned MAC+IPv4 on healthy bridges' taps; drop-all on excluded bridges'
    /// ports).
    pub anti_spoof: Vec<AntiSpoofPort>,
    pub excluded: Vec<ExcludedBridge>,
    /// Every IPv4 network configured on any `wsn-*` interface (valid or
    /// not): the conntrack deletion scope on packet-path quarantine.
    pub sandbox_subnets: Vec<Ipv4Net>,
    /// Host firewall base chains (`family/table/chain`) that drop sandbox
    /// bridge traffic by default and admit no `wsn-*` traffic: see
    /// [`host_firewall_blocks`].
    pub host_firewall: Vec<String>,
    /// `table inet incus` `input`/`forward` base chains containing foreign
    /// rules not scoped to their bridge (e.g. NetBird's `wt0` `accept` rules
    /// bypassing Incus sandbox ACLs).
    pub foreign_incus_chains: Vec<String>,
    /// Verdict-only rules scoped away from sandbox paths.
    pub off_path_incus_chains: Vec<String>,
    /// Incomplete Incus ACL chains for portless canonical sandbox bridges
    /// during create/update/teardown races (those bridges stay excluded
    /// fail-closed).
    pub detached_incus_chains: Vec<String>,
    /// Transient-shaped incomplete Incus ACL chains on canonical sandbox
    /// bridges with an attached port (an Incus `NetworkClear` + ACL rebuild in
    /// progress: every present chain/header/rule is positively valid, only
    /// chains, dispatch jumps or terminal drops are missing). These are
    /// reported separately from [`PathReport::foreign_incus_chains`] so the
    /// guard can re-check with a fresh snapshot before quarantining the host;
    /// the affected bridge stays excluded fail-closed either way.
    pub rebuilding_incus_chains: Vec<String>,
}

/// Reason code (and `wssp host guard status` prefix) for [`PathReport::host_firewall`].
pub const HOST_FIREWALL_REASON: &str = "host_firewall_blocks_sandboxes";

/// Reason code prefix for [`PathReport::foreign_incus_chains`].
pub const FOREIGN_INCUS_REASON: &str = "foreign_rules_in_incus_table";

/// Kernel link alias set by the root guard before an owned bridge is deleted.
pub const RETIRING_BRIDGE_ALIAS: &str = "wssp-guard:retiring";

/// The operator's fix for [`HOST_FIREWALL_REASON`] (docs/guide/hosts.md#host-firewall-ufwfirewalld).
pub const HOST_FIREWALL_FIX: &str = "\
the host firewall drops traffic on the sandbox bridges (`wsn-*`), so sandboxes get no \
DHCP lease, DNS or internet; new sandboxes cannot start on this node. Let the guard add \
the minimal rules (it prints each one; the egress guard still enforces every block):
  sudo wssp host guard install --daemon-user <user> --configure-ufw
  (or --configure-firewalld; add --credential-proxy-port <port> if you changed `credential_proxy_port`)
or add them yourself (ufw): DHCP, DNS and the login proxy in, routing both ways:
  sudo ufw allow in on wsn+ to any port 67 proto udp
  sudo ufw allow in on wsn+ to any port 53 proto udp
  sudo ufw allow in on wsn+ to any port 53 proto tcp
  sudo ufw allow in on wsn+ to any port 48080 proto tcp
  sudo ufw route allow in on wsn+
  sudo ufw route allow out on wsn+
See docs/guide/hosts.md#host-firewall-ufwfirewalld";

fn guard_priority(hook: &str) -> Option<i32> {
    match hook {
        "prerouting" => Some(PRE_PRIORITY),
        "input" => Some(INPUT_PRIORITY),
        "forward" => Some(FORWARD_PRIORITY),
        _ => None,
    }
}

fn has_flow_statement(value: &Value) -> bool {
    match value {
        Value::Object(map) => map
            .iter()
            .any(|(key, inner)| key == "flow" || has_flow_statement(inner)),
        Value::Array(items) => items.iter().any(has_flow_statement),
        _ => false,
    }
}

/// Allowed read-only/filter statement keys in `bridge incus` rules (for
/// non-sandbox Incus instances sharing the host). Anything else (mangle/broute,
/// fwd, dup, queue, notrack, flow, vmap, xt, nat, etc.) is rejected.
const BRIDGE_INCUS_FILTER_STMTS: &[&str] = &[
    "match", "accept", "drop", "reject", "return", "counter", "log", "jump", "goto",
];

fn is_literal_non_sandbox_ifname(name: &str, sensitive: &BTreeSet<String>) -> bool {
    !name.is_empty()
        && !name.starts_with('@')
        && !name.contains('*')
        && !sensitive.contains(name)
        && !is_sandbox_bridge(name)
        && !name.starts_with("wsn")
}

fn bridge_rule_is_safe_off_path(expr: &Value, sensitive: &BTreeSet<String>) -> bool {
    let Some(stmts) = expr.as_array() else {
        return false;
    };
    let mut positively_scoped_off_path = false;
    for stmt in stmts {
        let Some(map) = stmt.as_object() else {
            return false;
        };
        if map.len() != 1 {
            return false;
        }
        let (key, val) = map.iter().next().unwrap();
        if !BRIDGE_INCUS_FILTER_STMTS.contains(&key.as_str()) {
            return false;
        }
        if key == "match" {
            if match_references_sensitive_ifname(val, sensitive) {
                return false;
            }
            if val.pointer("/left/meta/key").and_then(Value::as_str) == Some("iifname")
                && matches!(val.get("op").and_then(Value::as_str), None | Some("=="))
                && let Some(port) = val.get("right").and_then(Value::as_str)
                && is_literal_non_sandbox_ifname(port, sensitive)
            {
                positively_scoped_off_path = true;
            }
        }
    }
    positively_scoped_off_path
}

fn match_references_sensitive_ifname(matched: &Value, sensitive: &BTreeSet<String>) -> bool {
    let meta_key = matched.pointer("/left/meta/key").and_then(Value::as_str);
    if !matches!(
        meta_key,
        Some("iifname" | "oifname" | "iif" | "oif" | "ibrname" | "obrname")
    ) {
        return false;
    }
    if matches!(matched.get("op").and_then(Value::as_str), Some("!=")) {
        return true;
    }
    let names: Vec<&str> = match &matched["right"] {
        Value::String(name) => vec![name.as_str()],
        Value::Object(map) => {
            let Some(items) = map.get("set").and_then(Value::as_array) else {
                return true;
            };
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(s) = item.as_str() else {
                    return true;
                };
                out.push(s);
            }
            out
        }
        _ => return true, // Fail closed on unrecognized interface match right-hand side.
    };
    names.iter().any(|name| {
        name.starts_with('@')
            || sensitive.contains(*name)
            || is_sandbox_bridge(name)
            || name.starts_with("wsn")
            || (name.ends_with('*')
                && sensitive
                    .iter()
                    .any(|s| s.starts_with(name.trim_end_matches('*'))))
    })
}

const VERDICT_FILTER_STMTS: &[&str] = &["match", "counter", "log", "accept", "drop", "reject"];

fn off_path_incus_rule(stmts: &[Value], sensitive: &BTreeSet<String>) -> bool {
    let mut off_path = false;
    statements_in_allowlist(stmts, VERDICT_FILTER_STMTS)
        && stmts
            .iter()
            .filter_map(|stmt| stmt.get("match"))
            .all(|matched| {
                if !contains_interface_meta(matched) {
                    return true;
                }
                let literal = ["iifname", "oifname"]
                    .iter()
                    .find_map(|key| positive_ifname(matched, key))
                    .is_some_and(|name| is_literal_non_sandbox_ifname(name, sensitive));
                off_path |= literal;
                literal
            })
        && off_path
}

fn contains_interface_meta(value: &Value) -> bool {
    match value {
        Value::Object(map) => {
            matches!(
                value.pointer("/meta/key").and_then(Value::as_str),
                Some(
                    "iifname"
                        | "oifname"
                        | "iif"
                        | "oif"
                        | "ibrname"
                        | "obrname"
                        | "iifgroup"
                        | "oifgroup"
                        | "iiftype"
                        | "oiftype"
                        | "sdif"
                        | "sdifname"
                )
            ) || map.values().any(contains_interface_meta)
        }
        Value::Array(items) => items.iter().any(contains_interface_meta),
        _ => false,
    }
}

fn positive_ifname<'a>(matched: &'a Value, key: &str) -> Option<&'a str> {
    if matched.pointer("/left/meta/key").and_then(Value::as_str) == Some(key)
        && matches!(matched.get("op").and_then(Value::as_str), None | Some("=="))
    {
        matched.get("right").and_then(Value::as_str)
    } else {
        None
    }
}

/// Bridge name and kind encoded in an `inet incus` filter or ACL chain name
/// (`aclfwd.<br>`, `aclin.<br>`, `aclout.<br>`, `acl.<br>`, `fwd.<br>`, `in.<br>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IncusChainKind {
    AclFwd,
    AclIn,
    AclOut,
    AclBody,
    Fwd,
    In,
}

fn incus_chain_kind(chain: &str) -> Option<(IncusChainKind, &str)> {
    let (prefix, bridge) = chain.split_once('.')?;
    if bridge.is_empty() {
        return None;
    }
    let kind = match prefix {
        "aclfwd" => IncusChainKind::AclFwd,
        "aclin" => IncusChainKind::AclIn,
        "aclout" => IncusChainKind::AclOut,
        "acl" => IncusChainKind::AclBody,
        "fwd" => IncusChainKind::Fwd,
        "in" => IncusChainKind::In,
        _ => return None,
    };
    Some((kind, bridge))
}

fn has_nonempty_flags(object: &Value) -> bool {
    object
        .get("flags")
        .is_some_and(|f| !f.is_null() && f.as_array().is_none_or(|items| !items.is_empty()))
}

/// Whether a rule positively matches `iifname == <bridge>` or `oifname == <bridge>`.
fn incus_rule_scoped_to_bridge(stmts: &[Value], bridge: &str) -> bool {
    stmts.iter().any(|stmt| {
        let Some(matched) = stmt.get("match") else {
            return false;
        };
        let key = matched.pointer("/left/meta/key").and_then(Value::as_str);
        matches!(key, Some("iifname" | "oifname"))
            && matches!(matched.get("op").and_then(Value::as_str), None | Some("=="))
            && matched.get("right").and_then(Value::as_str) == Some(bridge)
    })
}

/// Whether a rule in `acl.<bridge>` is Incus's standard
/// `ct state { established, related } accept` preamble rule.
fn is_incus_ct_established_accept(stmts: &[Value]) -> bool {
    if stmts.len() != 2 {
        return false;
    }
    let Some(matched) = stmts[0].get("match") else {
        return false;
    };
    let is_ct_state = matched.pointer("/left/ct/key").and_then(Value::as_str) == Some("state")
        && matched.get("op").and_then(Value::as_str) == Some("in");
    let right_ok = matched
        .get("right")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            let mut items: Vec<&str> = arr.iter().filter_map(Value::as_str).collect();
            items.sort_unstable();
            items == ["established", "related"]
        });
    is_ct_state && right_ok && stmts[1].get("accept").is_some()
}

fn is_exact_acl_jump(stmts: &[Value], meta_key: &str, bridge: &str, target: &str) -> bool {
    if stmts.len() != 2 {
        return false;
    }
    let Some(matched) = stmts[0].get("match") else {
        return false;
    };
    matched.pointer("/left/meta/key").and_then(Value::as_str) == Some(meta_key)
        && matches!(matched.get("op").and_then(Value::as_str), None | Some("=="))
        && matched.get("right").and_then(Value::as_str) == Some(bridge)
        && stmts[1].pointer("/jump/target").and_then(Value::as_str) == Some(target)
}

fn all_strings_in(right: &Value, allowed: &[&str]) -> bool {
    match right {
        Value::String(s) => allowed.contains(&s.as_str()),
        Value::Object(m) if m.len() == 1 => {
            let Some(items) = m.get("set").and_then(Value::as_array) else {
                return false;
            };
            !items.is_empty()
                && items
                    .iter()
                    .all(|v| v.as_str().is_some_and(|s| allowed.contains(&s)))
        }
        _ => false,
    }
}

fn is_exact_acl_terminal_drop(stmts: &[Value], meta_key: &str, bridge: &str) -> bool {
    if stmts.len() != 2 {
        return false;
    }
    let Some(matched) = stmts[0].get("match") else {
        return false;
    };
    let is_drop_or_reject = stmts[1].get("drop").is_some() || stmts[1].get("reject").is_some();
    matched.pointer("/left/meta/key").and_then(Value::as_str) == Some(meta_key)
        && matches!(matched.get("op").and_then(Value::as_str), None | Some("=="))
        && matched.get("right").and_then(Value::as_str) == Some(bridge)
        && is_drop_or_reject
}

fn statements_in_allowlist(stmts: &[Value], allowed: &[&str]) -> bool {
    stmts.iter().all(|stmt| {
        stmt.as_object()
            .is_some_and(|m| m.len() == 1 && m.keys().all(|k| allowed.contains(&k.as_str())))
    })
}

fn is_allowed_incus_infra_accept(kind: IncusChainKind, bridge: &str, stmts: &[Value]) -> bool {
    // Incus emits strictly 3 statements: [iifname/oifname == bridge, proto/port/icmp match, accept].
    if stmts.len() != 3 || stmts[2].get("accept").is_none() {
        return false;
    }
    let expected_if_key = match kind {
        IncusChainKind::AclIn => "iifname",
        IncusChainKind::AclOut => "oifname",
        _ => return false,
    };
    let Some(if_match) = stmts[0].get("match") else {
        return false;
    };
    if if_match.pointer("/left/meta/key").and_then(Value::as_str) != Some(expected_if_key)
        || !matches!(
            if_match.get("op").and_then(Value::as_str),
            None | Some("==")
        )
        || if_match.get("right").and_then(Value::as_str) != Some(bridge)
    {
        return false;
    }
    let Some(proto_match) = stmts[1].get("match") else {
        return false;
    };
    if !matches!(
        proto_match.get("op").and_then(Value::as_str),
        None | Some("==" | "in")
    ) {
        return false;
    }
    let proto = proto_match
        .pointer("/left/payload/protocol")
        .and_then(Value::as_str);
    let field = proto_match
        .pointer("/left/payload/field")
        .and_then(Value::as_str);
    let right = &proto_match["right"];
    match (kind, proto, field) {
        (IncusChainKind::AclIn, Some("tcp"), Some("dport")) => right.as_u64() == Some(53),
        (IncusChainKind::AclIn, Some("udp"), Some("dport")) => {
            matches!(right.as_u64(), Some(53 | 67 | 547))
        }
        (IncusChainKind::AclOut, Some("udp"), Some("sport")) => {
            matches!(right.as_u64(), Some(67 | 547))
        }
        (IncusChainKind::AclIn | IncusChainKind::AclOut, Some("icmp"), Some("type")) => {
            const ALLOWED_ICMP: &[&str] = &[
                "destination-unreachable",
                "time-exceeded",
                "parameter-problem",
            ];
            all_strings_in(right, ALLOWED_ICMP)
        }
        (IncusChainKind::AclIn, Some("icmpv6"), Some("type")) => {
            const ALLOWED_ICMPV6_IN: &[&str] = &[
                "destination-unreachable",
                "packet-too-big",
                "time-exceeded",
                "parameter-problem",
                "nd-router-solicit",
                "nd-neighbor-solicit",
                "nd-neighbor-advert",
                "mld2-listener-report",
            ];
            all_strings_in(right, ALLOWED_ICMPV6_IN)
        }
        (IncusChainKind::AclOut, Some("icmpv6"), Some("type")) => {
            const ALLOWED_ICMPV6_OUT: &[&str] = &[
                "destination-unreachable",
                "packet-too-big",
                "time-exceeded",
                "parameter-problem",
                "echo-request",
                "nd-router-advert",
                "nd-neighbor-solicit",
                "nd-neighbor-advert",
                "mld2-listener-report",
            ];
            all_strings_in(right, ALLOWED_ICMPV6_OUT)
        }
        _ => false,
    }
}

/// Allowed top-level statement keys in `inet incus` `acl.<bridge>` chains for
/// unrelated (non-sandbox) networks — allows Incus's `log` statement on logged
/// defaults while positively excluding `return`, `jump`, `goto`, `vmap`, etc.
const INCUS_UNRELATED_ACL_BODY_STMTS: &[&str] =
    &["match", "accept", "drop", "reject", "counter", "log"];

/// Allowed top-level statement keys in `inet incus` `acl.<wsn-*>` sandbox chains
/// (wssp never configures logged defaults on sandbox bridges).
const INCUS_SANDBOX_ACL_BODY_STMTS: &[&str] = &["match", "accept", "drop", "reject", "counter"];

/// Allowed top-level statement keys in `inet incus` `fwd.<bridge>` / `in.<bridge>`
/// chains (`mangle` is used by Incus for UDP checksum-0 on DHCP).
const INCUS_BASE_FILTER_STMTS: &[&str] = &[
    "match", "accept", "drop", "reject", "counter", "log", "mangle",
];

fn is_wildcard_ip_value(val: &Value) -> bool {
    if let Some(prefix) = val.get("prefix") {
        return prefix.get("len").and_then(Value::as_u64) == Some(0);
    }
    if let Some(range) = val.get("range").and_then(Value::as_array)
        && range.len() == 2
    {
        return matches!(
            (range[0].as_str(), range[1].as_str()),
            (Some("0.0.0.0"), Some("255.255.255.255"))
                | (Some("::"), Some("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"))
        );
    }
    if let Some(items) = val.get("set").and_then(Value::as_array) {
        return items.is_empty() || items.iter().any(is_wildcard_ip_value);
    }
    false
}

/// True when the rule includes at least one explicit non-wildcard `ip`/`ip6`
/// `saddr`/`daddr` equality/set predicate (every wssp sandbox ACL allow rule
/// binds an explicit destination or gateway/guest address, never bare
/// `iifname "<bridge>" accept` or `ip daddr 0.0.0.0/0 accept`).
fn has_explicit_ip_addr_match(stmts: &[Value]) -> bool {
    stmts.iter().any(|stmt| {
        let Some(matched) = stmt.get("match") else {
            return false;
        };
        if !matches!(
            matched.get("op").and_then(Value::as_str),
            None | Some("==" | "in")
        ) {
            return false;
        }
        let proto = matched
            .pointer("/left/payload/protocol")
            .and_then(Value::as_str);
        let field = matched
            .pointer("/left/payload/field")
            .and_then(Value::as_str);
        if !matches!(proto, Some("ip" | "ip6")) || !matches!(field, Some("saddr" | "daddr")) {
            return false;
        }
        let right = &matched["right"];
        !right.is_null() && !is_wildcard_ip_value(right)
    })
}

/// Validate one rule in an audited `inet incus` chain against foreign
/// injections (NetBird `wt0` accepts, ACL-skipping `return`/`vmap`/jumps,
/// bare bridge-wide `accept` in sandbox `acl.<wsn-*>`, non-infrastructure
/// `accept` in ACL base chains, or unscoped rules in `acl.<bridge>`).
fn incus_chain_rule_is_valid(kind: IncusChainKind, bridge: &str, expr: &Value) -> bool {
    let Some(stmts) = expr.as_array() else {
        return false;
    };
    let acl_target = format!("acl.{bridge}");
    match kind {
        IncusChainKind::AclBody => {
            if is_sandbox_bridge(bridge) {
                if !statements_in_allowlist(stmts, INCUS_SANDBOX_ACL_BODY_STMTS) {
                    return false;
                }
                if is_incus_ct_established_accept(stmts) {
                    return true;
                }
                if !incus_rule_scoped_to_bridge(stmts, bridge) {
                    return false;
                }
                let has_accept = stmts.iter().any(|stmt| stmt.get("accept").is_some());
                !has_accept || has_explicit_ip_addr_match(stmts)
            } else {
                if !statements_in_allowlist(stmts, INCUS_UNRELATED_ACL_BODY_STMTS) {
                    return false;
                }
                is_incus_ct_established_accept(stmts) || incus_rule_scoped_to_bridge(stmts, bridge)
            }
        }
        IncusChainKind::AclFwd => {
            is_exact_acl_jump(stmts, "iifname", bridge, &acl_target)
                || is_exact_acl_jump(stmts, "oifname", bridge, &acl_target)
        }
        IncusChainKind::AclIn => {
            is_exact_acl_jump(stmts, "iifname", bridge, &acl_target)
                || is_allowed_incus_infra_accept(kind, bridge, stmts)
        }
        IncusChainKind::AclOut => {
            is_exact_acl_jump(stmts, "oifname", bridge, &acl_target)
                || is_allowed_incus_infra_accept(kind, bridge, stmts)
        }
        IncusChainKind::Fwd | IncusChainKind::In => {
            if !statements_in_allowlist(stmts, INCUS_BASE_FILTER_STMTS) {
                return false;
            }
            incus_rule_scoped_to_bridge(stmts, bridge)
        }
    }
}

fn incus_chain_header_valid(kind: IncusChainKind, chain: &Value) -> bool {
    if has_nonempty_flags(chain) {
        return false;
    }
    let hook = chain.get("hook").and_then(Value::as_str);
    let expected_hook = match kind {
        IncusChainKind::AclFwd | IncusChainKind::Fwd => Some("forward"),
        IncusChainKind::AclIn | IncusChainKind::In => Some("input"),
        IncusChainKind::AclOut => Some("output"),
        IncusChainKind::AclBody => None,
    };
    if hook != expected_hook {
        return false;
    }
    if expected_hook.is_some() {
        chain.get("type").and_then(Value::as_str) == Some("filter")
            && chain.get("policy").and_then(Value::as_str) == Some("accept")
    } else {
        true
    }
}

fn str_field<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("listing entry lacks string `{key}`"))
}

/// Run every §2.0.1 check. Errors mean the listings are malformed (the
/// caller quarantines with `classification_failed`).
pub fn check(inputs: &PathInputs<'_>) -> Result<PathReport, String> {
    let links = inputs
        .links
        .as_array()
        .ok_or("link listing is not an array")?;
    let addresses = inputs
        .addresses
        .as_array()
        .ok_or("address listing is not an array")?;
    let qdiscs = inputs
        .qdiscs
        .as_array()
        .ok_or("qdisc listing is not an array")?;
    let items = inputs.ruleset["nftables"]
        .as_array()
        .ok_or("ruleset listing has no `nftables` array")?;

    // Interfaces: sandbox bridges, their ports, ifindexes, uplinks.
    let mut kinds = BTreeMap::new();
    let mut ifindexes: BTreeMap<String, u32> = BTreeMap::new();
    let mut ports: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut xdp = BTreeSet::new();
    let mut retiring = BTreeSet::new();
    for link in links {
        let name = str_field(link, "ifname")?.to_string();
        if let Some(idx) = link
            .get("ifindex")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| v > 0)
        {
            ifindexes.insert(name.clone(), idx);
        }
        if let Some(master) = link.get("master").and_then(Value::as_str)
            && is_sandbox_bridge(master)
        {
            ports
                .entry(master.to_string())
                .or_default()
                .push(name.clone());
        }
        if link.get("ifalias").and_then(Value::as_str) == Some(RETIRING_BRIDGE_ALIAS) {
            retiring.insert(name.clone());
        }
        if link.get("xdp").is_some() {
            xdp.insert(name.clone());
        }
        let kind = link
            .pointer("/linkinfo/info_kind")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        kinds.insert(name, kind);
    }
    let bridges: Vec<&String> = kinds.keys().filter(|n| is_sandbox_bridge(n)).collect();
    let mut sensitive: BTreeSet<String> = bridges.iter().map(|n| (*n).clone()).collect();
    sensitive.extend(ports.values().flatten().cloned());
    sensitive.extend(inputs.uplinks.iter().cloned());

    // A canonical `wsn-*` bridge with no enslaved port cannot forward guest
    // traffic (and any newly enslaved tap is dropped at L2 by `bridge
    // wssp_guard` until its ifindex is admitted). Incomplete Incus ACL
    // plumbing on such a bridge during `incus network create`, `PATCH
    // raw.dnsmasq` (which runs `NetworkClear` + `NetworkSetup` +
    // `FirewallApplyACLRules`), or `network delete` excludes only that bridge
    // fail-closed instead of quarantining unrelated live sandboxes.

    let mut findings = BTreeSet::new();
    for name in &xdp {
        if sensitive.contains(name) {
            findings.insert(format!("xdp:{name}"));
        }
    }
    for qdisc in qdiscs {
        let kind = str_field(qdisc, "kind")?;
        let dev = str_field(qdisc, "dev")?.to_string();
        if matches!(kind, "ingress" | "clsact") && sensitive.contains(&dev) {
            findings.insert(format!("tc_{kind}:{dev}"));
        }
    }

    // Collect `inet incus` filter/ACL chains (`input`/`forward`/`output` base
    // chains and `acl.<bridge>` target chains) so rules and headers can be
    // audited for foreign injections (NetBird `wt0` accepts, unqualified ACL
    // accepts, or dormant table/chain flags).
    let mut incus_audited_chains: BTreeMap<String, Option<(IncusChainKind, String)>> =
        BTreeMap::new();
    let mut incus_dispatch_seen: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    let mut incus_acl_drops_seen: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    let mut foreign_incus_chains = BTreeSet::new();
    let mut off_path_incus_chains = BTreeSet::new();
    let mut detached_incus_chains = BTreeSet::new();
    let mut incomplete_incus_chains = BTreeSet::new();
    for item in items {
        if let Some(table_obj) = item.get("table")
            && table_obj.get("family").and_then(Value::as_str) == Some("inet")
            && table_obj.get("name").and_then(Value::as_str) == Some("incus")
            && has_nonempty_flags(table_obj)
        {
            foreign_incus_chains.insert("inet/incus".to_string());
        }
        if let Some(chain) = item.get("chain")
            && chain.get("family").and_then(Value::as_str) == Some("inet")
            && chain.get("table").and_then(Value::as_str) == Some("incus")
            && let Some(name) = chain.get("name").and_then(Value::as_str)
        {
            let hook = chain.get("hook").and_then(Value::as_str);
            let parsed = incus_chain_kind(name).map(|(k, b)| (k, b.to_string()));
            if let Some((kind, _)) = &parsed {
                // Select recognized Incus filter/ACL chains by name regardless
                // of their current hook, then require exact hook + header.
                if !incus_chain_header_valid(*kind, chain) {
                    foreign_incus_chains.insert(format!("inet/incus/{name}"));
                }
                incus_audited_chains.insert(name.to_string(), parsed);
            } else if matches!(hook, Some("input" | "forward")) {
                if chain.get("type").and_then(Value::as_str) != Some("filter")
                    || has_nonempty_flags(chain)
                {
                    foreign_incus_chains.insert(format!("inet/incus/{name}"));
                }
                incus_audited_chains.insert(name.to_string(), None);
            }
        }
    }

    for item in items {
        let Some((kind, body)) = item.as_object().and_then(|m| m.iter().next()) else {
            return Err("ruleset item is not an object".into());
        };
        let family = body.get("family").and_then(Value::as_str).unwrap_or("");
        let table = body.get("table").and_then(Value::as_str).unwrap_or("");
        match kind.as_str() {
            "flowtable" => {
                let name = body.get("name").and_then(Value::as_str).unwrap_or("?");
                findings.insert(format!("flowtable:{family}/{table}/{name}"));
            }
            "table" => {
                let name = body.get("name").and_then(Value::as_str).unwrap_or("?");
                if family == "bridge" && name != "incus" && name != TABLE {
                    findings.insert(format!("bridge_table:{name}"));
                }
            }
            "chain" => {
                let Some(hook) = body.get("hook").and_then(Value::as_str) else {
                    continue;
                };
                let name = body.get("name").and_then(Value::as_str).unwrap_or("?");
                let ours_inet = family == "inet" && table == TABLE;
                let ours_netdev = family == "netdev" && table == TABLE;
                if matches!(family, "ip" | "inet")
                    && !ours_inet
                    && let Some(limit) = guard_priority(hook)
                {
                    let prio = body
                        .get("prio")
                        .and_then(Value::as_i64)
                        .ok_or_else(|| format!("base chain `{table}/{name}` has no priority"))?;
                    if prio <= i64::from(limit) {
                        findings.insert(format!("early_chain:{family}/{table}/{name}@{prio}"));
                    }
                }
                if family == "bridge" && table == "incus" {
                    let valid_bridge_chain = body.get("type").and_then(Value::as_str)
                        == Some("filter")
                        && matches!(hook, "input" | "forward" | "output")
                        && body.get("policy").and_then(Value::as_str) == Some("accept")
                        && body.get("flags").is_none_or(Value::is_null);
                    if !valid_bridge_chain {
                        findings.insert(format!("bridge_chain:{table}/{name}/{hook}"));
                    }
                }
                // Every non-guard `netdev` chain or `inet` ingress chain is a
                // finding regardless of bound device (an "off-path" ingress
                // chain can `fwd to` directly into a sandbox tap).
                let foreign_device_hook = (family == "netdev" && !ours_netdev)
                    || (family == "inet" && hook == "ingress" && !ours_inet);
                if foreign_device_hook {
                    findings.insert(format!("{family}_chain:{table}/{name}/{hook}"));
                }
            }
            "rule" => {
                let chain = body.get("chain").and_then(Value::as_str).unwrap_or("?");
                if has_flow_statement(&body["expr"]) {
                    findings.insert(format!("flow_offload:{family}/{table}/{chain}"));
                }
                if family == "bridge"
                    && table == "incus"
                    && !bridge_rule_is_safe_off_path(&body["expr"], &sensitive)
                {
                    findings.insert(format!("bridge_chain:{table}/{chain}"));
                }
                if family == "inet"
                    && table == "incus"
                    && let Some(maybe_kind) = incus_audited_chains.get(chain)
                {
                    let ok = match maybe_kind {
                        Some((kind, bridge)) => {
                            let valid = incus_chain_rule_is_valid(*kind, bridge, &body["expr"]);
                            if valid && let Some(stmts) = body["expr"].as_array() {
                                let acl_target = format!("acl.{bridge}");
                                let seen =
                                    incus_dispatch_seen.entry(chain.to_string()).or_default();
                                if is_exact_acl_jump(stmts, "iifname", bridge, &acl_target) {
                                    seen.0 = true;
                                }
                                if is_exact_acl_jump(stmts, "oifname", bridge, &acl_target) {
                                    seen.1 = true;
                                }
                                if *kind == IncusChainKind::AclBody {
                                    let drops =
                                        incus_acl_drops_seen.entry(chain.to_string()).or_default();
                                    if is_exact_acl_terminal_drop(stmts, "iifname", bridge) {
                                        drops.0 = true;
                                    }
                                    if is_exact_acl_terminal_drop(stmts, "oifname", bridge) {
                                        drops.1 = true;
                                    }
                                }
                            }
                            if valid {
                                true
                            } else if matches!(kind, IncusChainKind::Fwd | IncusChainKind::In)
                                && !is_sandbox_bridge(bridge)
                                && body["expr"]
                                    .as_array()
                                    .is_some_and(|stmts| off_path_incus_rule(stmts, &sensitive))
                            {
                                off_path_incus_chains.insert(format!("inet/incus/{chain}"));
                                true
                            } else {
                                false
                            }
                        }
                        None => false,
                    };
                    if !ok {
                        foreign_incus_chains.insert(format!("inet/incus/{chain}"));
                    }
                }
            }
            _ => {}
        }
    }

    // Verify required ACL dispatch coverage: flushed or missing dispatch chains/jumps
    // (or missing terminal drops in `acl.<wsn-*>`) must fail closed. On a portless
    // canonical sandbox bridge this excludes only that bridge (`missing_incus_acl`)
    // so create/update/teardown races never quarantine unrelated live sandboxes;
    // on a bridge with an attached port the incompleteness is reported as
    // `rebuilding_incus_chains` (transient-shaped: every present chain, header and
    // rule positively validated) so the guard re-checks with a fresh snapshot and
    // only quarantines after bounded retries, while the affected bridge stays
    // excluded fail-closed the whole time. Any invalid (non-Incus-shaped) rule is
    // already in `foreign_incus_chains` from the per-rule audit above and never
    // takes this path. Non-canonical/unrelated bridges still quarantine immediately.
    let mut rebuilding_incus_chains = BTreeSet::new();
    let mut incomplete = |chain: &str, bridge: &str| {
        let chain = format!("inet/incus/{chain}");
        incomplete_incus_chains.insert(chain.clone());
        if is_canonical_sandbox_bridge(bridge) {
            detached_incus_chains.insert(chain);
        } else {
            foreign_incus_chains.insert(chain);
        }
    };
    for (chain, maybe_kind) in &incus_audited_chains {
        let Some((kind, bridge)) = maybe_kind else {
            continue;
        };
        let (has_in, has_out) = incus_dispatch_seen.get(chain).copied().unwrap_or_default();
        match kind {
            IncusChainKind::AclFwd => {
                if !(has_in && has_out) {
                    incomplete(chain, bridge);
                }
            }
            IncusChainKind::AclIn => {
                if !has_in {
                    incomplete(chain, bridge);
                }
            }
            IncusChainKind::AclOut => {
                if !has_out {
                    incomplete(chain, bridge);
                }
            }
            IncusChainKind::AclBody => {
                if is_sandbox_bridge(bridge) {
                    let (drop_in, drop_out) =
                        incus_acl_drops_seen.get(chain).copied().unwrap_or_default();
                    if !(drop_in && drop_out) {
                        incomplete(chain, bridge);
                    }
                }
                for req in [
                    format!("aclfwd.{bridge}"),
                    format!("aclin.{bridge}"),
                    format!("aclout.{bridge}"),
                ] {
                    if !incus_audited_chains.contains_key(&req) {
                        incomplete(&req, bridge);
                    }
                }
            }
            IncusChainKind::Fwd | IncusChainKind::In => {}
        }
    }

    // Transient-shaped incompleteness on canonical sandbox bridges whose ACL
    // group is being rebuilt: every chain, header and rule that IS present
    // passed the positive audit above (any invalid rule is already in
    // `foreign_incus_chains`), so the only problem is a missing chain, jump or
    // terminal drop. These bridges are excluded fail-closed (below); the
    // report field lets the guard re-check with a fresh snapshot before
    // quarantining the host. A chain that is ALSO foreign (an invalid rule in
    // an otherwise incomplete chain) stays out: the foreign finding decides.
    for chain in &detached_incus_chains {
        if !foreign_incus_chains.contains(chain) {
            rebuilding_incus_chains.insert(chain.clone());
        }
    }
    // Portless-detached history: a canonical bridge with NO enslaved port
    // forwards nothing at L2, and a tap enslaved later is drop-all until
    // admitted, so its ACL incompleteness is the OLD detached tolerance —
    // still reported in `detached_incus_chains` and excluded fail-closed via
    // `missing_incus_acl` indefinitely, never tracked or escalated as a
    // rebuild. Only bridges WITH an attached tap take the rebuilding path
    // above; their taps appear in `ports`. (Exclusion itself still applies
    // to every bridge via `has_complete_incus_acl`.)
    rebuilding_incus_chains.retain(|chain| {
        let bridge = chain.rsplit('.').next().unwrap_or_default();
        ports.get(bridge).is_some_and(|p| !p.is_empty())
    });

    // A sandbox bridge may be admitted only when its complete `inet incus` ACL
    // chain group (`acl`, `aclfwd`, `aclin`, `aclout`) is present and passed
    // rule/drop/dispatch auditing. Deleting an entire bridge's ACL group
    // excludes that bridge fail-closed without quarantining unrelated bridges
    // during benign `incus network create`/`delete` races.
    let incus_table_dormant = foreign_incus_chains.contains("inet/incus");
    let has_complete_incus_acl = |bridge: &str| -> bool {
        if incus_table_dormant
            || ["acl", "aclfwd", "aclin", "aclout", "fwd", "in"]
                .iter()
                .any(|prefix| {
                    let chain = format!("inet/incus/{prefix}.{bridge}");
                    incomplete_incus_chains.contains(&chain)
                        || foreign_incus_chains.contains(&chain)
                })
        {
            return false;
        }
        ["acl", "aclfwd", "aclin", "aclout"].iter().all(|prefix| {
            incus_audited_chains
                .get(&format!("{prefix}.{bridge}"))
                .is_some_and(Option::is_some)
        })
    };

    // Per-bridge single-address /24 .1 invariant (m14).
    let v4 = ipv4_by_interface(addresses)?;
    let mut report = PathReport {
        findings: findings.into_iter().collect(),
        sandbox_subnets: subnets_of(&v4),
        host_firewall: host_firewall_blocks(items),
        foreign_incus_chains: foreign_incus_chains.iter().cloned().collect(),
        off_path_incus_chains: off_path_incus_chains.into_iter().collect(),
        detached_incus_chains: detached_incus_chains.into_iter().collect(),
        rebuilding_incus_chains: rebuilding_incus_chains.into_iter().collect(),
        ..PathReport::default()
    };
    for bridge in bridges {
        let addrs = v4.get(bridge).map(Vec::as_slice).unwrap_or(&[]);
        let bridge_ports = ports.get(bridge).map(Vec::as_slice).unwrap_or(&[]);
        let foreign_port = bridge_ports.iter().find(|port| {
            !port.starts_with("tap")
                || !valid_ifname(port)
                || kinds.get(*port).map(String::as_str) != Some("tun")
        });
        let missing_ifindex = bridge_ports
            .first()
            .is_some_and(|port| !ifindexes.contains_key(port));
        let reason = if !valid_ifname(bridge) || !is_canonical_sandbox_bridge(bridge) {
            Some("unsupported_name".to_string())
        } else if kinds.get(bridge).map(String::as_str) != Some("bridge") {
            Some("not_a_bridge".to_string())
        } else if addrs.is_empty() {
            Some("no_ipv4_address".to_string())
        } else if addrs.len() > 1 {
            Some("multiple_ipv4_addresses".to_string())
        } else if addrs[0].1 != 24 {
            Some("prefix_not_24".to_string())
        } else if addrs[0].0.octets()[3] != 1 {
            Some("gateway_not_dot1".to_string())
        } else if let Some(port) = foreign_port {
            Some(format!("foreign_port:{port}"))
        } else if bridge_ports.len() > 1 {
            Some("multiple_ports".to_string())
        } else if missing_ifindex {
            Some("missing_port_ifindex".to_string())
        } else if retiring.contains(bridge) {
            Some("bridge_retiring".to_string())
        } else if !has_complete_incus_acl(bridge) {
            Some("missing_incus_acl".to_string())
        } else {
            None
        };
        match reason {
            Some(reason) => {
                report.excluded.push(ExcludedBridge {
                    bridge: bridge.clone(),
                    reason,
                });
                if valid_ifname(bridge) {
                    for port in bridge_ports {
                        if valid_ifname(port) {
                            report.anti_spoof.push(AntiSpoofPort {
                                port: port.clone(),
                                ifindex: ifindexes.get(port).copied().unwrap_or(0),
                                bridge: bridge.clone(),
                                allow: None,
                            });
                        }
                    }
                }
            }
            None => {
                let gateway = addrs[0].0;
                report.bridges.push(GatewayPair {
                    bridge: bridge.clone(),
                    gateway,
                });
                if let Some(port) = bridge_ports.first() {
                    let mac = sandbox_bridge_mac(bridge).ok_or_else(|| {
                        format!("canonical bridge `{bridge}` has no deterministic MAC")
                    })?;
                    let ifindex = *ifindexes
                        .get(port)
                        .ok_or_else(|| format!("port `{port}` has no ifindex"))?;
                    report.anti_spoof.push(AntiSpoofPort {
                        port: port.clone(),
                        ifindex,
                        bridge: bridge.clone(),
                        allow: Some(AntiSpoofAllow {
                            mac,
                            guest_ip: sandbox_guest_ipv4(gateway),
                            gateway,
                        }),
                    });
                }
            }
        }
    }
    report.anti_spoof.sort();
    Ok(report)
}

/// Expression keys that do not make a rule conditional.
const UNCONDITIONAL_KEYS: &[&str] = &["counter", "log", "drop", "reject"];

/// An `iifname` match on a `wsn…` name or pattern (`wsn*`, `wsn-*`, a set
/// containing one): the host firewall admits sandbox bridge traffic.
fn matches_sandbox_iifname(expr: &Value) -> bool {
    let Some(matched) = expr.get("match") else {
        return false;
    };
    if matched.pointer("/left/meta/key").and_then(Value::as_str) != Some("iifname")
        || !matches!(
            matched.get("op").and_then(Value::as_str),
            None | Some("==" | "in")
        )
    {
        return false;
    }
    let names: Vec<&str> = match &matched["right"] {
        Value::String(name) => vec![name.as_str()],
        Value::Object(map) => map
            .get("set")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect(),
        _ => Vec::new(),
    };
    names.iter().any(|name| name.starts_with("wsn"))
}

/// Host firewall chains that drop sandbox traffic: an `ip`/`inet` base
/// chain on `input` or `forward`, outside Incus's own table and the
/// guard's, that drops by default (policy `drop`, or a final unconditional
/// `drop`/`reject` rule as firewalld uses) while no rule in its table admits
/// `wsn-*` traffic (an `iifname "wsn*"` match whose verdict is `accept`,
/// `jump` or `goto`, which is what `ufw allow in on wsn+`, `ufw route allow
/// in on wsn+`, a firewalld trusted zone or a `DOCKER-USER` accept add).
///
/// An accept in another table never helps: every base chain on a hook sees
/// the packet and any drop is final. Legacy (non-nft) iptables rules are
/// invisible here; readiness still refuses a guest without a network.
pub fn host_firewall_blocks(items: &[Value]) -> Vec<String> {
    let mut chains: Vec<(String, String, String)> = Vec::new();
    let mut policy_drop: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut last_rule: BTreeMap<(String, String, String), Value> = BTreeMap::new();
    let mut admitted: BTreeSet<(String, String)> = BTreeSet::new();
    for item in items {
        let Some((kind, body)) = item.as_object().and_then(|m| m.iter().next()) else {
            continue;
        };
        let family = body.get("family").and_then(Value::as_str).unwrap_or("");
        let table = body.get("table").and_then(Value::as_str).unwrap_or("");
        if !matches!(family, "ip" | "inet")
            || (family == "inet" && matches!(table, "incus" | TABLE))
        {
            continue;
        }
        match kind.as_str() {
            "chain" => {
                let hook = body.get("hook").and_then(Value::as_str);
                if !matches!(hook, Some("input" | "forward"))
                    || body.get("type").and_then(Value::as_str) != Some("filter")
                {
                    continue;
                }
                let name = body.get("name").and_then(Value::as_str).unwrap_or("?");
                let key = (family.to_string(), table.to_string(), name.to_string());
                if body.get("policy").and_then(Value::as_str) == Some("drop") {
                    policy_drop.insert(key.clone());
                }
                chains.push(key);
            }
            "rule" => {
                let chain = body.get("chain").and_then(Value::as_str).unwrap_or("");
                let expr = body.get("expr").and_then(Value::as_array);
                let exprs = expr.map(Vec::as_slice).unwrap_or(&[]);
                let verdict = exprs.iter().any(|e| {
                    e.get("accept").is_some() || e.get("jump").is_some() || e.get("goto").is_some()
                });
                if verdict && exprs.iter().any(matches_sandbox_iifname) {
                    admitted.insert((family.to_string(), table.to_string()));
                }
                last_rule.insert(
                    (family.to_string(), table.to_string(), chain.to_string()),
                    body.get("expr").cloned().unwrap_or(Value::Null),
                );
            }
            _ => {}
        }
    }
    let mut blocking = BTreeSet::new();
    for key in chains {
        if admitted.contains(&(key.0.clone(), key.1.clone())) {
            continue;
        }
        let final_drop = last_rule
            .get(&key)
            .and_then(Value::as_array)
            .is_some_and(|exprs| {
                !exprs.is_empty()
                    && exprs
                        .iter()
                        .any(|e| e.get("drop").is_some() || e.get("reject").is_some())
                    && exprs.iter().all(|e| {
                        e.as_object().is_some_and(|m| {
                            m.keys().all(|k| UNCONDITIONAL_KEYS.contains(&k.as_str()))
                        })
                    })
            });
        if policy_drop.contains(&key) || final_drop {
            blocking.insert(format!("{}/{}/{}", key.0, key.1, key.2));
        }
    }
    blocking.into_iter().collect()
}

type Ipv4ByInterface = BTreeMap<String, Vec<(Ipv4Addr, u8)>>;

fn ipv4_by_interface(addresses: &[Value]) -> Result<Ipv4ByInterface, String> {
    let mut v4: Ipv4ByInterface = BTreeMap::new();
    for entry in addresses {
        let name = str_field(entry, "ifname")?.to_string();
        for info in entry
            .get("addr_info")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if info.get("family").and_then(Value::as_str) != Some("inet") {
                continue;
            }
            let local: Ipv4Addr = str_field(info, "local")?
                .parse()
                .map_err(|_| format!("bad IPv4 address on `{name}`"))?;
            let prefix = info
                .get("prefixlen")
                .and_then(Value::as_u64)
                .and_then(|p| u8::try_from(p).ok())
                .filter(|p| *p <= 32)
                .ok_or_else(|| format!("bad prefix on `{name}`"))?;
            v4.entry(name.clone()).or_default().push((local, prefix));
        }
    }
    Ok(v4)
}

fn subnets_of(v4: &Ipv4ByInterface) -> Vec<Ipv4Net> {
    super::net::normalize(
        v4.iter()
            .filter(|(name, _)| is_sandbox_bridge(name))
            .flat_map(|(_, addrs)| addrs.iter())
            .filter_map(|(ip, prefix)| Ipv4Net::containing(*ip, *prefix)),
    )
}

/// Every IPv4 network on any `wsn-*` interface (`ip -j -4 addr show`): the
/// conntrack cleanup scope. Independent of the rest of the classification,
/// so a quarantine whose snapshot failed can still clean up.
pub fn sandbox_subnets(addresses: &Value) -> Result<Vec<Ipv4Net>, String> {
    let addresses = addresses
        .as_array()
        .ok_or("address listing is not an array")?;
    Ok(subnets_of(&ipv4_by_interface(addresses)?))
}

/// One sandbox link the quarantine fence takes down: a `wsn-*` interface or
/// a port whose master is one. `ifindex` pins the identity, so a restore
/// never brings up a different link that reused the name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxLink {
    pub name: String,
    pub ifindex: u64,
    /// A `wsn-*` interface itself (restored before its ports).
    pub bridge: bool,
    /// Administratively up (`UP` in `flags`).
    pub up: bool,
}

/// The fence targets in `ip -j -d link show`: every `wsn-*` interface and
/// every port enslaved to one. Ports are listed before bridges.
pub fn sandbox_links(links: &Value) -> Result<Vec<SandboxLink>, String> {
    let links = links.as_array().ok_or("link listing is not an array")?;
    let mut out = Vec::new();
    for link in links {
        let name = str_field(link, "ifname")?;
        let bridge = is_sandbox_bridge(name);
        let port = link
            .get("master")
            .and_then(Value::as_str)
            .is_some_and(is_sandbox_bridge);
        if !bridge && !port {
            continue;
        }
        if !valid_ifname(name) {
            return Err(format!("unsupported sandbox link name `{name}`"));
        }
        let ifindex = link
            .get("ifindex")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("link `{name}` has no ifindex"))?;
        let flags = link
            .get("flags")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("link `{name}` has no flags"))?;
        out.push(SandboxLink {
            name: name.to_string(),
            ifindex,
            bridge,
            up: flags.iter().any(|f| f.as_str() == Some("UP")),
        });
    }
    out.sort_by(|a, b| (a.bridge, &a.name).cmp(&(b.bridge, &b.name)));
    Ok(out)
}

#[cfg(test)]
#[path = "tests/path.rs"]
mod tests;
