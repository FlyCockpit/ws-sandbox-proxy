//! The guard's quarantine state machine against a fake host.
//! No root, no nft, no links touched.

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use super::*;

#[derive(Debug, Clone)]
struct Link {
    name: &'static str,
    ifindex: u64,
    master: Option<&'static str>,
    kind: &'static str,
    up: bool,
}

#[derive(Debug, Default)]
struct Host {
    /// The installed `inet wssp_guard` table.
    table: Option<GuardInputs>,
    /// The installed `netdev wssp_guard` anti-spoof ports.
    netdev: Option<Vec<AntiSpoofPort>>,
    /// The installed `bridge wssp_guard` admitted port names (ports with `allow.is_some()`).
    bridge_gate: Option<Vec<String>>,
    /// Simulated foreign rules injected into `inet wssp_guard` (e.g. NetBird).
    foreign_rules: Vec<String>,
    /// Count of full `delete table` + recreate calls on `inet` (emits `NEW_TABLE`/`NEW_CHAIN`).
    full_applies: usize,
    /// Count of in-place set refreshes on `inet` (no `NEW_TABLE`/`NEW_CHAIN`).
    set_refreshes: usize,
    /// Count of in-place chain+set repairs on `inet` (no `NEW_TABLE`/`NEW_CHAIN`).
    in_place_repairs: usize,
    /// Count of full `table netdev` recreates vs in-place chain updates.
    netdev_full_applies: usize,
    netdev_in_place_applies: usize,
    /// Count of full `table bridge` recreates vs in-place set refreshes.
    bridge_full_applies: usize,
    bridge_set_refreshes: usize,
    /// Optional one-shot simulated tap disappearance: removes the named link
    /// and fails the next `apply_netdev` with ENOENT.
    vanish_tap_on_netdev_apply: Option<&'static str>,
    /// Optional one-shot simulated tap disappearance right before
    /// `readback_bridge_gate`: removes the named link and returns a stale-ifindex
    /// readback mismatch (no ENOENT string).
    vanish_tap_on_bridge_readback: Option<&'static str>,
    /// All inet inputs ever applied (full, set refresh, or in-place repair).
    applies: Vec<GuardInputs>,
    links: Vec<Link>,
    uplink_clsact: bool,
    snapshot_fails: bool,
    conntrack_missing: bool,
    conntrack_delete_fails: bool,
    deletes: usize,
    /// Conntrack entries from the sandbox subnets.
    entries: usize,
    /// The delete exits 1 on an operational error (indistinguishable from
    /// "nothing matched"): reported as success, nothing removed.
    delete_silently_fails: bool,
    /// The filtered readback (`conntrack -L`) itself fails.
    readback_fails: bool,
    /// Per delete: whether any sandbox link was still up when it ran.
    sandbox_up_at_delete: Vec<bool>,
    /// Subnets passed to each `conntrack_delete` call.
    deleted_subnets: Vec<Vec<Ipv4Net>>,
    /// When true, `addresses()` omits all `wsn-*` bridge addresses (simulating
    /// a sandbox bridge disappearing before retry/restart).
    hide_sandbox_addresses: bool,
    /// Links that ignore `ip link set … down` (fence readback must catch it).
    stuck_up: Vec<&'static str>,
    /// Extra `nft -j list ruleset` items (a host firewall).
    ruleset: Vec<Value>,
    incomplete_acl: Option<&'static str>,
    /// Omit all default `inet incus` ACL chains/rules for this bridge so
    /// `ruleset` has full control over its ACL state.
    omit_base_acl: Option<&'static str>,
    retiring: std::collections::BTreeSet<String>,
    /// Bridges with the guard's holding kernel mark (an announced rebuild).
    holding: std::collections::BTreeSet<String>,
}

#[derive(Clone, Default)]
struct FakeOps(Arc<Mutex<Host>>);

impl FakeOps {
    fn host(&self) -> std::sync::MutexGuard<'_, Host> {
        self.0.lock().unwrap()
    }

    fn link_up(&self, name: &str) -> bool {
        self.host()
            .links
            .iter()
            .find(|l| l.name == name)
            .unwrap()
            .up
    }

    fn set_up(&self, name: &str, up: bool) {
        let mut host = self.host();
        host.links.iter_mut().find(|l| l.name == name).unwrap().up = up;
    }

    fn live(&self) -> Vec<String> {
        self.host()
            .table
            .as_ref()
            .map(|t| t.live_bridges.clone())
            .unwrap_or_default()
    }

    fn link_listing(host: &Host) -> Value {
        Value::Array(
            host.links
                .iter()
                .map(|l| {
                    let mut entry = json!({
                        "ifindex": l.ifindex,
                        "ifname": l.name,
                        "flags": if l.up { json!(["BROADCAST", "UP"]) } else { json!(["BROADCAST"]) },
                        "linkinfo": {"info_kind": l.kind},
                    });
                    if host.retiring.contains(l.name) {
                        entry["ifalias"] = RETIRING_BRIDGE_ALIAS.into();
                    }
                    if host.holding.contains(l.name) {
                        entry["ifalias"] = HOLDING_BRIDGE_ALIAS.into();
                    }
                    if let Some(master) = l.master {
                        entry["master"] = json!(master);
                    }
                    entry
                })
                .collect(),
        )
    }
}

fn base_incus_acl_items() -> Vec<Value> {
    let mut items = vec![json!({"table":{"family":"inet","name":"incus"}})];
    for bridge in LIVE {
        let acl = format!("acl.{bridge}");
        items.extend([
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
        ]);
    }
    items
}

fn addresses() -> Value {
    json!([
        {"ifname":"eth0","addr_info":[{"family":"inet","local":"192.0.2.10","prefixlen":24}]},
        {"ifname":"wsn-000000000a","addr_info":[{"family":"inet","local":"10.250.1.1","prefixlen":24}]},
        {"ifname":"wsn-000000000b","addr_info":[{"family":"inet","local":"10.250.2.1","prefixlen":24}]},
        {"ifname":"wsn-000000000c","addr_info":[{"family":"inet","local":"10.250.3.1","prefixlen":24}]}
    ])
}

impl Ops for FakeOps {
    fn snapshot(&self) -> Result<Snapshot> {
        let host = self.host();
        if host.snapshot_fails {
            bail!("`ip -j route` printed malformed JSON");
        }
        let mut ruleset_items = base_incus_acl_items();
        if let Some(bridge) = host.omit_base_acl {
            ruleset_items.retain(|entry| {
                let chain = entry
                    .pointer("/chain/name")
                    .or_else(|| entry.pointer("/rule/chain"))
                    .and_then(Value::as_str);
                !chain.is_some_and(|name| name.ends_with(&format!(".{bridge}")))
            });
        }
        if let Some(bridge) = host.incomplete_acl {
            ruleset_items.retain(|entry| {
                !entry
                    .pointer("/rule/chain")
                    .and_then(Value::as_str)
                    .is_some_and(|chain| chain.ends_with(bridge) && chain.starts_with("aclfwd."))
            });
        }
        if let Some(table) = &host.table {
            ruleset_items.push(json!({"set":{
                "family":"inet","table":"wssp_guard","name":"live_bridges",
                "elem": table.live_bridges
            }}));
        }
        ruleset_items.extend(host.ruleset.clone());
        Ok(Snapshot {
            routes: json!([
                {"dst":"default","gateway":"192.0.2.1","dev":"eth0","flags":[]},
                {"dst":"192.0.2.0/24","dev":"eth0","flags":[]},
                {"dst":"10.250.1.0/24","dev":"wsn-000000000a","flags":[]},
                {"dst":"10.250.2.0/24","dev":"wsn-000000000b","flags":[]},
                {"dst":"203.0.114.0/24","dev":"eth0","flags":[]},
                {"type":"local","dst":"45.33.0.7","dev":"eth0","table":"local","flags":[]}
            ]),
            links: Self::link_listing(&host),
            addresses: if host.hide_sandbox_addresses {
                json!([{"ifname":"eth0","addr_info":[{"family":"inet","local":"192.0.2.10","prefixlen":24}]}])
            } else {
                addresses()
            },
            ruleset: json!({"nftables": ruleset_items}),
            qdiscs: if host.uplink_clsact {
                json!([{"kind":"clsact","handle":"ffff:","dev":"eth0","parent":"ffff:fff1"}])
            } else {
                json!([])
            },
        })
    }

    fn apply(&self, inputs: &GuardInputs, _live_timeout_secs: u64) -> Result<()> {
        let mut host = self.host();
        host.table = Some(inputs.clone());
        host.foreign_rules.clear();
        host.full_applies += 1;
        host.applies.push(inputs.clone());
        Ok(())
    }

    fn apply_sets(&self, inputs: &GuardInputs, _live_timeout_secs: u64) -> Result<()> {
        let mut host = self.host();
        if host.table.is_none() {
            bail!("cannot refresh sets on missing table");
        }
        host.table = Some(inputs.clone());
        host.set_refreshes += 1;
        host.applies.push(inputs.clone());
        Ok(())
    }

    fn apply_in_place_repair(&self, inputs: &GuardInputs, _live_timeout_secs: u64) -> Result<()> {
        let mut host = self.host();
        if host.table.is_none() {
            bail!("cannot repair missing table");
        }
        host.table = Some(inputs.clone());
        host.foreign_rules.clear();
        host.in_place_repairs += 1;
        host.applies.push(inputs.clone());
        Ok(())
    }

    fn readback(&self, inputs: &GuardInputs) -> Result<ReadbackState> {
        let host = self.host();
        let Some(installed) = &host.table else {
            return Ok(ReadbackState::StructuralDrift("guard table missing".into()));
        };
        if !host.foreign_rules.is_empty() {
            return Ok(ReadbackState::ForeignRules {
                chains: vec!["input".into(), "forward".into()],
                extra_rules: host.foreign_rules.clone(),
            });
        }
        let same_inet = installed.protected4 == inputs.protected4
            && installed.scope4 == inputs.scope4
            && installed.deny4 == inputs.deny4
            && installed.uplinks == inputs.uplinks
            && installed.gateways == inputs.gateways
            && installed.live_bridges == inputs.live_bridges;
        if same_inet {
            Ok(ReadbackState::Exact)
        } else {
            Ok(ReadbackState::SetsOnlyDrift("set contents".into()))
        }
    }

    fn apply_netdev(&self, ports: &[AntiSpoofPort]) -> Result<()> {
        let mut host = self.host();
        if let Some(vanish) = host.vanish_tap_on_netdev_apply.take()
            && ports.iter().any(|p| p.port == vanish)
        {
            host.links.retain(|l| l.name != vanish);
            bail!("`nft -f -` failed: Error: Could not process rule: No such file or directory");
        }
        host.netdev = Some(ports.to_vec());
        host.netdev_full_applies += 1;
        Ok(())
    }

    fn apply_netdev_in_place(&self, ports: &[AntiSpoofPort]) -> Result<()> {
        let mut host = self.host();
        if host.netdev.is_none() {
            bail!("cannot update netdev in place on missing table");
        }
        host.netdev = Some(ports.to_vec());
        host.netdev_in_place_applies += 1;
        Ok(())
    }

    fn readback_netdev(&self, ports: &[AntiSpoofPort]) -> Result<()> {
        if self.host().netdev.as_deref() == Some(ports) {
            Ok(())
        } else {
            bail!("netdev readback mismatch")
        }
    }

    fn apply_bridge_gate(&self, ports: &[AntiSpoofPort]) -> Result<()> {
        let mut host = self.host();
        let admitted: Vec<String> = ports
            .iter()
            .filter(|p| p.allow.is_some())
            .map(|p| p.port.clone())
            .collect();
        // Major 1 invariant: never admit a port before its netdev anti-spoof chain is installed.
        for port in &admitted {
            assert!(
                host.netdev
                    .as_ref()
                    .is_some_and(|n| n.iter().any(|p| p.port == *port && p.allow.is_some())),
                "bridge gate admitted `{port}` before netdev anti-spoof was verified"
            );
        }
        host.bridge_gate = Some(admitted);
        host.bridge_full_applies += 1;
        Ok(())
    }

    fn apply_bridge_gate_sets(&self, ports: &[AntiSpoofPort]) -> Result<()> {
        let mut host = self.host();
        if host.bridge_gate.is_none() {
            bail!("cannot refresh bridge gate sets on missing table");
        }
        let admitted: Vec<String> = ports
            .iter()
            .filter(|p| p.allow.is_some())
            .map(|p| p.port.clone())
            .collect();
        for port in &admitted {
            assert!(
                host.netdev
                    .as_ref()
                    .is_some_and(|n| n.iter().any(|p| p.port == *port && p.allow.is_some())),
                "bridge gate admitted `{port}` before netdev anti-spoof was verified"
            );
        }
        host.bridge_gate = Some(admitted);
        host.bridge_set_refreshes += 1;
        Ok(())
    }

    fn readback_bridge_gate(&self, ports: &[AntiSpoofPort]) -> Result<()> {
        let mut host = self.host();
        if let Some(vanish) = host.vanish_tap_on_bridge_readback.take()
            && ports.iter().any(|p| p.port == vanish)
        {
            host.links.retain(|l| l.name != vanish);
            bail!("bridge gate readback mismatch: admitted_ifindexes mismatch (got {{\"4\"}})");
        }
        // Mirror real kernel `nft -j`: a deleted tap's ifindex no longer resolves
        // to its live port name, so readback fails closed whenever an admitted
        // port is absent from `host.links`.
        let want: Vec<String> = ports
            .iter()
            .filter(|p| p.allow.is_some())
            .map(|p| p.port.clone())
            .collect();
        if want
            .iter()
            .any(|p| !host.links.iter().any(|l| l.name == *p))
        {
            bail!("bridge gate readback mismatch: stale numeric ifindex");
        }
        if host.bridge_gate.as_deref() == Some(want.as_slice()) {
            Ok(())
        } else {
            bail!("bridge gate readback mismatch")
        }
    }

    fn conntrack_probe(&self) -> Result<()> {
        if self.host().conntrack_missing {
            bail!(CONNTRACK_UNAVAILABLE);
        }
        Ok(())
    }

    fn conntrack_delete(&self, subnets: &[Ipv4Net]) -> Result<()> {
        let mut host = self.host();
        assert!(
            !subnets.is_empty(),
            "the cleanup scope is the sandbox subnets"
        );
        if host.conntrack_missing {
            bail!(CONNTRACK_UNAVAILABLE);
        }
        if host.conntrack_delete_fails {
            bail!("conntrack delete failed: Operation not permitted");
        }
        host.deletes += 1;
        host.deleted_subnets.push(subnets.to_vec());
        let up = host
            .links
            .iter()
            .any(|l| l.up && (l.name.starts_with("wsn-") || l.master.is_some()));
        host.sandbox_up_at_delete.push(up);
        if !host.delete_silently_fails {
            host.entries = 0;
        }
        Ok(())
    }

    fn conntrack_remaining(&self, subnets: &[Ipv4Net]) -> Result<usize> {
        let host = self.host();
        assert!(!subnets.is_empty());
        if host.readback_fails {
            bail!("conntrack readback failed: Operation not permitted");
        }
        Ok(host.entries)
    }

    fn addresses(&self) -> Result<Value> {
        if self.host().hide_sandbox_addresses {
            Ok(
                json!([{"ifname":"eth0","addr_info":[{"family":"inet","local":"192.0.2.10","prefixlen":24}]}]),
            )
        } else {
            Ok(addresses())
        }
    }

    fn links(&self) -> Result<Value> {
        Ok(Self::link_listing(&self.host()))
    }

    fn set_link(&self, name: &str, up: bool) -> Result<()> {
        let mut host = self.host();
        let stuck = host.stuck_up.contains(&name);
        let link = host
            .links
            .iter_mut()
            .find(|l| l.name == name)
            .ok_or_else(|| anyhow::anyhow!("no link `{name}`"))?;
        if !(stuck && !up) {
            link.up = up;
        }
        Ok(())
    }
    fn mark_bridge_retiring(&self, name: &str) -> Result<()> {
        self.host().retiring.insert(name.to_string());
        Ok(())
    }
    fn mark_bridge_holding(&self, name: &str) -> Result<()> {
        self.host().holding.insert(name.to_string());
        Ok(())
    }
    fn clear_bridge_holding(&self, name: &str) -> Result<()> {
        self.host().holding.remove(name);
        Ok(())
    }
}

/// eth0 uplink; wsn-000000000a with a VM tap, wsn-000000000b with a VM tap,
/// wsn-000000000c an administratively down bridge (the guard must never bring it up).
fn host() -> FakeOps {
    let ops = FakeOps::default();
    ops.host().links = vec![
        Link {
            name: "eth0",
            ifindex: 2,
            master: None,
            kind: "",
            up: true,
        },
        Link {
            name: "wsn-000000000a",
            ifindex: 10,
            master: None,
            kind: "bridge",
            up: true,
        },
        Link {
            name: "tapa",
            ifindex: 11,
            master: Some("wsn-000000000a"),
            kind: "tun",
            up: true,
        },
        Link {
            name: "wsn-000000000b",
            ifindex: 20,
            master: None,
            kind: "bridge",
            up: true,
        },
        Link {
            name: "tapb",
            ifindex: 21,
            master: Some("wsn-000000000b"),
            kind: "tun",
            up: true,
        },
        Link {
            name: "wsn-000000000c",
            ifindex: 30,
            master: None,
            kind: "bridge",
            up: false,
        },
    ];
    ops
}

/// Every well-formed bridge is live, whatever its admin state (the guard's
/// table does not care; the fence is a separate, recorded cut).
const LIVE: [&str; 3] = ["wsn-000000000a", "wsn-000000000b", "wsn-000000000c"];

struct Rig {
    _dir: tempfile::TempDir,
    paths: Paths,
    daemon: Daemon,
}

fn rig_with(ops: &FakeOps, deployment: Option<PolicyContent>, prepare: impl FnOnce(&Paths)) -> Rig {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::under(dir.path());
    std::fs::create_dir_all(paths.state_dir()).unwrap();
    prepare(&paths);
    let (tx, _rx) = mpsc::channel();
    // The root file under a temp dir is not root-owned (refused): the
    // persisted root snapshot stays enforced, which is all these tests need.
    let root = Source::starting(Some(PolicyContent::default()));
    let shared = Arc::new(initial_shared(
        &root,
        placeholder_status("i", "b"),
        paths.clone(),
        Source::starting(deployment),
        tx,
    ));
    let daemon = Daemon::new(shared, Box::new(ops.clone()), "i".into(), "b".into(), root);
    Rig {
        _dir: dir,
        paths,
        daemon,
    }
}

fn rig(ops: &FakeOps) -> Rig {
    rig_with(ops, Some(PolicyContent::default()), |_| {})
}

fn status(rig: &Rig) -> GuardStatus {
    lock(&rig.daemon.shared.published).status.clone()
}

fn all_sandbox_links_down(ops: &FakeOps) -> bool {
    [
        "wsn-000000000a",
        "tapa",
        "wsn-000000000b",
        "tapb",
        "wsn-000000000c",
    ]
    .iter()
    .all(|name| !ops.link_up(name))
}

#[test]
fn a_healthy_node_forwards_and_touches_no_link() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    assert_eq!(ops.live(), LIVE);
    let status = status(&rig);
    assert_eq!(status.quarantined, None, "{:?}", status.reasons);
    assert!(status.lease_until_boottime_ns > 0);
    assert!(ops.link_up("tapa") && ops.link_up("wsn-000000000b"));
    assert_eq!(ops.host().deletes, 0);
    let netdev = ops
        .host()
        .netdev
        .clone()
        .expect("netdev anti-spoof applied");
    assert_eq!(netdev.len(), 2);
    assert!(netdev.iter().all(|p| p.allow.is_some()));
}

/// The credential proxy's egress ceiling is published only from a healthy
/// pass, with the status of that same publication, and covers the drop
/// sets plus the node's own addresses; a quarantine withdraws it.
#[test]
fn the_egress_ceiling_is_published_only_while_healthy() {
    let ops = host();
    let mut rig = rig(&ops);
    let ceiling = |rig: &Rig| match rig.daemon.shared.handle(Request::Ceiling {}) {
        Reply::Ceiling { status, ceiling } => (status.ok, ceiling),
        other => panic!("{other:?}"),
    };
    assert_eq!(ceiling(&rig), (false, None), "nothing before a pass");
    rig.daemon.resync(true);
    let (ok, published) = ceiling(&rig);
    assert!(ok);
    let published = published.expect("a healthy pass publishes the ceiling");
    // A node address and a routed public prefix (neither is protected).
    for refused in ["45.33.0.7", "203.0.114.9", "10.250.1.9", "127.0.0.1"] {
        assert!(published.refuses(refused.parse().unwrap()), "{refused}");
    }
    assert!(!published.refuses("1.1.1.1".parse().unwrap()));

    ops.host().snapshot_fails = true;
    rig.daemon.resync(true);
    assert_eq!(ceiling(&rig), (false, None), "a quarantine withdraws it");
}

/// E1-A-01: a ufw-style drop policy with no `wsn+` allow is reported as
/// unhealthy (no new sandboxes) with the chain, but never quarantines or
/// fences: running sandboxes keep their links and the table stays live.
#[test]
fn a_host_firewall_that_drops_bridge_traffic_is_unhealthy_but_not_quarantined() {
    let ops = host();
    ops.host().ruleset = vec![
        json!({"chain":{"family":"ip","table":"filter","name":"INPUT","hook":"input","prio":0,"type":"filter","policy":"drop"}}),
    ];
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    let blocked = status(&rig);
    assert_eq!(blocked.quarantined, None, "{:?}", blocked.reasons);
    assert!(!blocked.ok);
    assert!(
        blocked
            .reasons
            .contains(&"host_firewall_blocks_sandboxes:ip/filter/INPUT".to_string()),
        "{:?}",
        blocked.reasons
    );
    assert_eq!(ops.live(), LIVE);
    assert!(ops.link_up("tapa") && ops.link_up("wsn-000000000b"));

    // `sudo ufw allow in on wsn+`: healthy on the next pass.
    ops.host().ruleset.push(
        json!({"rule":{"family":"ip","table":"filter","chain":"ufw-user-input","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wsn*"}},{"accept":null}
        ]}}),
    );
    rig.daemon.resync(true);
    let fixed = status(&rig);
    assert!(fixed.ok, "{:?}", fixed.reasons);
    assert!(
        !fixed.reasons.iter().any(|r| r.starts_with("host_firewall")),
        "{:?}",
        fixed.reasons
    );
}

/// P1-1: a tc redirect on the uplink bypasses the guard's table, so the
/// quarantine takes every sandbox bridge and port down (read back), keeps
/// them down while the finding persists, and restores exactly those links
/// once a current classification is healthy again.
#[test]
fn packet_path_quarantine_fences_sandbox_links_until_the_path_is_healthy() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);

    ops.host().uplink_clsact = true;
    rig.daemon.resync(false);
    let quarantined = status(&rig);
    assert_eq!(
        quarantined.quarantined.as_deref(),
        Some("unsupported_packet_path:tc_clsact:eth0")
    );
    assert!(ops.live().is_empty(), "the table cut is applied as well");
    assert!(all_sandbox_links_down(&ops), "{:?}", ops.host().links);
    assert!(ops.link_up("eth0"), "the uplink is never fenced");
    assert!(
        quarantined.reasons.iter().any(|r| r == "fenced_links:4"),
        "{:?}",
        quarantined.reasons
    );
    assert_eq!(quarantined.lease_until_boottime_ns, 0);
    assert!(rig.paths.fenced().exists(), "recorded before going down");
    assert_eq!(ops.host().deletes, 1, "the cleanup ran under the cut");

    // Something (Incus) brings a port back up while the finding persists:
    // the next pass fences it again.
    ops.set_up("tapa", true);
    rig.daemon.resync(false);
    assert!(all_sandbox_links_down(&ops));

    // A link that will not go down: the fence is not verified.
    ops.set_up("tapb", true);
    ops.host().stuck_up = vec!["tapb"];
    rig.daemon.resync(false);
    assert!(
        status(&rig).reasons.iter().any(|r| r == "fence_unverified"),
        "{:?}",
        status(&rig).reasons
    );
    ops.host().stuck_up.clear();

    // The path is healthy again: restored, bridges before ports, and the
    // bridge that was already down stays down.
    ops.host().uplink_clsact = false;
    rig.daemon.resync(false);
    let healthy = status(&rig);
    assert_eq!(healthy.quarantined, None, "{:?}", healthy.reasons);
    assert_eq!(ops.live(), LIVE);
    for name in ["wsn-000000000a", "tapa", "wsn-000000000b", "tapb"] {
        assert!(ops.link_up(name), "{name} restored");
    }
    assert!(
        !ops.link_up("wsn-000000000c"),
        "never brought up a link it did not fence"
    );
    assert!(!rig.paths.fenced().exists());
    assert!(healthy.lease_until_boottime_ns > 0);
}

/// P1-2: the cleanup is an obligation for EVERY quarantine (here a
/// classification failure, which used to request none), retried on every
/// pass until confirmed; meanwhile the fence holds and forwarding is not
/// restored even when the node classifies healthy again.
#[test]
fn conntrack_cleanup_is_retried_until_confirmed_and_fences_meanwhile() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);

    {
        let mut host = ops.host();
        host.snapshot_fails = true;
        host.conntrack_delete_fails = true;
    }
    rig.daemon.resync(false);
    let first = status(&rig);
    assert_eq!(first.quarantined.as_deref(), Some("classification_failed"));
    assert!(
        first.reasons.iter().any(|r| r == "conntrack_delete_failed"),
        "{:?}",
        first.reasons
    );
    assert!(all_sandbox_links_down(&ops), "independent fence");

    // Same quarantine reason: still retried (it used to run only on entry).
    rig.daemon.resync(false);
    assert!(rig.daemon.cleanup_pending);

    // The node is healthy again but the cleanup is still owed.
    ops.host().snapshot_fails = false;
    rig.daemon.resync(true);
    let owed = status(&rig);
    assert!(owed.quarantined.is_some(), "{:?}", owed.reasons);
    assert!(ops.live().is_empty());
    assert!(all_sandbox_links_down(&ops));
    assert_eq!(owed.lease_until_boottime_ns, 0);

    // Confirmed: then (and only then) forwarding comes back.
    ops.host().conntrack_delete_fails = false;
    rig.daemon.resync(true);
    let healthy = status(&rig);
    assert_eq!(healthy.quarantined, None, "{:?}", healthy.reasons);
    assert_eq!(ops.host().deletes, 1);
    assert_eq!(ops.live(), LIVE);
    assert!(ops.link_up("tapa") && ops.link_up("tapb"));
    assert!(!rig.daemon.cleanup_pending);
}

/// P1-2: no traffic is admitted without the conntrack cleanup capability.
#[test]
fn the_conntrack_capability_is_required_before_admitting_traffic() {
    let ops = host();
    ops.host().conntrack_missing = true;
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    let refused = status(&rig);
    assert_eq!(
        refused.quarantined.as_deref(),
        Some("conntrack_unavailable")
    );
    assert!(ops.live().is_empty());
    assert_eq!(refused.lease_until_boottime_ns, 0);
    assert!(all_sandbox_links_down(&ops), "no cleanup possible: fenced");

    ops.host().conntrack_missing = false;
    rig.daemon.resync(true);
    assert_eq!(status(&rig).quarantined, None);
    assert_eq!(ops.live(), LIVE);
}

/// P1-3: a source with no usable snapshot is unknown content, never an
/// empty deny set; the guard quarantines until the source is known.
#[test]
fn a_source_without_a_usable_snapshot_quarantines() {
    let ops = host();
    let mut rig = rig_with(&ops, None, |_| {});
    rig.daemon.resync(true);
    assert_eq!(
        status(&rig).quarantined.as_deref(),
        Some("source_unusable:deployment")
    );
    assert!(ops.live().is_empty());
    assert!(ops.host().applies.iter().all(|t| t.live_bridges.is_empty()));

    // The daemon's explicit push makes it known.
    lock(&rig.daemon.shared.deployment).accept(PolicyContent::default(), false);
    rig.daemon.resync(true);
    assert_eq!(status(&rig).quarantined, None);
    assert_eq!(ops.live(), LIVE);
}

/// P1-4: a restart never replays a historical healthy table. The kernel
/// table the previous (quarantined) instance left stays in place, and no
/// table with live bridges is installed before a CURRENT healthy
/// classification.
#[test]
fn a_restart_never_replays_a_historical_healthy_table() {
    let ops = host();
    // What the previous instance applied last: its quarantine table.
    let quarantine_table = GuardInputs {
        protected4: protected4().unwrap().to_vec(),
        ..GuardInputs::default()
    };
    ops.host().table = Some(quarantine_table.clone());
    ops.host().snapshot_fails = true;
    let mut rig = rig_with(&ops, Some(PolicyContent::default()), |paths| {
        // An older guard's healthy-resync record, with live bridges.
        let stale = json!({
            "boot_id": "b",
            "verified_boottime_ns": 1,
            "inputs": GuardInputs {
                live_bridges: vec!["wsn-000000000a".into(), "wsn-000000000b".into()],
                ..quarantine_table.clone()
            },
        });
        std::fs::write(
            paths.state_dir().join("applied.json"),
            serde_json::to_vec(&stale).unwrap(),
        )
        .unwrap();
    });
    assert!(ops.host().applies.is_empty(), "start touches no table");
    assert!(!rig.paths.state_dir().join("applied.json").exists());

    rig.daemon.resync(true);
    assert_eq!(
        status(&rig).quarantined.as_deref(),
        Some("classification_failed")
    );
    assert!(
        ops.host().applies.iter().all(|t| t.live_bridges.is_empty()),
        "{:?}",
        ops.host().applies
    );
    assert!(ops.live().is_empty());

    ops.host().snapshot_fails = false;
    rig.daemon.resync(true);
    assert_eq!(ops.live(), LIVE);
}

/// P1-1/P1-4: a fence the previous instance raised survives the restart and
/// is lifted only after the new instance's own cleanup and healthy pass.
#[test]
fn a_restarted_guard_lifts_a_recorded_fence_only_after_a_healthy_pass() {
    let ops = host();
    ops.set_up("tapa", false);
    ops.set_up("wsn-000000000a", false);
    ops.host().uplink_clsact = true;
    let record = FenceRecord {
        links: vec![
            SandboxLink {
                name: "tapa".into(),
                ifindex: 11,
                bridge: false,
                up: true,
            },
            SandboxLink {
                name: "wsn-000000000a".into(),
                ifindex: 10,
                bridge: true,
                up: true,
            },
            // Same name, different ifindex: not ours to bring up.
            SandboxLink {
                name: "wsn-000000000c".into(),
                ifindex: 99,
                bridge: true,
                up: true,
            },
        ],
    };
    let mut rig = rig_with(&ops, Some(PolicyContent::default()), |paths| {
        std::fs::write(paths.fenced(), serde_json::to_vec(&record).unwrap()).unwrap();
    });
    rig.daemon.resync(true);
    assert!(status(&rig).quarantined.is_some());
    assert!(!ops.link_up("tapa") && !ops.link_up("wsn-000000000a"));

    ops.host().uplink_clsact = false;
    rig.daemon.resync(true);
    assert_eq!(status(&rig).quarantined, None, "{:?}", status(&rig).reasons);
    assert!(ops.link_up("tapa") && ops.link_up("wsn-000000000a"));
    assert!(!ops.link_up("wsn-000000000c"));
    assert!(ops.host().deletes >= 1);
    assert!(!rig.paths.fenced().exists());
}

/// A quarantine whose packet path is UNKNOWN (dead monitor,
/// failed classification) fences the links even when the quarantine table
/// verifies and the conntrack cleanup is confirmed: nothing established
/// that sandbox packets traverse that table. The links come back only
/// after a current healthy classification.
#[test]
fn an_unknown_packet_path_fences_even_when_table_and_cleanup_succeed() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    assert!(ops.link_up("tapa"));

    rig.daemon.monitor_failed = Some("nft");
    rig.daemon.resync(false);
    let dead = status(&rig);
    assert_eq!(dead.quarantined.as_deref(), Some("monitor_failed:nft"));
    assert!(ops.live().is_empty());
    assert!(!rig.daemon.cleanup_pending, "cleanup confirmed");
    assert!(all_sandbox_links_down(&ops), "{:?}", ops.host().links);
    assert!(
        dead.reasons.iter().any(|r| r == "fenced_links:4"),
        "{:?}",
        dead.reasons
    );

    // Monitors back, but classification fails: still unknown, still fenced.
    rig.daemon.monitor_failed = None;
    ops.host().snapshot_fails = true;
    ops.set_up("tapa", true);
    rig.daemon.resync(false);
    assert_eq!(
        status(&rig).quarantined.as_deref(),
        Some("classification_failed")
    );
    assert!(all_sandbox_links_down(&ops), "{:?}", ops.host().links);

    // A current healthy classification restores them.
    ops.host().snapshot_fails = false;
    rig.daemon.resync(true);
    assert_eq!(status(&rig).quarantined, None, "{:?}", status(&rig).reasons);
    for name in ["wsn-000000000a", "tapa", "wsn-000000000b", "tapb"] {
        assert!(ops.link_up(name), "{name} restored");
    }
}

/// When the packet path is unknown the fence goes up BEFORE
/// the cleanup runs (a bypass could otherwise recreate entries between the
/// delete and the cut).
#[test]
fn an_unknown_packet_path_fences_before_the_cleanup_runs() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    ops.host().snapshot_fails = true;
    ops.host().entries = 2;
    rig.daemon.resync(false);
    let host = ops.host();
    assert_eq!(host.deletes, 1);
    assert_eq!(
        host.sandbox_up_at_delete,
        vec![false],
        "every sandbox link was already down when the delete ran"
    );
}

/// A delete that reports success (conntrack's ambiguous
/// exit code 1) is not cleanup. Only a successful filtered readback of zero entries
/// confirms it; until then the obligation stays owed, the links stay
/// fenced and forwarding is not restored, even on a healthy node.
#[test]
fn a_cleanup_is_confirmed_only_by_an_empty_successful_readback() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);

    {
        let mut host = ops.host();
        host.uplink_clsact = true;
        host.entries = 3;
        host.delete_silently_fails = true;
    }
    rig.daemon.resync(false);
    let first = status(&rig);
    assert!(rig.daemon.cleanup_pending, "{:?}", first.reasons);
    assert!(
        first
            .reasons
            .iter()
            .any(|r| r == "conntrack_cleanup_unconfirmed"),
        "{:?}",
        first.reasons
    );
    assert!(all_sandbox_links_down(&ops));

    // The node classifies healthy again: the owed cleanup still holds the cut.
    ops.host().uplink_clsact = false;
    rig.daemon.resync(true);
    let owed = status(&rig);
    assert!(owed.quarantined.is_some(), "{:?}", owed.reasons);
    assert!(ops.live().is_empty());
    assert!(all_sandbox_links_down(&ops));
    assert_eq!(owed.lease_until_boottime_ns, 0);

    // The delete works but the readback fails: still unconfirmed.
    {
        let mut host = ops.host();
        host.delete_silently_fails = false;
        host.readback_fails = true;
    }
    rig.daemon.resync(true);
    assert!(rig.daemon.cleanup_pending);
    assert!(
        status(&rig)
            .reasons
            .iter()
            .any(|r| r == "conntrack_cleanup_unconfirmed"),
        "{:?}",
        status(&rig).reasons
    );
    assert!(all_sandbox_links_down(&ops));

    // A successful, empty readback confirms it: forwarding comes back.
    ops.host().readback_fails = false;
    rig.daemon.resync(true);
    let healthy = status(&rig);
    assert_eq!(healthy.quarantined, None, "{:?}", healthy.reasons);
    assert!(!rig.daemon.cleanup_pending);
    assert_eq!(ops.live(), LIVE);
    assert!(ops.link_up("tapa") && ops.link_up("tapb"));
}

#[test]
fn concurrent_pushes_publish_the_same_durable_and_in_memory_source() {
    let ops = host();
    let rig = rig(&ops);
    let shared = &rig.daemon.shared;
    let barrier = std::sync::Barrier::new(16);
    std::thread::scope(|scope| {
        for n in 1..=16 {
            let barrier = &barrier;
            scope.spawn(move || {
                barrier.wait();
                let reply = shared.handle(Request::PushDeployment {
                    configured: true,
                    entries: vec![format!("192.0.2.{n}/32")],
                });
                assert!(matches!(reply, Reply::Pushed { .. }), "{reply:?}");
            });
        }
    });
    let durable = load_source(&rig.paths.deployment_source()).unwrap();
    let accepted = lock(&shared.deployment).last_valid.clone().unwrap();
    assert_eq!(durable.digest(), accepted.digest());
    assert!(
        std::fs::read_dir(rig.paths.state_dir())
            .unwrap()
            .all(|entry| {
                !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".tmp")
            })
    );
}

#[test]
fn concurrent_durable_writes_use_independent_exclusive_temp_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("published");
    let barrier = std::sync::Barrier::new(16);
    std::thread::scope(|scope| {
        for byte in 0u8..16 {
            let path = &path;
            let barrier = &barrier;
            scope.spawn(move || {
                barrier.wait();
                durable_write(path, &vec![byte; 8192], 0o600).unwrap();
            });
        }
    });
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.len(), 8192);
    assert!(bytes.iter().all(|byte| *byte == bytes[0]));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn netbird_foreign_rules_repair_in_place_without_table_recreate_loop() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    assert_eq!(
        ops.host().full_applies,
        1,
        "initial creation emits NEW_TABLE once"
    );
    assert_eq!(ops.host().in_place_repairs, 0);

    // Simulate NetBird's externalChainMonitor inserting accept rules into our
    // table after seeing the initial NEW_TABLE.
    *lock(&rig.daemon.last_nft_modifier) = Some(("netbird".into(), Instant::now()));
    ops.host().foreign_rules = vec![
        "input: meta:iifname == wt0; counter; !accept".into(),
        "forward: meta:iifname == wt0; counter; !accept".into(),
    ];
    rig.daemon.resync(false);
    assert_eq!(
        ops.host().full_applies,
        1,
        "in-place repair must NOT recreate the table (would re-trigger NetBird)"
    );
    assert_eq!(ops.host().in_place_repairs, 1);
    assert!(ops.host().foreign_rules.is_empty());
    assert_eq!(
        ops.host().deletes,
        1,
        "conntrack flushed after foreign accept rules"
    );
    let s = status(&rig);
    assert!(s.ok, "{:?}", s.reasons);
    assert_eq!(s.counts.get("foreign_rule_repairs"), Some(&1));

    // Periodic dead-man renewal uses in-place set refresh (no NEW_TABLE).
    let refreshes_before = ops.host().set_refreshes;
    rig.daemon.resync(true);
    assert_eq!(ops.host().full_applies, 1);
    assert_eq!(ops.host().set_refreshes, refreshes_before + 1);
}

#[test]
fn repeated_foreign_rules_quarantine_with_process_name_and_fence() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    assert_eq!(ops.host().netdev_full_applies, 1);
    assert_eq!(ops.host().bridge_full_applies, 1);

    for attempt in 1..=3 {
        *lock(&rig.daemon.last_nft_modifier) = Some(("netbird".into(), Instant::now()));
        ops.host().foreign_rules = vec!["forward: meta:iifname == wt0; counter; !accept".into()];
        rig.daemon.resync(false);
        if attempt < 3 {
            assert_eq!(status(&rig).quarantined, None);
        }
    }
    let s = status(&rig);
    assert_eq!(
        s.quarantined.as_deref(),
        Some("foreign_rules_in_guard_table:netbird")
    );
    assert!(ops.live().is_empty());
    assert!(ops.host().bridge_gate.as_deref() == Some(&[]));
    assert!(all_sandbox_links_down(&ops));
    assert!(
        ops.host()
            .netdev
            .as_ref()
            .unwrap()
            .iter()
            .all(|p| p.allow.is_none()),
        "netdev anti-spoof switches to drop-all on quarantine"
    );
    assert_eq!(
        ops.host().full_applies,
        1,
        "even quarantine stays in-place on inet"
    );
    assert_eq!(
        ops.host().netdev_full_applies,
        1,
        "quarantine switches netdev to drop-all in-place (zero NEW_TABLE/NEW_CHAIN)"
    );
    assert_eq!(ops.host().netdev_in_place_applies, 1);
    assert_eq!(
        ops.host().bridge_full_applies,
        1,
        "quarantine empties bridge gate in-place (zero NEW_TABLE/NEW_CHAIN)"
    );

    // Continuing interference during quarantine extends the cooldown window.
    let before_until = rig.daemon.foreign_rule_quarantine.as_ref().unwrap().0;
    std::thread::sleep(Duration::from_millis(20));
    ops.host().foreign_rules = vec!["forward: meta:iifname == wt0; counter; !accept".into()];
    rig.daemon.resync(false);
    let after_until = rig.daemon.foreign_rule_quarantine.as_ref().unwrap().0;
    assert!(
        after_until > before_until,
        "foreign rules observed during quarantine must extend the quiet cooldown"
    );
}

#[test]
fn foreign_rule_repair_never_reports_healthy_when_conntrack_cleanup_fails() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    assert!(status(&rig).ok);

    // Conntrack delete silently fails while an entry remains.
    ops.host().entries = 2;
    ops.host().delete_silently_fails = true;
    ops.host().foreign_rules = vec!["forward: meta:iifname == wt0; counter; !accept".into()];
    rig.daemon.resync(false);
    let s = status(&rig);
    assert!(
        !s.ok,
        "must NOT report healthy when conntrack entries survived"
    );
    assert!(s.quarantined.is_some());
    assert!(ops.live().is_empty());
    assert!(ops.host().bridge_gate.as_deref() == Some(&[]));
    assert!(all_sandbox_links_down(&ops));

    // Once conntrack delete actually removes the entries, recovery succeeds.
    ops.host().delete_silently_fails = false;
    rig.daemon.resync(false);
    assert!(status(&rig).ok, "{:?}", status(&rig).reasons);
    assert_eq!(
        ops.host().netdev_full_applies,
        1,
        "recovery stays in-place on netdev"
    );
}

#[test]
fn bridge_retirement_keeps_other_guests_live_even_with_partial_incus_acl_removal() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    let bridge = LIVE[0];
    let ifindex = ops
        .host()
        .links
        .iter()
        .find(|link| link.name == bridge)
        .unwrap()
        .ifindex;
    // A direct or premature teardown request cannot retire a running guest.
    assert!(
        rig.daemon
            .retire_bridge(
                bridge,
                Some(ifindex),
                Instant::now() + Duration::from_secs(5)
            )
            .is_err()
    );
    assert_eq!(ops.live(), LIVE);

    // The VM deletion (workload or build) removes its tap before network teardown.
    ops.host().links.retain(|link| link.master != Some(bridge));
    assert!(
        rig.daemon
            .retire_bridge(
                bridge,
                Some(ifindex + 1),
                Instant::now() + Duration::from_secs(5)
            )
            .is_err()
    );
    assert!(!ops.host().retiring.contains(bridge));
    rig.daemon
        .retire_bridge(
            bridge,
            Some(ifindex),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
    assert!(ops.host().retiring.contains(bridge));
    assert_eq!(ops.live(), LIVE[1..]);
    let gate = ops.host().bridge_gate.clone().unwrap();
    assert!(!gate.iter().any(|port| port == "tapa"));
    assert!(gate.iter().any(|port| port == "tapb"));

    // The same snapshot with a still-admitted bridge is checked in the next test.
    // Incus is now free to remove ACL plumbing non-atomically.
    ops.host().incomplete_acl = Some(bridge);
    rig.daemon.resync(false);
    assert!(status(&rig).ok);
    assert_eq!(ops.live(), LIVE[1..]);
    assert!(ops.link_up(LIVE[1]));
    assert_eq!(ops.host().deletes, 0, "unrelated conntrack was flushed");
    let mut restarted = rig_with(&ops, Some(PolicyContent::default()), |_| {});
    restarted.daemon.resync(true);
    assert!(status(&restarted).ok);
    assert_eq!(
        ops.live(),
        LIVE[1..],
        "link retirement survives a guard restart"
    );
}

#[test]
fn partial_incus_acl_removal_quarantines_an_admitted_bridge_with_a_tap() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    let bridge = LIVE[0];
    ops.host().incomplete_acl = Some(bridge);
    assert_eq!(ops.live(), LIVE);
    rig.daemon.resync(false);
    assert!(!status(&rig).ok);
    assert!(
        status(&rig)
            .quarantined
            .as_deref()
            .unwrap()
            .contains("foreign_rules_in_incus_table")
    );
    assert!(ops.live().is_empty());
}

fn incus_acl_group_for(bridge: &str) -> Vec<Value> {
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

#[test]
fn create_side_incus_acl_rebuild_excludes_portless_bridge_without_quarantining_survivors() {
    let new_bridge = "wsn-000000000c";
    let survivors = ["wsn-000000000a", "wsn-000000000b"];

    // Start with only the two surviving sandboxes; `wsn-000000000c` does not exist yet.
    let ops = host();
    {
        let mut h = ops.host();
        h.links.retain(|l| l.name != new_bridge);
        h.omit_base_acl = Some(new_bridge);
    }
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    assert!(status(&rig).ok);
    assert_eq!(ops.live(), survivors);
    let full_applies_initial = ops.host().full_applies;

    // Phase 0: `incus network create` creates the portless bridge before `NetworkSetup`.
    ops.host().links.push(Link {
        name: new_bridge,
        ifindex: 30,
        master: None,
        kind: "bridge",
        up: true,
    });
    rig.daemon.resync(false);
    assert!(status(&rig).ok, "{:?}", status(&rig).reasons);
    assert_eq!(status(&rig).quarantined, None);
    assert_eq!(ops.live(), survivors);
    assert!(
        status(&rig)
            .reasons
            .contains(&format!("excluded_bridge:{new_bridge}:missing_incus_acl"))
    );

    // Phase 1: `NetworkSetup` created empty `acl.<new>` + jump chains, before `FirewallApplyACLRules`.
    ops.host().ruleset = incus_acl_group_for(new_bridge)
        .into_iter()
        .filter(|item| {
            item.pointer("/rule/chain").and_then(Value::as_str) != Some("acl.wsn-000000000c")
        })
        .collect();
    rig.daemon.resync(false);
    assert!(status(&rig).ok, "{:?}", status(&rig).reasons);
    assert_eq!(status(&rig).quarantined, None);
    assert_eq!(ops.live(), survivors);
    assert!(
        status(&rig)
            .reasons
            .contains(&format!("excluded_bridge:{new_bridge}:missing_incus_acl"))
    );
    assert_eq!(ops.host().full_applies, full_applies_initial);

    // Phase 2: `network create` finishes -> guard admits `new_bridge` into `live_bridges` in-place.
    let refreshes_before_admit = ops.host().set_refreshes;
    ops.host().ruleset = incus_acl_group_for(new_bridge);
    rig.daemon.resync(false);
    assert!(status(&rig).ok, "{:?}", status(&rig).reasons);
    assert_eq!(ops.live(), LIVE);
    assert_eq!(ops.host().set_refreshes, refreshes_before_admit + 1);
    assert_eq!(ops.host().full_applies, full_applies_initial);

    // Phase 3 (Halo 1 race): `PATCH raw.dnsmasq` triggers `NetworkClear` which deletes
    // `aclin`, `aclout`, `aclfwd` while `acl.<new>` (with drops) still exists and
    // `new_bridge` is ALREADY in `live_bridges`. Must exclude ONLY `new_bridge` fail-closed
    // in-place without quarantining survivors or flushing conntrack.
    let refreshes_before_exclude = ops.host().set_refreshes;
    ops.host().ruleset = incus_acl_group_for(new_bridge)
        .into_iter()
        .filter(|item| {
            let chain = item
                .pointer("/chain/name")
                .or_else(|| item.pointer("/rule/chain"))
                .and_then(Value::as_str);
            chain == Some("acl.wsn-000000000c")
        })
        .collect();
    rig.daemon.resync(false);
    assert!(status(&rig).ok, "{:?}", status(&rig).reasons);
    assert_eq!(status(&rig).quarantined, None);
    assert_eq!(ops.live(), survivors);
    assert!(ops.link_up(survivors[0]) && ops.link_up(survivors[1]));
    assert_eq!(
        ops.host().deletes,
        0,
        "unrelated conntrack must not be flushed"
    );
    assert_eq!(ops.host().set_refreshes, refreshes_before_exclude + 1);
    assert_eq!(ops.host().full_applies, full_applies_initial);
    assert!(
        status(&rig)
            .reasons
            .contains(&format!("excluded_bridge:{new_bridge}:missing_incus_acl"))
    );

    // Phase 4: Incus finishes rebuilding the ACL -> `new_bridge` is cleanly re-admitted in-place.
    let refreshes_before_recover = ops.host().set_refreshes;
    ops.host().ruleset = incus_acl_group_for(new_bridge);
    rig.daemon.resync(false);
    assert!(status(&rig).ok, "{:?}", status(&rig).reasons);
    assert_eq!(status(&rig).quarantined, None);
    assert_eq!(ops.live(), LIVE);
    assert_eq!(ops.host().set_refreshes, refreshes_before_recover + 1);
    assert_eq!(ops.host().full_applies, full_applies_initial);
    assert_eq!(ops.host().deletes, 0);

    // Phase 5: A truly foreign rule injected into the portless bridge's `aclfwd` still quarantines.
    ops.host().ruleset.push(json!({
        "rule": {
            "family": "inet",
            "table": "incus",
            "chain": format!("aclfwd.{new_bridge}"),
            "expr": [
                {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":new_bridge}},
                {"accept":null}
            ]
        }
    }));
    rig.daemon.resync(false);
    assert!(!status(&rig).ok);
    assert_eq!(
        status(&rig).quarantined.as_deref(),
        Some("foreign_rules_in_incus_table:inet/incus/aclfwd.wsn-000000000c")
    );
    assert!(all_sandbox_links_down(&ops));
}

#[test]
fn formerly_active_portless_bridge_excludes_and_blocks_replacement_tap_until_acl_complete() {
    let ops = host();
    ops.host().entries = 2;
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    assert!(status(&rig).ok);
    assert_eq!(ops.live(), LIVE);
    assert_eq!(
        ops.host().bridge_gate.as_deref(),
        Some(&["tapa".to_string(), "tapb".to_string()][..])
    );
    let full_applies_initial = ops.host().full_applies;
    let refreshes_before_exclude = ops.host().set_refreshes;

    // 1. Previously admitted `tapa` vanishes without retirement while `wsn-000000000a`
    // has partial ACL chains (only `acl.wsn-000000000a`, missing `aclfwd`/`aclin`/`aclout`).
    let bridge = LIVE[0];
    {
        let mut h = ops.host();
        h.links.retain(|l| l.master != Some(bridge));
        h.omit_base_acl = Some(bridge);
        h.ruleset = incus_acl_group_for(bridge)
            .into_iter()
            .filter(|item| {
                let chain = item
                    .pointer("/chain/name")
                    .or_else(|| item.pointer("/rule/chain"))
                    .and_then(Value::as_str);
                chain == Some("acl.wsn-000000000a")
            })
            .collect();
    }
    rig.daemon.resync(false);
    assert!(status(&rig).ok, "{:?}", status(&rig).reasons);
    assert_eq!(ops.live(), LIVE[1..]);
    assert_eq!(
        ops.host().bridge_gate.as_deref(),
        Some(&["tapb".to_string()][..]),
        "old admitted tap must be removed from bridge gate"
    );
    assert_eq!(ops.host().deletes, 0, "survivor conntrack preserved");
    assert_eq!(ops.host().set_refreshes, refreshes_before_exclude + 1);
    assert_eq!(ops.host().full_applies, full_applies_initial);

    // 2. A replacement tap arrives while the bridge's ACL group is completely absent:
    // bridge stays excluded, replacement tap gets drop-all netdev and is NOT admitted to bridge gate.
    {
        let mut h = ops.host();
        h.ruleset.clear();
        h.links.push(Link {
            name: "tapa2",
            ifindex: 19,
            master: Some(bridge),
            kind: "tun",
            up: true,
        });
    }
    rig.daemon.resync(false);
    assert!(status(&rig).ok, "{:?}", status(&rig).reasons);
    assert_eq!(ops.live(), LIVE[1..]);
    assert_eq!(
        ops.host().bridge_gate.as_deref(),
        Some(&["tapb".to_string()][..]),
        "replacement tap must not be admitted while ACL is absent"
    );
    let tapa2_port = ops
        .host()
        .netdev
        .as_ref()
        .unwrap()
        .iter()
        .find(|p| p.port == "tapa2")
        .cloned()
        .expect("replacement tap has drop-all netdev entry");
    assert_eq!(tapa2_port.allow, None);

    // 3. A partial ACL while the replacement tap IS attached quarantines fail-closed.
    ops.host().ruleset = incus_acl_group_for(bridge)
        .into_iter()
        .filter(|item| {
            let chain = item
                .pointer("/chain/name")
                .or_else(|| item.pointer("/rule/chain"))
                .and_then(Value::as_str);
            chain == Some("acl.wsn-000000000a")
        })
        .collect();
    rig.daemon.resync(false);
    assert!(!status(&rig).ok);
    assert_eq!(
        status(&rig).quarantined.as_deref(),
        Some(
            "foreign_rules_in_incus_table:inet/incus/aclfwd.wsn-000000000a,inet/incus/aclin.wsn-000000000a,inet/incus/aclout.wsn-000000000a"
        )
    );
    assert!(ops.live().is_empty());
    assert_eq!(ops.host().bridge_gate.as_deref(), Some(&[][..]));

    // 4. Once complete ACL recovers, bridge and replacement tap are cleanly admitted.
    {
        let mut h = ops.host();
        h.omit_base_acl = None;
        h.ruleset.clear();
    }
    rig.daemon.resync(false);
    assert!(status(&rig).ok, "{:?}", status(&rig).reasons);
    assert_eq!(ops.live(), LIVE);
    assert_eq!(
        ops.host().bridge_gate.as_deref(),
        Some(&["tapa2".to_string(), "tapb".to_string()][..])
    );
    let admitted_tapa2 = ops
        .host()
        .netdev
        .as_ref()
        .unwrap()
        .iter()
        .find(|p| p.port == "tapa2")
        .cloned()
        .unwrap();
    assert!(admitted_tapa2.allow.is_some());
}

#[test]
fn netbird_verdicts_in_an_unrelated_incus_base_chain_keep_guests_live() {
    let ops = host();
    let mut rig = rig(&ops);
    ops.host().ruleset = vec![
        json!({"chain":{"family":"inet","table":"incus","name":"in.incusbr0","hook":"input","prio":0,"type":"filter","policy":"accept"}}),
        json!({"rule":{"family":"inet","table":"incus","chain":"in.incusbr0","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wt0"}},
            {"counter":{"packets":0,"bytes":0}},
            {"accept":null}
        ]}}),
    ];
    rig.daemon.resync(true);
    assert!(status(&rig).ok);
    assert_eq!(ops.live(), LIVE);
    assert_eq!(ops.host().deletes, 0);
    assert_eq!(
        rig.daemon
            .last_good_report
            .as_ref()
            .unwrap()
            .off_path_incus_chains,
        ["inet/incus/in.incusbr0"]
    );
}

#[test]
fn foreign_rules_in_inet_incus_quarantine_host() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    assert!(status(&rig).ok);

    // Simulate NetBird injecting `iifname "wt0" counter accept` into Incus's
    // sandbox ACL forward chain.
    ops.host().ruleset = vec![
        json!({"chain":{"family":"inet","table":"incus","name":"aclfwd.wsn-000000000a","hook":"forward","prio":0,"type":"filter","policy":"accept"}}),
        json!({"rule":{"family":"inet","table":"incus","chain":"aclfwd.wsn-000000000a","expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wt0"}},
            {"counter":{"packets":0,"bytes":0}},
            {"accept":null}
        ]}}),
    ];
    rig.daemon.resync(false);
    let s = status(&rig);
    assert!(!s.ok);
    assert_eq!(
        s.quarantined.as_deref(),
        Some("foreign_rules_in_incus_table:inet/incus/aclfwd.wsn-000000000a")
    );
    assert!(all_sandbox_links_down(&ops));
}

#[test]
fn tap_disappearing_mid_netdev_apply_retries_without_quarantining_survivors() {
    let ops = host();
    let mut rig = rig(&ops);
    // Simulate `tapb` vanishing right as `apply_netdev` runs on the first pass.
    ops.host().vanish_tap_on_netdev_apply = Some("tapb");
    rig.daemon.resync(true);
    let s = status(&rig);
    assert!(
        s.ok,
        "surviving sandboxes must stay healthy: {:?}",
        s.reasons
    );
    assert_eq!(s.quarantined, None);
    assert!(ops.link_up("tapa"));
    assert_eq!(
        ops.host().bridge_gate.as_deref(),
        Some(&["tapa".to_string()][..])
    );
}

#[test]
fn tap_disappearing_during_bridge_readback_retries_without_recreating_bridge_table() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    let bridge_full_before = ops.host().bridge_full_applies;

    // Force bridge readback mismatch caused by `tapb` disappearing right before readback.
    ops.host().bridge_gate = Some(vec![]);
    ops.host().vanish_tap_on_bridge_readback = Some("tapb");
    rig.daemon.resync(false);
    let s = status(&rig);
    assert!(
        s.ok,
        "tap vanishing during bridge readback must not quarantine survivors: {:?}",
        s.reasons
    );
    assert_eq!(ops.host().bridge_full_applies, bridge_full_before);
    assert_eq!(
        ops.host().bridge_gate.as_deref(),
        Some(&["tapa".to_string()][..])
    );
}

#[test]
fn crash_durable_cleanup_marker_survives_restart_without_fenced_json() {
    let ops = host();
    ops.host().entries = 3;
    ops.host().delete_silently_fails = true;

    // Simulate a crash after in-place repair persisted `cleanup-pending` (no `fenced.json`).
    let mut rig = rig_with(&ops, Some(PolicyContent::default()), |paths| {
        std::fs::write(paths.cleanup_pending(), b"1\n").unwrap();
    });
    rig.daemon.resync(true);
    assert!(
        !status(&rig).ok,
        "restart with cleanup-pending marker must NOT admit until conntrack cleanup confirms zero"
    );
    assert!(rig.paths.cleanup_pending().exists());

    // Once conntrack delete succeeds, cleanup confirms zero and removes the durable marker.
    ops.host().delete_silently_fails = false;
    rig.daemon.resync(false);
    assert!(status(&rig).ok, "{:?}", status(&rig).reasons);
    assert!(!rig.paths.cleanup_pending().exists());
}

#[test]
fn foreign_rule_observed_at_cooldown_expiry_extends_quarantine_instead_of_lifting() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);

    // Put daemon in foreign-rule quarantine whose deadline has just elapsed,
    // with a fresh foreign rule present (simulating injection right before expiry).
    let expired = Instant::now() - Duration::from_secs(1);
    rig.daemon.foreign_rule_quarantine =
        Some((expired, "foreign_rules_in_guard_table:netbird".into()));
    rig.daemon.foreign_rule_repairs.clear();
    ops.host().foreign_rules = vec!["forward: meta:iifname == wt0; counter; !accept".into()];
    rig.daemon.resync(false);

    let s = status(&rig);
    assert!(!s.ok);
    assert_eq!(
        s.quarantined.as_deref(),
        Some("foreign_rules_in_guard_table:netbird")
    );
    assert!(
        rig.daemon.foreign_rule_quarantine.as_ref().unwrap().0 > Instant::now(),
        "foreign rule at cooldown expiry must extend the quiet window"
    );

    // If cooldown expires while cleanup is still pending, foreign rules seen
    // during cleanup extend the cooldown and must NOT be cleared by admission.
    rig.daemon.foreign_rule_quarantine =
        Some((expired, "foreign_rules_in_guard_table:netbird".into()));
    rig.daemon.cleanup_pending = true;
    ops.host().entries = 1;
    ops.host().foreign_rules = vec!["forward: meta:iifname == wt0; counter; !accept".into()];
    rig.daemon.resync(false);
    let s2 = status(&rig);
    assert!(
        !s2.ok && s2.quarantined.as_deref() == Some("foreign_rules_in_guard_table:netbird"),
        "freshly extended cooldown during cleanup must hold quarantine: {:?}",
        s2
    );
    assert!(rig.daemon.foreign_rule_quarantine.as_ref().unwrap().0 > Instant::now());
}

#[test]
fn idle_host_periodic_renewal_performs_zero_nft_writes() {
    let ops = host();
    // Remove all sandbox bridges/taps to simulate an idle host (like Halo 0).
    ops.host().links.retain(|l| l.name == "eth0");
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    assert_eq!(ops.host().full_applies, 1);
    assert_eq!(ops.host().set_refreshes, 0);

    // Subsequent periodic renewals verify readback without rewriting nft.
    rig.daemon.resync(true);
    rig.daemon.resync(false);
    assert_eq!(ops.host().full_applies, 1);
    assert_eq!(ops.host().set_refreshes, 0);
    assert!(status(&rig).ok);
}

#[test]
fn durable_cleanup_marker_retains_original_subnets_after_bridge_disappears() {
    let ops = host();
    ops.host().entries = 2;
    ops.host().delete_silently_fails = true;
    let persisted_subnet = Ipv4Net::parse_cidr("10.250.1.0/24").unwrap();

    // Simulate a crash/restart after cleanup-pending recorded `10.250.1.0/24`,
    // and the sandbox bridge subsequently disappeared before recovery runs.
    ops.host().links.retain(|l| l.name == "eth0");
    ops.host().hide_sandbox_addresses = true;
    let mut rig = rig_with(&ops, Some(PolicyContent::default()), |paths| {
        std::fs::write(
            paths.cleanup_pending(),
            b"# cleanup-pending-v2\n10.250.1.0/24\n",
        )
        .unwrap();
    });

    rig.daemon.resync(true);
    assert!(
        !status(&rig).ok,
        "must stay quarantined while surviving entries remain on vanished bridge subnet"
    );
    assert!(
        ops.host()
            .deleted_subnets
            .last()
            .is_some_and(|s| s.contains(&persisted_subnet)),
        "conntrack delete must include persisted subnet even when bridge is gone: {:?}",
        ops.host().deleted_subnets
    );
    assert!(rig.paths.cleanup_pending().exists());

    // Once delete succeeds on the persisted subnet, readback confirms zero and
    // clears the durable obligation.
    ops.host().delete_silently_fails = false;
    rig.daemon.resync(false);
    assert!(status(&rig).ok, "{:?}", status(&rig).reasons);
    assert!(!rig.paths.cleanup_pending().exists());
}

#[test]
fn unreadable_or_corrupt_cleanup_marker_blocks_admission_fail_closed() {
    // Case 1: non-NotFound read error (a directory where the marker file belongs).
    let ops = host();
    ops.host().links.retain(|l| l.name == "eth0");
    ops.host().hide_sandbox_addresses = true;
    let mut rig = rig_with(&ops, Some(PolicyContent::default()), |paths| {
        std::fs::create_dir_all(paths.cleanup_pending()).unwrap();
    });
    rig.daemon.resync(true);
    let s = status(&rig);
    assert!(
        !s.ok,
        "non-NotFound read error on marker must refuse admission"
    );
    assert!(
        s.reasons.iter().any(|r| r == "cleanup_marker_unreadable"),
        "expected cleanup_marker_unreadable, got {:?}",
        s.reasons
    );
    assert!(rig.paths.cleanup_pending().exists());

    // Case 2: corrupt marker content refuses admission and does not clear marker.
    let ops2 = host();
    ops2.host().links.retain(|l| l.name == "eth0");
    ops2.host().hide_sandbox_addresses = true;
    let mut rig2 = rig_with(&ops2, Some(PolicyContent::default()), |paths| {
        std::fs::write(paths.cleanup_pending(), b"corrupt-data\n").unwrap();
    });
    rig2.daemon.resync(true);
    let s2 = status(&rig2);
    assert!(!s2.ok, "corrupt cleanup marker must refuse admission");
    assert!(
        s2.reasons.iter().any(|r| r == "cleanup_marker_unreadable"),
        "expected cleanup_marker_unreadable, got {:?}",
        s2.reasons
    );
    assert!(rig2.paths.cleanup_pending().exists());
}

/// Quarantine evidence: the entry log carries the reason, the quarantines
/// counter and the attached taps, and the status counts quarantines for
/// `wssp host guard status`.
/// A cut without a current classification still shows the last applied
/// attached taps, so it is never miscounted as a portless quarantine.
#[test]
fn quarantine_entry_logs_reason_shape_and_counter_and_status_counts_it() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    assert!(status(&rig).ok);
    assert_eq!(status(&rig).counts.get("quarantines"), Some(&0));

    let (_, logs) = crate::logging::with_subscriber(
        crate::logging::LogFormat::Text,
        tracing_subscriber::EnvFilter::new("error,wssp=error"),
        || {
            ops.host().snapshot_fails = true;
            rig.daemon.resync(false);
            // Holding passes are not new quarantines: the counter must not move.
            rig.daemon.resync(false);
        },
    );
    let logs = String::from_utf8(logs).unwrap();
    assert!(
        logs.contains("guard quarantine: sandbox forwarding cut"),
        "{logs}"
    );
    assert!(logs.contains("reason=classification_failed"), "{logs}");
    assert!(logs.contains("quarantines_total=1"), "{logs}");
    assert!(logs.contains("path_established=false"), "{logs}");
    // The cut shape: the last applied admission's bridges with the taps that
    // were attached then (`tapa`/`tapb`, derived from the applied anti-spoof
    // allow set) — a classification_failed cut is attached, not portless.
    assert!(
        logs.contains("live_bridges=wsn-000000000a,wsn-000000000b,wsn-000000000c"),
        "{logs}"
    );
    assert!(logs.contains("current_shape=false"), "{logs}");
    assert!(
        logs.contains("attached_taps=wsn-000000000a/tapa,wsn-000000000b/tapb"),
        "{logs}"
    );

    // Holding passes do not re-enter quarantine (counter stays 1), and the
    // status counts the quarantine and names it.
    let s = status(&rig);
    assert_eq!(s.counts.get("quarantines"), Some(&1));
    assert_eq!(s.quarantined.as_deref(), Some("classification_failed"));

    // Recovery clears the live quarantine and keeps the counter.
    let (_, logs) = crate::logging::with_subscriber(
        crate::logging::LogFormat::Text,
        tracing_subscriber::EnvFilter::new("info"),
        || {
            ops.host().snapshot_fails = false;
            rig.daemon.resync(true);
        },
    );
    let logs = String::from_utf8(logs).unwrap();
    assert!(
        logs.contains("guard recovered: sandbox forwarding restored"),
        "{logs}"
    );
    assert!(logs.contains("quarantines_total=1"), "{logs}");

    let s = status(&rig);
    assert!(s.ok, "{:?}", s.reasons);
    assert_eq!(s.counts.get("quarantines"), Some(&1));
    assert!(s.counts["last_quarantine_ms"] <= s.counts["last_quarantine_ago_ms"]);
}

/// Correlation proof for the conntrack scope: every delete is bounded to the
/// sandbox /24s (from live addresses and the last-applied gateways) and never
/// touches the host's own uplink subnet — no beyond-scope deletion.
#[test]
fn conntrack_delete_scope_is_the_sandbox_subnets_only() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    assert!(ops.host().deletes == 0);

    ops.host().snapshot_fails = true;
    rig.daemon.resync(false);
    let deletes = ops.host().deletes;
    assert!(deletes >= 1, "the cleanup ran under the cut");
    for subnets in &ops.host().deleted_subnets {
        assert!(!subnets.is_empty());
        for net in subnets {
            let [a, b, c, _] = net.address().octets();
            assert_eq!((a, b), (10, 250), "sandbox subnets only: {net}");
            assert_ne!((a, b, c), (192, 0, 2), "never the host's own subnet");
        }
    }

    // Recovery confirms the delete and clears the obligation.
    ops.host().snapshot_fails = false;
    rig.daemon.resync(true);
    assert!(status(&rig).ok, "{:?}", status(&rig).reasons);
    assert!(!rig.daemon.cleanup_pending);
}

/// A reason change during one continuous cut is evidence, not a new
/// quarantine: the entry line is re-logged with the new reason while the
/// episode counter and its start time hold; a quarantine after recovery
/// counts the next episode.
#[test]
fn reason_change_while_quarantined_does_not_count_a_second_quarantine() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    assert!(status(&rig).ok, "{:?}", status(&rig).reasons);

    // Episode 1 enters with a failed classification.
    let (_, logs) = crate::logging::with_subscriber(
        crate::logging::LogFormat::Text,
        tracing_subscriber::EnvFilter::new("error,wssp=error"),
        || {
            ops.host().snapshot_fails = true;
            rig.daemon.resync(false);
        },
    );
    let logs = String::from_utf8(logs).unwrap();
    assert!(logs.contains("reason=classification_failed"), "{logs}");
    assert!(logs.contains("quarantines_total=1"), "{logs}");
    assert_eq!(status(&rig).counts.get("quarantines"), Some(&1));

    // Classification recovers but an unsupported packet path is found while
    // the cut still holds: a new entry line names the new reason, the counter
    // stays 1 and the episode clock is not reset.
    let (_, logs) = crate::logging::with_subscriber(
        crate::logging::LogFormat::Text,
        tracing_subscriber::EnvFilter::new("error,wssp=error"),
        || {
            ops.host().snapshot_fails = false;
            ops.host().uplink_clsact = true;
            rig.daemon.resync(false);
        },
    );
    let logs = String::from_utf8(logs).unwrap();
    assert!(
        logs.contains("reason=unsupported_packet_path:tc_clsact:eth0"),
        "{logs}"
    );
    assert!(
        logs.contains("quarantines_total=1"),
        "a reason change during one cut is not a second quarantine: {logs}"
    );
    assert_eq!(status(&rig).counts.get("quarantines"), Some(&1));
    // The taps stay on record although the first pass already cut them off.
    assert!(logs.contains("attached_taps=wsn-000000000a/tapa"), "{logs}");

    // Recovery, then a second cut: the next episode counts.
    let (_, logs) = crate::logging::with_subscriber(
        crate::logging::LogFormat::Text,
        tracing_subscriber::EnvFilter::new("error,wssp=error"),
        || {
            ops.host().uplink_clsact = false;
            rig.daemon.resync(true);
            ops.host().snapshot_fails = true;
            rig.daemon.resync(false);
        },
    );
    let logs = String::from_utf8(logs).unwrap();
    assert!(
        logs.contains("quarantines_total=2"),
        "the quarantine after recovery is episode 2: {logs}"
    );
    let s = status(&rig);
    assert_eq!(s.counts.get("quarantines"), Some(&2));
    assert_eq!(s.quarantined.as_deref(), Some("classification_failed"));
}

/// An announced rebuild (a `raw.dnsmasq` PATCH) on an attached bridge: the
/// guard marks the bridge held, resyncs and answers only after the verified
/// cut — the held bridge is out of `live_bridges` and its tap is drop-all —
/// while every other bridge stays live. No fence, no conntrack delete: the
/// cut is the table, verified by readback.
#[test]
fn hold_bridge_cuts_only_that_bridge_and_answers_after_the_verified_cut() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    let bridge = LIVE[0];
    let ifindex = ops
        .host()
        .links
        .iter()
        .find(|link| link.name == bridge)
        .unwrap()
        .ifindex;

    rig.daemon
        .hold_bridge(
            bridge,
            Some(ifindex),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();

    assert!(ops.host().holding.contains(bridge));
    assert_eq!(ops.live(), LIVE[1..], "only the held bridge is cut");
    let gate = ops.host().bridge_gate.clone().unwrap();
    assert!(!gate.iter().any(|port| port == "tapa"), "{gate:?}");
    assert!(gate.iter().any(|port| port == "tapb"));
    let netdev = ops.host().netdev.clone().unwrap();
    let held_port = netdev.iter().find(|p| p.port == "tapa").unwrap();
    assert_eq!(held_port.allow, None, "the held tap forwards nothing");
    assert!(status(&rig).ok, "survivors stay healthy");
    assert_eq!(ops.host().deletes, 0, "no conntrack cleanup for a hold");
    assert!(ops.link_up("tapa"), "the fence never touches a hold");
    assert!(!all_sandbox_links_down(&ops));
}

/// Incomplete ACL chains on a held bridge are not foreign: each partial rule
/// set Incus produces during the rebuild excludes only that bridge.
#[test]
fn incomplete_acl_chains_on_a_held_bridge_are_not_foreign() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    let bridge = LIVE[0];
    let ifindex = ops
        .host()
        .links
        .iter()
        .find(|link| link.name == bridge)
        .unwrap()
        .ifindex;
    rig.daemon
        .hold_bridge(
            bridge,
            Some(ifindex),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();

    // Rebuild shapes: only the empty `acl` body remains; only the dispatch
    // chains were flushed (jumps gone); only the `acl` chains exist at all.
    for (label, ruleset) in [
        (
            "only_acl_body",
            incus_acl_group_for(bridge)
                .into_iter()
                .filter(|item| {
                    let chain = item
                        .pointer("/chain/name")
                        .or_else(|| item.pointer("/rule/chain"))
                        .and_then(Value::as_str);
                    chain == Some(&format!("acl.{bridge}"))
                })
                .collect::<Vec<_>>(),
        ),
        (
            "dispatch_flushed",
            incus_acl_group_for(bridge)
                .into_iter()
                .filter(|item| {
                    item.pointer("/rule/chain")
                        .and_then(Value::as_str)
                        .is_none()
                })
                .collect::<Vec<_>>(),
        ),
        ("all_chains_gone", Vec::new()),
    ] {
        ops.host().ruleset = ruleset;
        rig.daemon.resync(false);
        let s = status(&rig);
        assert!(s.ok, "{label}: {:?}", s.reasons);
        assert_eq!(s.quarantined, None, "{label}");
        assert_eq!(
            ops.live(),
            LIVE[1..],
            "{label}: the held bridge stays excluded"
        );
        assert!(
            s.reasons
                .contains(&format!("excluded_bridge:{bridge}:bridge_held")),
            "{label}: {:?}",
            s.reasons
        );
        assert!(
            !s.reasons
                .iter()
                .any(|r| r.contains("foreign_rules_in_incus_table")),
            "{label}: incompleteness is not foreign: {:?}",
            s.reasons
        );
    }
    assert_eq!(ops.host().deletes, 0);
    assert!(
        ops.link_up("tapa") && ops.link_up("tapb"),
        "no fence while the hold lasts"
    );

    // Release with the complete ACL group back: the bridge is re-admitted.
    ops.host().ruleset = Vec::new();
    ops.host().holding.remove(bridge);
    rig.daemon.release_bridge(
        bridge,
        Some(ifindex),
        Instant::now() + Duration::from_secs(5),
    );
    rig.daemon.resync(false);
    assert_eq!(ops.live(), LIVE);
    assert!(status(&rig).ok);
}

/// A positively foreign rule on a held bridge still quarantines the host at
/// once: the hold excuses incompleteness, never foreign rules.
#[test]
fn foreign_rule_on_a_held_bridge_quarantines_the_host() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    let bridge = LIVE[0];
    let ifindex = ops
        .host()
        .links
        .iter()
        .find(|link| link.name == bridge)
        .unwrap()
        .ifindex;
    rig.daemon
        .hold_bridge(
            bridge,
            Some(ifindex),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();

    // `iifname wt0 accept` in the held bridge's aclfwd. The fake's base
    // ACL items are omitted for this bridge, so `ruleset` fully controls
    // its ACL state.
    ops.host().omit_base_acl = Some(bridge);
    ops.host().ruleset = vec![
        json!({"chain":{"family":"inet","table":"incus","name":format!("aclfwd.{bridge}"),"hook":"forward","prio":0,"type":"filter","policy":"accept"}}),
        json!({"rule":{"family":"inet","table":"incus","chain":format!("aclfwd.{bridge}"),"expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"wt0"}},
            {"counter":{"packets":0,"bytes":0}},
            {"accept":null}
        ]}}),
    ];
    rig.daemon.resync(false);
    let s = status(&rig);
    assert!(!s.ok);
    assert_eq!(
        s.quarantined.as_deref(),
        Some(format!("foreign_rules_in_incus_table:inet/incus/aclfwd.{bridge}").as_str())
    );
    assert!(all_sandbox_links_down(&ops), "the fence is up");
    assert_eq!(ops.host().deletes, 1, "the cleanup ran under the cut");

    // A bare `return` in the held bridge's `acl` body quarantines too.
    rig = rig_with(&ops, Some(PolicyContent::default()), |_| {});
    rig.daemon.resync(true);
    ops.host().omit_base_acl = Some(bridge);
    let bridge = LIVE[0];
    let ifindex = ops
        .host()
        .links
        .iter()
        .find(|link| link.name == bridge)
        .unwrap()
        .ifindex;
    rig.daemon
        .hold_bridge(
            bridge,
            Some(ifindex),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
    ops.host().ruleset = vec![
        // The empty `acl.<bridge>` chain (NetworkSetup) with the rebuild's
        // injected bare `return` inside it.
        json!({"chain":{"family":"inet","table":"incus","name":format!("acl.{bridge}")}}),
        json!({"rule":{"family":"inet","table":"incus","chain":format!("acl.{bridge}"),"expr":[
            {"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":bridge}},
            {"return":null}
        ]}}),
    ];
    rig.daemon.resync(false);
    assert!(!status(&rig).ok);
    assert!(all_sandbox_links_down(&ops));
}

/// The same partial rule sets WITHOUT a hold keep quarantining the host, as
/// on main: the hold is the only tolerated rebuild window.
#[test]
fn incomplete_acl_chains_without_a_hold_still_quarantine() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    let bridge = LIVE[0];
    ops.host().omit_base_acl = Some(bridge);
    ops.host().ruleset = incus_acl_group_for(bridge)
        .into_iter()
        .filter(|item| {
            let chain = item
                .pointer("/chain/name")
                .or_else(|| item.pointer("/rule/chain"))
                .and_then(Value::as_str);
            chain == Some(&format!("acl.{bridge}"))
        })
        .collect();
    rig.daemon.resync(false);
    assert!(!status(&rig).ok);
    assert_eq!(
        status(&rig).quarantined.as_deref().unwrap(),
        format!(
            "foreign_rules_in_incus_table:inet/incus/aclfwd.{bridge},inet/incus/aclin.{bridge},inet/incus/aclout.{bridge}"
        )
        .as_str()
    );
    assert!(ops.live().is_empty());
}

/// A hold ends by itself: incomplete rules after the expiry quarantine the
/// host, and the kernel mark is swept so the next pass classifies normally.
#[test]
fn hold_expiry_with_incomplete_rules_quarantines_and_sweeps_the_mark() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    let bridge = LIVE[0];
    let ifindex = ops
        .host()
        .links
        .iter()
        .find(|link| link.name == bridge)
        .unwrap()
        .ifindex;
    // Hold it, then pretend the 30 s elapsed.
    rig.daemon
        .hold_bridge(
            bridge,
            Some(ifindex),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
    let (_, until) = rig.daemon.held_bridges.get(bridge).copied().unwrap();
    rig.daemon
        .held_bridges
        .insert(bridge.to_string(), (ifindex, until - HOLD_DURATION));

    ops.host().omit_base_acl = Some(bridge);
    ops.host().ruleset = incus_acl_group_for(bridge)
        .into_iter()
        .filter(|item| {
            let chain = item
                .pointer("/chain/name")
                .or_else(|| item.pointer("/rule/chain"))
                .and_then(Value::as_str);
            chain == Some(&format!("acl.{bridge}"))
        })
        .collect();
    rig.daemon.resync(false);
    assert!(
        !status(&rig).ok,
        "an expired hold with incomplete rules quarantines"
    );
    assert!(all_sandbox_links_down(&ops));
    assert!(
        !ops.host().holding.contains(bridge),
        "the kernel mark is swept at expiry"
    );
}

/// A guard restart during a hold keeps the bridge cut (the kernel mark
/// survives) and the new instance still expires the hold: the first pass
/// that sees the mark starts its clock.
#[test]
fn guard_restart_during_a_hold_keeps_the_cut_and_expires() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    let bridge = LIVE[0];
    let ifindex = ops
        .host()
        .links
        .iter()
        .find(|link| link.name == bridge)
        .unwrap()
        .ifindex;
    rig.daemon
        .hold_bridge(
            bridge,
            Some(ifindex),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
    assert_eq!(ops.live(), LIVE[1..]);
    ops.host().omit_base_acl = Some(bridge);
    ops.host().ruleset = incus_acl_group_for(bridge)
        .into_iter()
        .filter(|item| {
            let chain = item
                .pointer("/chain/name")
                .or_else(|| item.pointer("/rule/chain"))
                .and_then(Value::as_str);
            chain == Some(&format!("acl.{bridge}"))
        })
        .collect();

    // Restart: the new instance adopts the mark from the kernel alias on the first pass and
    // keeps the bridge excluded (incomplete rules, but held).
    let mut restarted = rig_with(&ops, Some(PolicyContent::default()), |_| {});
    restarted.daemon.resync(true);
    assert!(status(&restarted).ok, "{:?}", status(&restarted).reasons);
    assert_eq!(ops.live(), LIVE[1..]);
    assert!(
        ops.host().holding.contains(bridge),
        "the mark survives the restart"
    );

    // The adopted hold expires after this instance's own 30 s.
    assert!(restarted.daemon.held_bridges.contains_key(bridge));
    let (_, until) = restarted.daemon.held_bridges.get(bridge).copied().unwrap();
    restarted
        .daemon
        .held_bridges
        .insert(bridge.to_string(), (ifindex, until - HOLD_DURATION));
    restarted.daemon.resync(false);
    assert!(!status(&restarted).ok, "the adopted hold still expires");
    assert!(
        !ops.host().holding.contains(bridge),
        "the mark is swept at the adopted expiry"
    );
}

/// A late hold or release for a replaced bridge (a different ifindex) does
/// nothing: the new incarnation is not cut, and the stale mark is left for
/// the bridge's own lifecycle.
#[test]
fn late_hold_or_release_for_a_replaced_bridge_does_nothing() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    let bridge = LIVE[0];
    let ifindex = ops
        .host()
        .links
        .iter()
        .find(|link| link.name == bridge)
        .unwrap()
        .ifindex;

    // A hold pinned to the old incarnation is refused.
    assert!(
        rig.daemon
            .hold_bridge(
                bridge,
                Some(ifindex + 5),
                Instant::now() + Duration::from_secs(5)
            )
            .is_err()
    );
    assert!(
        !ops.host().holding.contains(bridge),
        "no mark without a verified cut"
    );
    assert_eq!(ops.live(), LIVE);

    // Marked, then the bridge is replaced (fresh ifindex): a late release
    // for the old incarnation leaves the new one's mark alone.
    rig.daemon
        .hold_bridge(
            bridge,
            Some(ifindex),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
    assert!(ops.host().holding.contains(bridge));
    {
        let mut host = ops.host();
        let replacement = host.links.iter_mut().find(|l| l.name == bridge).unwrap();
        replacement.ifindex += 100;
    }
    rig.daemon.release_bridge(
        bridge,
        Some(ifindex),
        Instant::now() + Duration::from_secs(5),
    );
    assert!(
        ops.host().holding.contains(bridge),
        "a stale release must not clear a different incarnation's mark"
    );
    // The next pass starts the new incarnation's own 30 s, which then ends.
    rig.daemon.resync(false);
    assert!(ops.host().holding.contains(bridge));
    let ifindex = ifindex + 100;
    let (_, until) = rig.daemon.held_bridges.get(bridge).copied().unwrap();
    rig.daemon
        .held_bridges
        .insert(bridge.to_string(), (ifindex, until - HOLD_DURATION));
    rig.daemon.resync(false);
    assert!(!ops.host().holding.contains(bridge), "expiry sweeps it");
}

/// The periodic passes never extend a hold: a lost release ends 30 s after
/// the hold began.
#[test]
fn passes_during_a_hold_keep_its_deadline() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    let bridge = LIVE[0];
    let ifindex = link_ifindex(&ops, bridge);
    let soon = || Instant::now() + Duration::from_secs(5);
    rig.daemon
        .hold_bridge(bridge, Some(ifindex), soon())
        .unwrap();
    let held = rig.daemon.held_bridges.get(bridge).copied();
    assert!(held.is_some());
    rig.daemon.resync(true);
    rig.daemon.resync(false);
    assert_eq!(rig.daemon.held_bridges.get(bridge).copied(), held);
}

/// One bridge's hold ending, or its bridge going away, leaves another
/// bridge's hold alone.
#[test]
fn an_ended_hold_leaves_other_holds_alone() {
    let ops = host();
    let mut rig = rig(&ops);
    rig.daemon.resync(true);
    let (due, active) = (LIVE[0], LIVE[1]);
    let soon = || Instant::now() + Duration::from_secs(5);
    for bridge in [due, active] {
        let ifindex = link_ifindex(&ops, bridge);
        rig.daemon
            .hold_bridge(bridge, Some(ifindex), soon())
            .unwrap();
    }
    let (ifindex, until) = rig.daemon.held_bridges.get(due).copied().unwrap();
    rig.daemon
        .held_bridges
        .insert(due.to_string(), (ifindex, until - HOLD_DURATION));
    rig.daemon.resync(false);
    assert!(!ops.host().holding.contains(due), "the due hold ended");
    assert!(ops.host().holding.contains(active), "the other hold stays");
    assert!(ops.live().iter().any(|bridge| bridge == due));
    assert!(!ops.live().iter().any(|bridge| bridge == active));

    // The held bridge is deleted without a release: its entry goes too.
    ops.host().links.retain(|link| link.name != active);
    rig.daemon.resync(false);
    assert!(rig.daemon.held_bridges.is_empty());
}

fn link_ifindex(ops: &FakeOps, name: &str) -> u64 {
    ops.host()
        .links
        .iter()
        .find(|link| link.name == name)
        .unwrap()
        .ifindex
}
