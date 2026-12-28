//! `wssp-guard __wssp-guard`: the root guard service loop.
//!
//! On any event (route/address/link monitor, nftables monitor, root-file
//! change, deployment push) or every 5 s: read routes (all tables), links,
//! addresses, the full ruleset and qdiscs plus the root file; classify;
//! compile; apply the whole table in one `nft -f -` transaction; read it
//! back and compare semantically; publish status. The periodic pass always
//! re-applies, which renews the dead-man; event passes re-apply only when
//! the inputs changed and otherwise just verify the readback (so our own
//! apply events cannot loop).
//!
//! Any failure in that sequence quarantines:
//!
//! 1. the same table with `live_bridges` empty, applied and read back;
//! 2. a conntrack cleanup OBLIGATION for the sandbox subnets, retried on
//!    every pass until confirmed under the verified quarantine table — a
//!    delete followed by a SUCCESSFUL filtered readback that lists zero
//!    entries (forwarding is never restored while it is owed);
//! 3. the FENCE — every `wsn-*` bridge and port taken administratively down
//!    and read back — whenever the table alone cannot guarantee the cut:
//!    the supported packet path is not established by a current
//!    classification (a finding such as an XDP/tc redirect that never meets
//!    netfilter, a dead monitor or a failed classification — raised BEFORE
//!    the cleanup is attempted), an unverified quarantine table, or an
//!    unconfirmed cleanup.
//!
//! Forwarding comes back only from a CURRENT healthy classification: the
//! cleanup confirmed, the live table applied and verified, then the fenced
//! links (recorded by name and ifindex in `fenced.json` before they went
//! down) brought back up and read back. A restart never replays an older
//! table: the kernel table stays as the previous instance left it (its
//! dead-man keeps expiring) until the new instance classifies the node.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use sandbox_runtime::guard::anti_spoof::{
    AntiSpoofPort, compile_bridge_gate, compile_bridge_gate_set_refresh, compile_netdev,
    compile_netdev_in_place_update, sandbox_guest_ipv4, verify_bridge_gate_readback,
    verify_netdev_readback,
};
use sandbox_runtime::guard::ceiling::EgressCeiling;
use sandbox_runtime::guard::net::Ipv4Net;
use sandbox_runtime::guard::net::protected4;
use sandbox_runtime::guard::path::{
    ExcludedBridge, FOREIGN_INCUS_REASON, HOST_FIREWALL_REASON, PathInputs, PathReport,
    RETIRING_BRIDGE_ALIAS, SandboxLink, sandbox_links,
};
use sandbox_runtime::guard::probe::{
    GuardGateway, GuardSourceState, GuardSourceStatus, GuardSources, GuardStatus,
};
use sandbox_runtime::guard::protocol::{
    ErrorCode, Handler, PolicyAnswer, Reply, Request, ServerConfig, SourcePolicy,
};
use sandbox_runtime::guard::ruleset::{
    GatewayPair, GuardInputs, ReadbackState, classify_readback, compile, compile_in_place_repair,
    compile_set_refresh,
};
use sandbox_runtime::guard::sources::{self, PolicyContent, Source, deny4, domain_union_fits};
use sandbox_runtime::guard::status::{new_instance_id, source_reason, source_status};
use sandbox_runtime::guard::{
    CHILD_TIMEOUT, GUARD_VERSION, LEASE, LIVE_TIMEOUT, RESYNC_INTERVAL, TABLE,
};

use super::paths::Paths;
use super::{GuardConfig, preflight, tools};

#[derive(Debug)]
enum Event {
    Changed,
    MonitorDied(&'static str),
    Pushed,
    RetireBridge {
        bridge: String,
        ifindex: Option<u64>,
        deadline: Instant,
        reply: mpsc::SyncSender<Reply>,
    },
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PersistedSource {
    content: PolicyContent,
}

struct Published {
    status: GuardStatus,
    policy: PolicyAnswer,
    /// The egress ceiling of the last healthy pass; `None` unless `status`
    /// is ok (`{"op":"ceiling"}` answers both from this one snapshot).
    ceiling: Option<EgressCeiling>,
}

pub(super) struct Shared {
    paths: Paths,
    /// Deployment source is written by the socket thread, read by the loop.
    deployment: Mutex<Source>,
    /// Serialize durable publication and its matching in-memory acceptance.
    publish: Mutex<()>,
    published: Mutex<Published>,
    events: Mutex<mpsc::Sender<Event>>,
}

fn source_policy(source: &Source) -> SourcePolicy {
    SourcePolicy {
        state: source.state.clone(),
        digest: source.last_valid.as_ref().map(PolicyContent::digest),
        domains: source.domains().to_vec(),
        cidrs: source.cidrs().len(),
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl Handler for Shared {
    fn handle(&self, request: Request) -> Reply {
        match request {
            Request::Status {} => Reply::Status {
                status: Box::new(lock(&self.published).status.clone()),
            },
            Request::Policy {} => Reply::Policy {
                policy: lock(&self.published).policy.clone(),
            },
            Request::Ceiling {} => {
                let published = lock(&self.published);
                Reply::Ceiling {
                    status: Box::new(published.status.clone()),
                    ceiling: published.ceiling.clone(),
                }
            }
            Request::RetireBridge { bridge, ifindex } => {
                if !sandbox_runtime::guard::anti_spoof::is_canonical_sandbox_bridge(&bridge) {
                    return Reply::error(ErrorCode::InvalidRequest, "invalid sandbox bridge");
                }
                let (reply, result) = mpsc::sync_channel(1);
                let timeout = Duration::from_secs(10);
                if lock(&self.events)
                    .send(Event::RetireBridge {
                        bridge,
                        ifindex,
                        deadline: Instant::now() + timeout,
                        reply,
                    })
                    .is_err()
                {
                    return Reply::error(ErrorCode::Internal, "guard loop is unavailable");
                }
                result.recv_timeout(timeout).unwrap_or_else(|_| {
                    Reply::error(ErrorCode::Timeout, "bridge retirement timed out")
                })
            }
            Request::PushDeployment {
                configured,
                entries,
            } => {
                if !configured && !entries.is_empty() {
                    return Reply::error(
                        ErrorCode::InvalidRequest,
                        "configured:false carries no entries",
                    );
                }
                let content = match sources::parse_entries(&entries) {
                    Ok(content) => content,
                    Err(err) => {
                        return Reply::Error {
                            code: ErrorCode::InvalidSource,
                            message: err.reason,
                            line: err.line,
                        };
                    }
                };
                let _publish = lock(&self.publish);
                // Durable first: a crash after the reply never loses it.
                if let Err(err) = persist_source(&self.paths.deployment_source(), &content) {
                    tracing::error!(error = %err, "cannot persist the deployment source");
                    return Reply::error(ErrorCode::Internal, "cannot persist the push");
                }
                let digest = content.digest();
                let state = {
                    let mut deployment = lock(&self.deployment);
                    deployment.accept(content, configured);
                    deployment.state.clone()
                };
                let _ = lock(&self.events).send(Event::Pushed);
                Reply::Pushed { digest, state }
            }
        }
    }
}

/// Write `bytes` durably: temp file in the same directory, fsync, rename,
/// fsync the directory.
pub(super) fn durable_write(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("path has no directory"))?;
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("guard"),
        new_instance_id()?
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)?;
    let result = (|| {
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)?;
        std::fs::File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn persist_source(path: &Path, content: &PolicyContent) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let body = serde_json::to_vec(&PersistedSource {
        content: content.clone(),
    })
    .map_err(std::io::Error::other)?;
    durable_write(path, &body, 0o600)
}

fn load_source(path: &Path) -> Option<PolicyContent> {
    let bytes = std::fs::read(path).ok()?;
    match serde_json::from_slice::<PersistedSource>(&bytes) {
        Ok(record) => Some(record.content),
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "ignoring an unreadable persisted source");
            None
        }
    }
}

/// Fingerprint of the root list and its directory (polled every second;
/// any change triggers a resync, so edits apply live).
fn root_fingerprint(path: &Path) -> Vec<i64> {
    let mut print = Vec::new();
    for p in [path.parent().unwrap_or(path), path] {
        match std::fs::symlink_metadata(p) {
            Ok(meta) => print.extend([
                meta.dev() as i64,
                meta.ino() as i64,
                meta.size() as i64,
                meta.mtime(),
                meta.mtime_nsec(),
                meta.ctime(),
                meta.ctime_nsec(),
                i64::from(meta.mode()),
                i64::from(meta.uid()),
            ]),
            Err(_) => print.push(-1),
        }
    }
    print
}

pub(super) struct Snapshot {
    pub(super) routes: serde_json::Value,
    pub(super) links: serde_json::Value,
    pub(super) addresses: serde_json::Value,
    pub(super) ruleset: serde_json::Value,
    pub(super) qdiscs: serde_json::Value,
}

fn read_snapshot() -> Result<Snapshot> {
    Ok(Snapshot {
        routes: tools::json(
            "ip",
            &["-j", "-4", "route", "show", "table", "all"],
            CHILD_TIMEOUT,
        )?,
        links: tools::json("ip", &["-j", "-d", "link", "show"], CHILD_TIMEOUT)?,
        addresses: tools::json("ip", &["-j", "-4", "addr", "show"], CHILD_TIMEOUT)?,
        ruleset: tools::json("nft", &["-j", "list", "ruleset"], CHILD_TIMEOUT)?,
        qdiscs: tools::json("tc", &["-j", "qdisc", "show"], CHILD_TIMEOUT)?,
    })
}

enum Classified {
    /// With the node's own addresses (for the egress ceiling).
    Healthy(GuardInputs, PathReport, Vec<Ipv4Net>),
    /// Packet-path findings: quarantine plus conntrack deletion.
    UnsupportedPath(GuardInputs, PathReport),
}

fn classify(
    snapshot: &Snapshot,
    deny: Vec<sandbox_runtime::guard::net::Ipv4Net>,
) -> Result<Classified> {
    let routes = sandbox_runtime::guard::routes::classify(&snapshot.routes)
        .map_err(anyhow::Error::msg)
        .context("route classification")?;
    let report = sandbox_runtime::guard::path::check(&PathInputs {
        ruleset: &snapshot.ruleset,
        links: &snapshot.links,
        addresses: &snapshot.addresses,
        qdiscs: &snapshot.qdiscs,
        uplinks: &routes.uplinks,
    })
    .map_err(anyhow::Error::msg)
    .context("packet-path check")?;
    let node4 = routes.node4;
    let inputs = GuardInputs {
        protected4: protected4().map_err(anyhow::Error::msg)?.to_vec(),
        scope4: routes.scope4,
        deny4: deny,
        uplinks: routes.uplinks,
        gateways: report.bridges.clone(),
        live_bridges: report.bridges.iter().map(|p| p.bridge.clone()).collect(),
        anti_spoof: report.anti_spoof.clone(),
    }
    .canonical();
    Ok(if report.findings.is_empty() {
        Classified::Healthy(inputs, report, node4)
    } else {
        Classified::UnsupportedPath(inputs, report)
    })
}

/// Host side effects of a resync. Behind a trait so the quarantine state
/// machine (cleanup obligation, fence, restart, foreign-rule repair) is
/// unit-tested without root (`daemon_tests.rs`); [`SystemOps`] is the only
/// production impl.
pub(super) trait Ops {
    fn snapshot(&self) -> Result<Snapshot>;
    /// Replace the whole `inet wssp_guard` table in one `nft -f -` transaction.
    fn apply(&self, inputs: &GuardInputs, live_timeout_secs: u64) -> Result<()>;
    /// Refresh `inet wssp_guard` sets in-place without emitting `NEW_TABLE`/`NEW_CHAIN`.
    fn apply_sets(&self, inputs: &GuardInputs, live_timeout_secs: u64) -> Result<()>;
    /// Flush and repopulate `inet wssp_guard` chains and sets in-place without
    /// emitting `NEW_TABLE`/`NEW_CHAIN`.
    fn apply_in_place_repair(&self, inputs: &GuardInputs, live_timeout_secs: u64) -> Result<()>;
    /// Semantic readback classification of the installed `inet wssp_guard` table.
    fn readback(&self, inputs: &GuardInputs) -> Result<ReadbackState>;
    /// Replace `table netdev wssp_guard` (per-tap anti-spoof) in one `nft -f -` transaction.
    fn apply_netdev(&self, ports: &[AntiSpoofPort]) -> Result<()>;
    /// Update `table netdev wssp_guard` rules in-place (when port chains are unchanged)
    /// without emitting `NEW_TABLE`/`NEW_CHAIN`.
    fn apply_netdev_in_place(&self, ports: &[AntiSpoofPort]) -> Result<()>;
    /// Semantic readback of `table netdev wssp_guard`.
    fn readback_netdev(&self, ports: &[AntiSpoofPort]) -> Result<()>;
    /// Replace `table bridge wssp_guard` (L2 unadmitted-port gate) in one transaction.
    fn apply_bridge_gate(&self, ports: &[AntiSpoofPort]) -> Result<()>;
    /// Refresh `bridge wssp_guard` `@admitted_ifindexes` in-place without `NEW_TABLE`/`NEW_CHAIN`.
    fn apply_bridge_gate_sets(&self, ports: &[AntiSpoofPort]) -> Result<()>;
    /// Semantic readback of `table bridge wssp_guard`.
    fn readback_bridge_gate(&self, ports: &[AntiSpoofPort]) -> Result<()>;
    /// The conntrack cleanup capability is present and works (ctnetlink).
    fn conntrack_probe(&self) -> Result<()>;
    /// Delete every conntrack entry whose original source is in `subnets`.
    /// `Ok` only means the delete did not report a definite error: conntrack
    /// exits 1 both for "nothing matched" and for operational failures, so
    /// a delete is never proof of cleanup on its own.
    fn conntrack_delete(&self, subnets: &[Ipv4Net]) -> Result<()>;
    /// Filtered readback: how many conntrack entries whose original source
    /// is in `subnets` remain. `Ok(0)` from a SUCCESSFUL listing is the only
    /// confirmation of cleanup; any listing failure is an error.
    fn conntrack_remaining(&self, subnets: &[Ipv4Net]) -> Result<usize>;
    /// `ip -j -4 addr show`.
    fn addresses(&self) -> Result<serde_json::Value>;
    /// `ip -j -d link show`.
    fn links(&self) -> Result<serde_json::Value>;
    /// `ip link set dev <name> up|down`.
    fn set_link(&self, name: &str, up: bool) -> Result<()>;
    /// Pin a detached bridge out of subsequent guard classifications.
    fn mark_bridge_retiring(&self, name: &str) -> Result<()>;
}

pub(super) struct SystemOps;

fn apply_nft_script(text: &str) -> Result<()> {
    let output = tools::run("nft", &["-f", "-"], Some(text.as_bytes()), CHILD_TIMEOUT)?;
    if !output.success {
        bail!("`nft -f -` failed: {}", output.stderr_line());
    }
    Ok(())
}

impl Ops for SystemOps {
    fn snapshot(&self) -> Result<Snapshot> {
        read_snapshot()
    }

    fn apply(&self, inputs: &GuardInputs, live_timeout_secs: u64) -> Result<()> {
        let text = compile(inputs, live_timeout_secs).map_err(anyhow::Error::msg)?;
        apply_nft_script(&text)
    }

    fn apply_sets(&self, inputs: &GuardInputs, live_timeout_secs: u64) -> Result<()> {
        let text = compile_set_refresh(inputs, live_timeout_secs).map_err(anyhow::Error::msg)?;
        apply_nft_script(&text)
    }

    fn apply_in_place_repair(&self, inputs: &GuardInputs, live_timeout_secs: u64) -> Result<()> {
        let text =
            compile_in_place_repair(inputs, live_timeout_secs).map_err(anyhow::Error::msg)?;
        apply_nft_script(&text)
    }

    fn readback(&self, inputs: &GuardInputs) -> Result<ReadbackState> {
        let output = tools::run(
            "nft",
            &["-j", "list", "table", "inet", TABLE],
            None,
            CHILD_TIMEOUT,
        )?;
        if !output.success {
            let err = output.stderr_line();
            if err.contains("No such file or directory") {
                return Ok(ReadbackState::StructuralDrift("guard table missing".into()));
            }
            bail!("`nft -j list table inet {TABLE}` failed: {err}");
        }
        let listing: serde_json::Value = serde_json::from_slice(&output.stdout)
            .with_context(|| format!("`nft -j list table inet {TABLE}` printed malformed JSON"))?;
        Ok(classify_readback(inputs, &listing))
    }

    fn apply_netdev(&self, ports: &[AntiSpoofPort]) -> Result<()> {
        let text = compile_netdev(ports).map_err(anyhow::Error::msg)?;
        apply_nft_script(&text)
    }

    fn apply_netdev_in_place(&self, ports: &[AntiSpoofPort]) -> Result<()> {
        let text = compile_netdev_in_place_update(ports).map_err(anyhow::Error::msg)?;
        apply_nft_script(&text)
    }

    fn readback_netdev(&self, ports: &[AntiSpoofPort]) -> Result<()> {
        let output = tools::run(
            "nft",
            &["-j", "list", "table", "netdev", TABLE],
            None,
            CHILD_TIMEOUT,
        )?;
        if !output.success {
            bail!(
                "`nft -j list table netdev {TABLE}` failed: {}",
                output.stderr_line()
            );
        }
        let listing: serde_json::Value =
            serde_json::from_slice(&output.stdout).with_context(|| {
                format!("`nft -j list table netdev {TABLE}` printed malformed JSON")
            })?;
        // nftables 1.0.9 omits `"dev"` in JSON listings for netdev chains; fall
        // back to the text listing to verify exact device bindings there.
        let needs_text = listing["nftables"].as_array().is_some_and(|items| {
            items.iter().any(|item| {
                item.get("chain")
                    .is_some_and(|chain| chain.get("dev").is_none() && chain.get("devs").is_none())
            })
        });
        let text_listing = if needs_text {
            let text_out = tools::run(
                "nft",
                &["list", "table", "netdev", TABLE],
                None,
                CHILD_TIMEOUT,
            )?;
            if !text_out.success {
                bail!(
                    "`nft list table netdev {TABLE}` failed: {}",
                    text_out.stderr_line()
                );
            }
            Some(String::from_utf8_lossy(&text_out.stdout).into_owned())
        } else {
            None
        };
        verify_netdev_readback(ports, &listing, text_listing.as_deref()).map_err(anyhow::Error::msg)
    }

    fn apply_bridge_gate(&self, ports: &[AntiSpoofPort]) -> Result<()> {
        let text = compile_bridge_gate(ports).map_err(anyhow::Error::msg)?;
        apply_nft_script(&text)
    }

    fn apply_bridge_gate_sets(&self, ports: &[AntiSpoofPort]) -> Result<()> {
        let text = compile_bridge_gate_set_refresh(ports).map_err(anyhow::Error::msg)?;
        apply_nft_script(&text)
    }

    fn readback_bridge_gate(&self, ports: &[AntiSpoofPort]) -> Result<()> {
        let output = tools::run(
            "nft",
            &["-j", "list", "table", "bridge", TABLE],
            None,
            CHILD_TIMEOUT,
        )?;
        if !output.success {
            bail!(
                "`nft -j list table bridge {TABLE}` failed: {}",
                output.stderr_line()
            );
        }
        let listing: serde_json::Value =
            serde_json::from_slice(&output.stdout).with_context(|| {
                format!("`nft -j list table bridge {TABLE}` printed malformed JSON")
            })?;
        verify_bridge_gate_readback(ports, &listing).map_err(anyhow::Error::msg)
    }

    fn conntrack_probe(&self) -> Result<()> {
        if !tools::available("conntrack") {
            bail!(CONNTRACK_UNAVAILABLE);
        }
        // `-C` reads the table counter over ctnetlink: proves the module
        // and the capability without dumping the table.
        let output = tools::run("conntrack", &["-C"], None, CHILD_TIMEOUT)?;
        if !output.success {
            bail!("`conntrack -C` failed: {}", output.stderr_line());
        }
        Ok(())
    }

    /// ctnetlink delete of every conntrack entry touching a sandbox subnet in
    /// either direction (original source/destination subnet plus pinned `.2`
    /// guest reply source/destination for NAT/DNAT flows).
    fn conntrack_delete(&self, subnets: &[Ipv4Net]) -> Result<()> {
        if subnets.is_empty() {
            return Ok(());
        }
        if !tools::available("conntrack") {
            bail!(CONNTRACK_UNAVAILABLE);
        }
        for net in subnets {
            for args in conntrack_filter_args(net) {
                let mut argv = vec!["-D", "-f", "ipv4"];
                argv.extend(args.iter().map(String::as_str));
                let output = tools::run("conntrack", &argv, None, CHILD_TIMEOUT)?;
                // Exit 1 is ambiguous (nothing matched, or an operational
                // error): tolerated here, settled by `conntrack_remaining`.
                if !output.success && output.code != Some(1) {
                    bail!(
                        "conntrack delete for `{net}` failed: {}",
                        output.stderr_line()
                    );
                }
            }
        }
        Ok(())
    }

    /// `conntrack -L` across the same bi-directional filters: exits 0 on a
    /// successful dump (also when empty) and prints one entry per line.
    fn conntrack_remaining(&self, subnets: &[Ipv4Net]) -> Result<usize> {
        if subnets.is_empty() {
            return Ok(0);
        }
        if !tools::available("conntrack") {
            bail!(CONNTRACK_UNAVAILABLE);
        }
        let mut remaining = 0;
        for net in subnets {
            for args in conntrack_filter_args(net) {
                let mut argv = vec!["-L", "-f", "ipv4"];
                argv.extend(args.iter().map(String::as_str));
                let output = tools::run("conntrack", &argv, None, CHILD_TIMEOUT)?;
                if !output.success {
                    bail!(
                        "conntrack readback for `{net}` failed: {}",
                        output.stderr_line()
                    );
                }
                remaining += String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .filter(|line| !line.trim().is_empty())
                    .count();
            }
        }
        Ok(remaining)
    }

    fn addresses(&self) -> Result<serde_json::Value> {
        tools::json("ip", &["-j", "-4", "addr", "show"], CHILD_TIMEOUT)
    }

    fn links(&self) -> Result<serde_json::Value> {
        tools::json("ip", &["-j", "-d", "link", "show"], CHILD_TIMEOUT)
    }

    fn set_link(&self, name: &str, up: bool) -> Result<()> {
        let state = if up { "up" } else { "down" };
        let output = tools::run(
            "ip",
            &["link", "set", "dev", name, state],
            None,
            CHILD_TIMEOUT,
        )?;
        if !output.success {
            bail!(
                "`ip link set dev {name} {state}` failed: {}",
                output.stderr_line()
            );
        }
        Ok(())
    }
    fn mark_bridge_retiring(&self, name: &str) -> Result<()> {
        let output = tools::run(
            "ip",
            &["link", "set", "dev", name, "alias", RETIRING_BRIDGE_ALIAS],
            None,
            CHILD_TIMEOUT,
        )?;
        anyhow::ensure!(
            output.success,
            "cannot mark sandbox bridge retiring: {}",
            output.stderr_line()
        );
        Ok(())
    }
}

const CONNTRACK_UNAVAILABLE: &str = "conntrack_unavailable";
const FOREIGN_RULE_WINDOW: Duration = Duration::from_secs(60);
const FOREIGN_RULE_QUARANTINE_THRESHOLD: usize = 3;
const MODIFIER_FRESHNESS: Duration = Duration::from_secs(15);
const MAX_DEVICE_RACE_RETRIES: usize = 3;

/// Bounded tolerance for a transient-shaped (rebuild-shaped) incomplete Incus
/// ACL group on a canonical sandbox bridge with an attached tap. While a
/// bridge is in this state it forwards nothing (excluded fail-closed:
/// `missing_incus_acl`, drop-all netdev for its taps, not in
/// `live_bridges`/the bridge gate). Only after this many fresh-snapshot
/// rechecks — or [`REBUILD_MAX_WINDOW`], whichever comes first — does the
/// daemon escalate to today's host quarantine (`foreign_rules_in_incus_table`),
/// because a normal Incus ACL rebuild finishes well within one resync.
const REBUILD_MAX_RETRIES: usize = MAX_DEVICE_RACE_RETRIES;
/// Wall-clock cap for the same escalation: bounded by construction even if
/// resyncs are triggered back-to-back by monitor events.
const REBUILD_MAX_WINDOW: Duration = Duration::from_secs(30);

enum ApplyOutcome {
    Verified,
    /// Persistent foreign-rule tampering in `inet wssp_guard`: quarantine and
    /// fence links instead of fighting the external process in a loop.
    ForeignRulesQuarantine(String),
    /// A sandbox tap disappeared or was replaced between snapshot and netdev
    /// apply: take a fresh snapshot and retry cleanly without quarantining
    /// unrelated surviving sandboxes.
    RetryDeviceRace,
}

enum AdmitResult {
    Done(Option<Vec<String>>),
    RetryDeviceRace,
}

/// `-s <address> --mask-src <mask>` for an original-source subnet filter.
fn source_filter(net: &Ipv4Net) -> (String, String) {
    let mask = std::net::Ipv4Addr::from(if net.prefix() == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(net.prefix()))
    });
    (net.address().to_string(), mask.to_string())
}

/// Bi-directional conntrack filter arguments for one sandbox subnet: covers
/// original-source, original-destination, and (for `/24` sandbox subnets) the
/// pinned `.2` guest address in NAT reply tuples (`-r` reply-src, `-q` reply-dst).
fn conntrack_filter_args(net: &Ipv4Net) -> Vec<Vec<String>> {
    let (address, mask) = source_filter(net);
    let mut filters = vec![
        vec![
            "-s".into(),
            address.clone(),
            "--mask-src".into(),
            mask.clone(),
        ],
        vec!["-d".into(), address, "--mask-dst".into(), mask],
    ];
    if net.prefix() == 24 {
        let guest_ip = sandbox_guest_ipv4(net.address()).to_string();
        filters.push(vec!["-r".into(), guest_ip.clone()]);
        filters.push(vec!["-q".into(), guest_ip]);
    }
    filters
}

fn same_port_identities(a: &[AntiSpoofPort], b: &[AntiSpoofPort]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(x, y)| x.port == y.port && x.ifindex == y.ifindex)
}

fn is_device_not_found(err: &anyhow::Error) -> bool {
    let text = format!("{err:#}");
    text.contains("No such file or directory")
        || text.contains("No such device")
        || text.contains("device not found")
}

/// Why a pass cannot admit forwarding.
struct Refusal {
    reason: String,
    /// The current (healthy-shaped) inputs, when classification got that far.
    base: Option<GuardInputs>,
    report: Option<PathReport>,
    /// A CURRENT classification established that sandbox packets traverse
    /// the guard's table (no packet-path finding). When it did not — a
    /// finding (XDP/tc redirect, offload), a dead monitor, a failed
    /// classification — the table cannot be relied on to cut running
    /// traffic, so the fence is mandatory.
    path_established: bool,
}

impl Refusal {
    /// A refusal before (or without) a current classification: the packet
    /// path is unknown.
    fn unknown_path(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            base: None,
            report: None,
            path_established: false,
        }
    }
}

fn same_link(a: &SandboxLink, b: &SandboxLink) -> bool {
    a.name == b.name && a.ifindex == b.ifindex
}

#[derive(serde::Serialize, serde::Deserialize)]
struct FenceRecord {
    links: Vec<SandboxLink>,
}

fn load_fence(path: &Path) -> Vec<SandboxLink> {
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    match serde_json::from_slice::<FenceRecord>(&bytes) {
        Ok(record) => record.links,
        Err(err) => {
            tracing::error!(path = %path.display(), error = %err, "unreadable fence record; links it named stay down until an operator brings them up");
            Vec::new()
        }
    }
}

const CLEANUP_PENDING_HEADER: &str = "# cleanup-pending-v2";

enum CleanupMarkerState {
    Absent,
    Loaded(std::collections::BTreeSet<Ipv4Net>),
    /// The marker failed to read with a non-NotFound error or contained
    /// corrupt/unparseable scope: stay fail-closed and never clear or overwrite
    /// until the persisted scope is recovered.
    Unreadable,
}

fn load_cleanup_pending(path: &Path) -> CleanupMarkerState {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return CleanupMarkerState::Absent;
        }
        Err(err) => {
            tracing::error!(
                path = %path.display(),
                error = %err,
                "cannot read cleanup-pending record; refusing admission until recovered"
            );
            return CleanupMarkerState::Unreadable;
        }
    };
    if bytes.trim_ascii() == b"1" {
        // Legacy v1 marker without persisted subnet list: keep pending so
        // current subnets are swept before admission.
        return CleanupMarkerState::Loaded(std::collections::BTreeSet::new());
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        tracing::error!(
            path = %path.display(),
            "non-UTF-8 cleanup-pending record; refusing admission until recovered"
        );
        return CleanupMarkerState::Unreadable;
    };
    let mut lines = text.lines();
    if lines.next() != Some(CLEANUP_PENDING_HEADER) {
        tracing::error!(
            path = %path.display(),
            "invalid cleanup-pending record header; refusing admission until recovered"
        );
        return CleanupMarkerState::Unreadable;
    }
    let mut subnets = std::collections::BTreeSet::new();
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(net) = Ipv4Net::parse_cidr(trimmed) else {
            tracing::error!(
                path = %path.display(),
                entry = trimmed,
                "unparseable subnet in cleanup-pending record; refusing admission until recovered"
            );
            return CleanupMarkerState::Unreadable;
        };
        subnets.insert(net);
    }
    CleanupMarkerState::Loaded(subnets)
}

fn format_cleanup_pending(subnets: &std::collections::BTreeSet<Ipv4Net>) -> String {
    let mut out = String::from(CLEANUP_PENDING_HEADER);
    out.push('\n');
    for net in subnets {
        out.push_str(&net.to_string());
        out.push('\n');
    }
    out
}

fn subnets_from_inputs(inputs: &GuardInputs) -> Vec<Ipv4Net> {
    inputs
        .gateways
        .iter()
        .filter_map(|g| {
            let [a, b, c, _] = g.gateway.octets();
            Ipv4Net::new(std::net::Ipv4Addr::new(a, b, c, 0), 24)
        })
        .collect()
}

pub(super) struct Daemon {
    shared: Arc<Shared>,
    ops: Box<dyn Ops>,
    instance_id: String,
    boot_id: String,
    generation: u64,
    repairs: u64,
    foreign_rule_repairs_total: u64,
    foreign_rule_repairs: Vec<Instant>,
    foreign_rule_quarantine: Option<(Instant, String)>,
    last_nft_modifier: Arc<Mutex<Option<(String, Instant)>>>,
    root: Source,
    last_applied: Option<GuardInputs>,
    last_good_report: Option<PathReport>,
    /// The egress ceiling of the table verified by the last healthy pass;
    /// cleared by every quarantine.
    ceiling: Option<EgressCeiling>,
    verified_ns: Option<u64>,
    lease_ns: Option<u64>,
    monitor_failed: Option<&'static str>,
    quarantine_reason: Option<String>,
    /// Total quarantine episodes since this guard process started (each entry
    /// into quarantine, not the repeated passes that hold it; a reason change
    /// during one continuous cut re-logs the entry line for evidence but does
    /// not count a second quarantine).
    quarantines_total: u64,
    /// When the most recent quarantine began (kept after recovery so the
    /// status can report how long ago the last cut happened).
    quarantine_started_at: Option<Instant>,
    /// True while no quarantine holds (the last one was lifted by a healthy
    /// pass); false from quarantine entry to recovery.
    quarantine_recovered: bool,
    /// Duration of the last cut, frozen at recovery.
    quarantine_duration_ms: Option<u64>,
    /// A conntrack cleanup is owed: set on every quarantine entry, retried
    /// on every pass, cleared only by a confirmed delete under a verified
    /// quarantine table. Forwarding is never restored while it is owed.
    cleanup_pending: bool,
    /// Union of all sandbox `/24` subnets that still owe confirmed conntrack
    /// delete + readback (persisted durably in `cleanup-pending` so a bridge
    /// disappearing before retry/restart cannot silently drop its flows).
    cleanup_subnets: std::collections::BTreeSet<Ipv4Net>,
    /// True when an existing `cleanup-pending` marker could not be read or
    /// parsed: blocks cleanup confirmation and marker overwrite until recovered.
    cleanup_scope_unreadable: bool,
    /// Last observed sandbox `/24` subnets from snapshots/addresses, so a
    /// quarantine triggered while `addresses()` fails still persists scope.
    last_known_subnets: std::collections::BTreeSet<Ipv4Net>,
    cleanup_error: Option<&'static str>,
    /// Sandbox links this guard took administratively down (persisted in
    /// `fenced.json` BEFORE they go down). Brought back up only after a
    /// current healthy classification and a verified live table.
    fenced: Vec<SandboxLink>,
    /// Canonical sandbox bridges currently excluded for a transient-shaped
    /// (rebuild-shaped) incomplete Incus ACL group, with the first sighting,
    /// the number of fresh-snapshot sightings and whether the escalation was
    /// already logged. Fail-closed by construction: the bridge is missing from
    /// `live_bridges`/`gateways` and its taps get drop-all `netdev` chains
    /// while it is tracked here.
    rebuilding_bridges: BTreeMap<String, RebuildingBridge>,
}

/// A canonical sandbox bridge whose Incus ACL group looked rebuilt-in-progress
/// (transient-shaped incompleteness, no positively-foreign rule). Everything
/// is bounded: after [`REBUILD_MAX_RETRIES`] failed fresh-snapshot rechecks —
/// or [`REBUILD_MAX_WINDOW`] since `first_seen`, whichever comes first — the
/// daemon escalates to today's host quarantine (`foreign_rules_in_incus_table`
/// with fence and conntrack flush). The bridge itself is excluded fail-closed
/// by the classification from the FIRST sighting, so nothing ever forwards
/// through it while it is tracked here.
#[derive(Debug, Clone)]
struct RebuildingBridge {
    first_seen: Instant,
    /// Sightings so far (the first pass included), one per fresh snapshot.
    retries: usize,
    /// The host-quarantine escalation was already logged for this episode.
    escalated: bool,
}

impl Daemon {
    pub(super) fn new(
        shared: Arc<Shared>,
        ops: Box<dyn Ops>,
        instance_id: String,
        boot_id: String,
        root: Source,
    ) -> Self {
        // Older guards persisted `applied.json` and replayed it on start;
        // a historical healthy table must never be re-installed (it would
        // reopen forwarding that a quarantine cut). The kernel table is
        // left exactly as the previous instance installed it.
        let _ = std::fs::remove_file(shared.paths.state_dir().join("applied.json"));
        let fenced = load_fence(&shared.paths.fenced());
        let (marker_present, cleanup_subnets, cleanup_scope_unreadable) =
            match load_cleanup_pending(&shared.paths.cleanup_pending()) {
                CleanupMarkerState::Absent => (false, std::collections::BTreeSet::new(), false),
                CleanupMarkerState::Loaded(subnets) => (true, subnets, false),
                CleanupMarkerState::Unreadable => (true, std::collections::BTreeSet::new(), true),
            };
        let cleanup_pending = !fenced.is_empty() || marker_present;
        Self {
            // A previous instance fenced links or left a durable cleanup
            // marker: conntrack cleanup must be confirmed before admission.
            cleanup_pending,
            cleanup_subnets,
            cleanup_scope_unreadable,
            last_known_subnets: std::collections::BTreeSet::new(),
            fenced,
            shared,
            ops,
            instance_id,
            boot_id,
            generation: 0,
            repairs: 0,
            foreign_rule_repairs_total: 0,
            foreign_rule_repairs: Vec::new(),
            foreign_rule_quarantine: None,
            last_nft_modifier: Arc::new(Mutex::new(None)),
            root,
            last_applied: None,
            last_good_report: None,
            ceiling: None,
            verified_ns: None,
            lease_ns: None,
            monitor_failed: None,
            quarantine_reason: None,
            quarantines_total: 0,
            quarantine_started_at: None,
            quarantine_recovered: true,
            quarantine_duration_ms: None,
            cleanup_error: None,
            rebuilding_bridges: BTreeMap::new(),
        }
    }

    fn refresh_root(&mut self) {
        let read = sources::read_root_file(&self.shared.paths.root_blocklist(), 0);
        match sources::root_state(read) {
            Ok(content) => {
                let changed = self.root.last_valid.as_ref() != Some(&content);
                self.root.accept_root_file(content.clone());
                if changed
                    && let Err(err) = persist_source(&self.shared.paths.root_source(), &content)
                {
                    tracing::warn!(error = %err, "cannot persist the root source");
                }
            }
            Err(state) => {
                if self.root.state != state {
                    tracing::warn!(
                        state = state.label(),
                        "root egress blocklist is not usable; keeping the last valid list"
                    );
                }
                self.root.reject(state);
            }
        }
    }

    fn recent_nft_modifier(&self) -> Option<String> {
        let guard = lock(&self.last_nft_modifier);
        guard.as_ref().and_then(|(proc_name, at)| {
            (at.elapsed() <= MODIFIER_FRESHNESS).then(|| proc_name.clone())
        })
    }

    fn foreign_rule_reason(process: Option<&str>) -> String {
        match process {
            Some(name) if !name.is_empty() => format!("foreign_rules_in_guard_table:{name}"),
            _ => "foreign_rules_in_guard_table".to_string(),
        }
    }

    /// Escalation reason for a canonical sandbox bridge whose Incus ACL group
    /// stayed transient-shaped incomplete past the bounded rebuild window:
    /// today's host quarantine (`foreign_rules_in_incus_table`), fence and
    /// conntrack flush included, because incompleteness that outlives a normal
    /// rebuild is treated as tampering.
    fn rebuilding_escalation_reason(path: &PathReport) -> String {
        format!(
            "{FOREIGN_INCUS_REASON}:{}",
            path.rebuilding_incus_chains.join(",")
        )
    }

    /// Whether any tracked rebuild-shaped incompleteness has exhausted its
    /// bound: more than [`REBUILD_MAX_RETRIES`] fresh-snapshot rechecks after
    /// the first sighting, or [`REBUILD_MAX_WINDOW`] elapsed since it was
    /// first seen — whichever comes first. The per-bridge entries are updated
    /// by `evaluate` on every pass; each `resync` attempt takes a fresh full
    /// snapshot, so persistence across these retries is real, not a stale read.
    fn rebuilding_bridges_exhausted(&self) -> bool {
        self.rebuilding_bridges.values().any(|entry| {
            // `entry.retries` counts sightings (the first pass included), so
            // the rechecks completed so far are sightings minus one. The
            // in-call recheck loop runs at most REBUILD_MAX_RETRIES extra
            // attempts, so the bound must trip on the last of them (not one
            // AFTER it, which no pass would ever reach).
            entry.retries.saturating_sub(1) >= REBUILD_MAX_RETRIES
                || Instant::now().saturating_duration_since(entry.first_seen) >= REBUILD_MAX_WINDOW
        })
    }

    /// Classify the CURRENT node. `Ok` only when forwarding may be admitted.
    /// The packet path is classified first, so every later refusal knows
    /// whether the quarantine table alone can cut running traffic.
    fn evaluate(
        &mut self,
        deployment: &Source,
    ) -> Result<(GuardInputs, PathReport, Vec<Ipv4Net>), Box<Refusal>> {
        if let Some(name) = self.monitor_failed {
            // Without the monitors a redirect installed between passes goes
            // unseen: the path is not established.
            return Err(Box::new(Refusal::unknown_path(format!(
                "monitor_failed:{name}"
            ))));
        }
        let deny = deny4(&self.root, deployment);
        let (inputs, path, node4) = match self.ops.snapshot().and_then(|s| classify(&s, deny)) {
            Err(err) => {
                tracing::error!(error = %format!("{err:#}"), "classification failed");
                return Err(Box::new(Refusal::unknown_path("classification_failed")));
            }
            Ok(Classified::UnsupportedPath(inputs, path)) => {
                self.last_known_subnets = path.sandbox_subnets.iter().copied().collect();
                return Err(Box::new(Refusal {
                    reason: format!("unsupported_packet_path:{}", path.findings.join(",")),
                    base: Some(inputs),
                    report: Some(path),
                    path_established: false,
                }));
            }
            Ok(Classified::Healthy(inputs, path, node4)) => {
                self.last_known_subnets = path.sandbox_subnets.iter().copied().collect();
                (inputs, path, node4)
            }
        };
        for chain in &path.off_path_incus_chains {
            if self
                .last_good_report
                .as_ref()
                .is_none_or(|last| !last.off_path_incus_chains.contains(chain))
            {
                tracing::warn!(%chain, "tolerating off-path foreign verdict in Incus base chain");
            }
        }
        for chain in &path.detached_incus_chains {
            tracing::debug!(%chain, "tolerating incomplete Incus ACL for a detached sandbox bridge");
        }
        // A canonical sandbox bridge with an attached tap whose ACL group is
        // transient-shaped incomplete (Incus `NetworkClear` + rebuild): never
        // quarantine on this snapshot alone. Track the finding per bridge and
        // tolerate the pass — the affected bridge is ALREADY cut fail-closed
        // by this classification (excluded with `missing_incus_acl`: not in
        // `live_bridges`/`gateways`, drop-all `netdev` for its taps), so only
        // that bridge forwards nothing while survivors stay live. Require a
        // FRESH full snapshot (the retry loop in `resync`) to re-report the
        // same incompleteness — links and ruleset are captured together, so a
        // tap that only just appeared cannot skew the classification — and
        // escalate to today's host quarantine (fence + conntrack) only when
        // the incompleteness persists beyond the bounded retries/window.
        // Anything positively-foreign is in `foreign_incus_chains` and
        // quarantines immediately below. Nothing is filtered by bridge name:
        // the shape alone decides.
        let mut rebuilding_retries: BTreeMap<String, usize> = BTreeMap::new();
        if !path.rebuilding_incus_chains.is_empty() {
            let now = Instant::now();
            let mut bridges: BTreeSet<String> = BTreeSet::new();
            for chain in &path.rebuilding_incus_chains {
                // `inet/incus/<kind>.<bridge>`
                if let Some((_, bridge)) = chain.rsplit_once('.') {
                    bridges.insert(bridge.to_string());
                }
            }
            for bridge in &bridges {
                let chains = path.rebuilding_incus_chains.join(",");
                let tap_attached = path.anti_spoof.iter().any(|p| &p.bridge == bridge);
                let entry = self
                    .rebuilding_bridges
                    .entry(bridge.clone())
                    .or_insert_with(|| {
                        // Warn once per transition into the suspect state.
                        tracing::warn!(
                            bridge = %bridge,
                            chains = %chains,
                            tap_attached,
                            retries = 0usize,
                            "sandbox bridge Incus ACL group looks like a rebuild in \
                             progress; bridge stays cut, re-checking with a fresh snapshot"
                        );
                        RebuildingBridge {
                            first_seen: now,
                            retries: 0,
                            escalated: false,
                        }
                    });
                entry.retries = entry.retries.saturating_add(1);
                if entry.retries > 1 {
                    tracing::debug!(
                        bridge = %bridge,
                        chains = %chains,
                        tap_attached,
                        retries = entry.retries - 1,
                        elapsed_ms =
                            now.saturating_duration_since(entry.first_seen).as_millis() as u64,
                        "sandbox bridge Incus ACL group still incomplete after recheck; \
                         bridge stays cut"
                    );
                }
                rebuilding_retries.insert(bridge.clone(), entry.retries);
            }
            // Forget bridges whose incompleteness is gone this pass.
            self.rebuilding_bridges
                .retain(|bridge, _| rebuilding_retries.contains_key(bridge));
        } else {
            self.rebuilding_bridges.clear();
        }
        if !path.foreign_incus_chains.is_empty() {
            self.rebuilding_bridges.clear();
            return Err(Box::new(Refusal {
                reason: format!(
                    "{FOREIGN_INCUS_REASON}:{}",
                    path.foreign_incus_chains.join(",")
                ),
                base: Some(inputs),
                report: Some(path),
                path_established: false,
            }));
        }
        if !path.rebuilding_incus_chains.is_empty() {
            // The affected bridges are already cut fail-closed by the
            // classification (excluded with `missing_incus_acl`, drop-all
            // netdev), and `resync` re-checks these with fresh snapshots,
            // escalating to the host quarantine once the bound is exhausted —
            // no conntrack is flushed either way. But a rebuilding pass
            // returns `Ok` THROUGH the shared gates below: an active
            // foreign-rule tamper cooldown, an unusable deny source or a
            // missing conntrack capability must refuse fail-closed exactly as
            // a healthy pass does (an early `Ok` here would admit survivors
            // during the cooldown and with `source.last_valid = None`).
            // Warn on the transitions only (first sighting, escalation), not
            // every pass.
            let retries = rebuilding_retries.values().copied().max().unwrap_or(0);
            tracing::debug!(
                chains = %path.rebuilding_incus_chains.join(","),
                retries,
                "tolerating incomplete Incus ACL group on excluded sandbox bridge(s)"
            );
        }
        if let Some((until, reason)) = self.foreign_rule_quarantine.clone()
            && Instant::now() < until
        {
            return Err(Box::new(Refusal {
                reason,
                base: Some(inputs),
                report: Some(path),
                path_established: false,
            }));
        }
        let refuse = |reason: String, inputs: GuardInputs, path: PathReport| {
            Box::new(Refusal {
                reason,
                base: Some(inputs),
                report: Some(path),
                path_established: true,
            })
        };
        // A source with no usable snapshot (never valid, nothing persisted)
        // is unknown content, not an empty deny set.
        for (name, source) in [("root", &self.root), ("deployment", deployment)] {
            if source.last_valid.is_none() {
                return Err(refuse(format!("source_unusable:{name}"), inputs, path));
            }
        }
        if let Err(err) = self.ops.conntrack_probe() {
            tracing::error!(error = %format!("{err:#}"), "conntrack cleanup capability missing");
            return Err(refuse(CONNTRACK_UNAVAILABLE.into(), inputs, path));
        }
        Ok((inputs, path, node4))
    }

    /// Cut sandbox forwarding: the quarantine table (empty `live_bridges`),
    /// the conntrack cleanup obligation, and — when the table alone cannot
    /// guarantee the cut — the link fence. `path_established` is true only
    /// when a current classification showed the supported packet path.
    fn quarantine(
        &mut self,
        reason: String,
        base: Option<GuardInputs>,
        path_established: bool,
        report: Option<&PathReport>,
    ) -> Vec<String> {
        let mut marker_failed = false;
        let mut scope_subnets: Vec<Ipv4Net> = self.last_known_subnets.iter().copied().collect();
        if let Some(base_inputs) = base.as_ref() {
            scope_subnets.extend(subnets_from_inputs(base_inputs));
        }
        if let Some(applied_inputs) = self.last_applied.as_ref() {
            scope_subnets.extend(subnets_from_inputs(applied_inputs));
        }
        if self.quarantine_reason.as_deref() != Some(reason.as_str()) {
            // The counter is per episode, tied to the same condition that
            // starts the episode clock: a reason change while the cut holds
            // re-logs the entry line (the new reason is evidence) but never
            // counts a second quarantine.
            if self.quarantine_recovered || self.quarantine_started_at.is_none() {
                self.quarantines_total += 1;
                self.quarantine_started_at = Some(Instant::now());
                self.quarantine_recovered = false;
                self.quarantine_duration_ms = None;
            }
            let started = self.quarantine_started_at.get_or_insert_with(Instant::now);
            // Without a current classification, the previous pass is the best
            // evidence there is; `current_shape` tells the two apart.
            let shape = base.as_ref().or(self.last_applied.as_ref());
            let live = shape.map(|i| i.live_bridges.join(",")).unwrap_or_default();
            // Every attached tap, also on an excluded bridge.
            let taps = shape
                .map(|i| {
                    i.anti_spoof
                        .iter()
                        .map(|p| format!("{}/{}", p.bridge, p.port))
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default();
            let current_report = report.or(self.last_good_report.as_ref());
            let excluded = current_report
                .map(|r| r.excluded.clone())
                .unwrap_or_default();
            let detached = current_report
                .map(|r| r.detached_incus_chains.clone())
                .unwrap_or_default();
            tracing::error!(
                %reason,
                quarantines_total = self.quarantines_total,
                elapsed_ms = started.elapsed().as_millis() as u64,
                path_established,
                current_shape = base.is_some(),
                live_bridges = %live,
                attached_taps = %taps,
                excluded_bridges = %excluded
                    .iter()
                    .map(|e| format!("{}:{}", e.bridge, e.reason))
                    .collect::<Vec<_>>()
                    .join(","),
                detached_incus_chains = %detached.join(","),
                "guard quarantine: sandbox forwarding cut"
            );
            // Every quarantine entry owes a crash-durable cleanup covering the
            // affected subnets: an established or offloaded flow must not
            // outlive the cut even if its bridge disappears before retry.
            if let Err(err) = self.set_cleanup_pending(true, &scope_subnets) {
                tracing::error!(error = %err, "cannot persist cleanup-pending marker");
                marker_failed = true;
            }
        } else if self.cleanup_pending
            && scope_subnets
                .iter()
                .any(|net| !self.cleanup_subnets.contains(net))
            && let Err(err) = self.set_cleanup_pending(true, &scope_subnets)
        {
            tracing::error!(error = %err, "cannot expand cleanup-pending marker");
            marker_failed = true;
        }
        let deployment = lock(&self.shared.deployment).clone();
        let mut inputs = base
            .or_else(|| self.last_applied.clone())
            .unwrap_or_else(|| GuardInputs {
                protected4: protected4().map(<[_]>::to_vec).unwrap_or_default(),
                ..GuardInputs::default()
            });
        inputs.deny4 = deny4(&self.root, &deployment);
        let quarantined = inputs.quarantined().canonical();
        let mut reasons = vec![reason.clone()];
        if marker_failed {
            reasons.push("cleanup_marker_failed".into());
        }
        // The fence is independent of the table and of conntrack: no XDP or
        // tc redirect, and no surviving (offloaded) flow, crosses a link
        // that is administratively down. With the path unknown (or when the
        // durable cleanup marker could not be persisted) it goes up FIRST.
        let mut fenced = false;
        if !path_established || marker_failed {
            self.fence(&mut reasons);
            fenced = true;
        }
        // Cut L2 traffic on sandbox bridges FIRST via `bridge wssp_guard`
        // (in-place set flush when intact -> zero `NEW_TABLE`/`NEW_CHAIN`).
        let bridge_ok = self
            .ops
            .readback_bridge_gate(&quarantined.anti_spoof)
            .is_ok()
            || self
                .ops
                .apply_bridge_gate_sets(&quarantined.anti_spoof)
                .and_then(|()| self.ops.readback_bridge_gate(&quarantined.anti_spoof))
                .is_ok()
            || self
                .ops
                .apply_bridge_gate(&quarantined.anti_spoof)
                .and_then(|()| self.ops.readback_bridge_gate(&quarantined.anti_spoof))
                .is_ok();
        // No dead-man to renew while quarantined: repair in-place where
        // possible so we never trigger NetBird's `NEW_TABLE`/`NEW_CHAIN`
        // monitor, and verify `bridge`, `inet` and `netdev` tables.
        let inet_ok = match self.ops.readback(&quarantined) {
            Ok(ReadbackState::Exact) => true,
            Ok(ReadbackState::SetsOnlyDrift(_)) => self
                .ops
                .apply_sets(&quarantined, LIVE_TIMEOUT.as_secs())
                .and_then(|()| match self.ops.readback(&quarantined)? {
                    ReadbackState::Exact => Ok(()),
                    other => bail!("quarantine set refresh mismatch: {other:?}"),
                })
                .is_ok(),
            Ok(ReadbackState::ForeignRules { .. }) => {
                // Continuing interference during quarantine extends the
                // quiet cooldown window so recovery never lifts prematurely.
                let now = Instant::now();
                self.foreign_rule_repairs
                    .retain(|t| now.saturating_duration_since(*t) <= FOREIGN_RULE_WINDOW);
                self.foreign_rule_repairs.push(now);
                self.foreign_rule_repairs_total += 1;
                if let Some((_, existing_reason)) = self.foreign_rule_quarantine.clone() {
                    self.foreign_rule_quarantine =
                        Some((now + FOREIGN_RULE_WINDOW, existing_reason));
                } else if self.foreign_rule_repairs.len() >= FOREIGN_RULE_QUARANTINE_THRESHOLD {
                    let process = self.recent_nft_modifier();
                    let q_reason = Self::foreign_rule_reason(process.as_deref());
                    self.foreign_rule_quarantine = Some((now + FOREIGN_RULE_WINDOW, q_reason));
                }
                self.ops
                    .apply_in_place_repair(&quarantined, LIVE_TIMEOUT.as_secs())
                    .and_then(|()| match self.ops.readback(&quarantined)? {
                        ReadbackState::Exact => Ok(()),
                        other => bail!("quarantine in-place repair mismatch: {other:?}"),
                    })
                    .is_ok()
            }
            Ok(ReadbackState::StructuralDrift(_)) | Err(_) => self
                .ops
                .apply(&quarantined, LIVE_TIMEOUT.as_secs())
                .and_then(|()| match self.ops.readback(&quarantined)? {
                    ReadbackState::Exact => Ok(()),
                    other => bail!("quarantine readback mismatch: {other:?}"),
                })
                .is_ok(),
        };
        let mut netdev_ports = quarantined.anti_spoof.clone();
        let can_netdev_in_place = self
            .last_applied
            .as_ref()
            .is_some_and(|prev| same_port_identities(&prev.anti_spoof, &netdev_ports));
        let netdev_ok = self.ops.readback_netdev(&netdev_ports).is_ok()
            || (can_netdev_in_place
                && self
                    .ops
                    .apply_netdev_in_place(&netdev_ports)
                    .and_then(|()| self.ops.readback_netdev(&netdev_ports))
                    .is_ok())
            || match self
                .ops
                .apply_netdev(&netdev_ports)
                .and_then(|()| self.ops.readback_netdev(&netdev_ports))
            {
                Ok(()) => true,
                Err(err) if is_device_not_found(&err) => {
                    // A tap may have vanished while entering quarantine:
                    // drop only ports confirmed absent from live links and
                    // retry so surviving ports still get verified drop-all.
                    if let Ok(live) = self
                        .ops
                        .links()
                        .and_then(|l| sandbox_links(&l).map_err(anyhow::Error::msg))
                    {
                        let filtered: Vec<AntiSpoofPort> = netdev_ports
                            .iter()
                            .filter(|p| {
                                live.iter().any(|l| {
                                    !l.bridge
                                        && l.name == p.port
                                        && (p.ifindex == 0 || l.ifindex == u64::from(p.ifindex))
                                })
                            })
                            .cloned()
                            .collect();
                        if filtered.len() != netdev_ports.len() {
                            netdev_ports = filtered;
                            self.ops
                                .apply_netdev(&netdev_ports)
                                .and_then(|()| self.ops.readback_netdev(&netdev_ports))
                                .is_ok()
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                }
                Err(_) => false,
            };
        let mut applied_quarantined = quarantined;
        applied_quarantined.anti_spoof = netdev_ports;
        let table_ok = bridge_ok && inet_ok && netdev_ok;
        if table_ok {
            self.last_applied = Some(applied_quarantined);
        } else {
            tracing::error!(
                bridge_ok,
                inet_ok,
                netdev_ok,
                "quarantine apply or readback failed"
            );
            reasons.push("quarantine_unverified".into());
        }
        if self.cleanup_pending {
            self.settle_cleanup(table_ok);
        }
        reasons.extend(self.cleanup_error.map(str::to_string));
        if !fenced && (!table_ok || self.cleanup_pending) {
            self.fence(&mut reasons);
        }
        self.quarantine_reason = Some(reason);
        self.ceiling = None;
        self.verified_ns = None;
        self.lease_ns = None;
        reasons
    }

    fn fence(&mut self, reasons: &mut Vec<String>) {
        match self.raise_fence() {
            Ok(()) => reasons.push(format!("fenced_links:{}", self.fenced.len())),
            Err(err) => {
                tracing::error!(error = %format!("{err:#}"), "quarantine fence not verified");
                reasons.push("fence_unverified".into());
            }
        }
    }

    /// One attempt at the owed conntrack cleanup. Only under a verified
    /// quarantine table: otherwise the next packet would recreate (and
    /// could re-offload) the entry.
    fn settle_cleanup(&mut self, table_ok: bool) {
        if self.cleanup_scope_unreadable {
            match load_cleanup_pending(&self.shared.paths.cleanup_pending()) {
                CleanupMarkerState::Loaded(subnets) => {
                    self.cleanup_subnets.extend(subnets);
                    self.cleanup_scope_unreadable = false;
                }
                CleanupMarkerState::Absent => {
                    self.cleanup_scope_unreadable = false;
                }
                CleanupMarkerState::Unreadable => {
                    self.cleanup_error = Some("cleanup_marker_unreadable");
                    return;
                }
            }
        }
        let result = if !table_ok {
            Err("conntrack_cleanup_blocked")
        } else {
            let subnets = self.ops.addresses().and_then(|listing| {
                sandbox_runtime::guard::path::sandbox_subnets(&listing).map_err(anyhow::Error::msg)
            });
            match subnets {
                Err(err) => {
                    tracing::error!(error = %format!("{err:#}"), "cannot read the sandbox subnets");
                    Err("conntrack_cleanup_failed")
                }
                Ok(current_subnets) => {
                    self.last_known_subnets = current_subnets.iter().copied().collect();
                    let mut target = self.cleanup_subnets.clone();
                    target.extend(current_subnets.iter().copied());
                    if target != self.cleanup_subnets
                        && let Err(err) = self.set_cleanup_pending(true, &current_subnets)
                    {
                        tracing::error!(error = %err, "cannot persist expanded cleanup-pending scope");
                        return self.cleanup_error = Some("cleanup_marker_failed");
                    }
                    let target_vec: Vec<Ipv4Net> = target.into_iter().collect();
                    self.ops
                        .conntrack_delete(&target_vec)
                        .map_err(|err| {
                            tracing::error!(error = %format!("{err:#}"), "conntrack delete failed");
                            if err.to_string() == CONNTRACK_UNAVAILABLE {
                                CONNTRACK_UNAVAILABLE
                            } else {
                                "conntrack_delete_failed"
                            }
                        })
                        // A delete that did not error is not proof (conntrack
                        // exits 1 for "nothing matched" and for operational
                        // errors alike): only a successful filtered readback of
                        // zero entries confirms the cleanup across both live
                        // and originally affected subnets.
                        .and_then(|()| match self.ops.conntrack_remaining(&target_vec) {
                            Ok(0) => Ok(()),
                            Ok(remaining) => {
                                tracing::error!(remaining, "conntrack entries survived the delete");
                                Err("conntrack_cleanup_unconfirmed")
                            }
                            Err(err) => {
                                tracing::error!(error = %format!("{err:#}"), "conntrack readback failed");
                                Err("conntrack_cleanup_unconfirmed")
                            }
                        })
                }
            }
        };
        match result {
            Ok(()) => {
                tracing::info!("quarantine conntrack cleanup confirmed");
                if let Err(err) = self.set_cleanup_pending(false, &[]) {
                    tracing::error!(error = %err, "cannot remove cleanup-pending marker");
                    self.cleanup_error = Some("cleanup_marker_failed");
                } else {
                    self.cleanup_error = None;
                }
            }
            Err(code) => self.cleanup_error = Some(code),
        }
    }

    fn set_cleanup_pending(
        &mut self,
        pending: bool,
        extra_subnets: &[Ipv4Net],
    ) -> std::io::Result<()> {
        let path = self.shared.paths.cleanup_pending();
        if pending {
            self.cleanup_pending = true;
            if self.cleanup_scope_unreadable {
                return Err(std::io::Error::other(
                    "existing cleanup-pending marker is unreadable; refusing to overwrite scope",
                ));
            }
            self.cleanup_subnets.extend(extra_subnets.iter().copied());
            self.cleanup_subnets
                .extend(self.last_known_subnets.iter().copied());
            if let Ok(listing) = self.ops.addresses()
                && let Ok(live) = sandbox_runtime::guard::path::sandbox_subnets(&listing)
            {
                self.cleanup_subnets.extend(live);
            }
            let body = format_cleanup_pending(&self.cleanup_subnets);
            durable_write(&path, body.as_bytes(), 0o600)?;
        } else {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
            self.cleanup_pending = false;
            self.cleanup_subnets.clear();
            self.cleanup_scope_unreadable = false;
        }
        Ok(())
    }

    fn live_taps_differ_from(&self, expected: &[AntiSpoofPort]) -> bool {
        let Ok(links) = self.ops.links() else {
            return false;
        };
        let Ok(live) = sandbox_links(&links) else {
            return false;
        };
        let live_ports: std::collections::BTreeSet<(String, u64)> = live
            .into_iter()
            .filter(|l| !l.bridge)
            .map(|l| (l.name, l.ifindex))
            .collect();
        let expected_ports: std::collections::BTreeSet<(String, u64)> = expected
            .iter()
            .map(|p| (p.port.clone(), u64::from(p.ifindex)))
            .collect();
        live_ports != expected_ports
    }

    fn persist_fence(&self) -> std::io::Result<()> {
        let path = self.shared.paths.fenced();
        if self.fenced.is_empty() {
            return match std::fs::remove_file(&path) {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err),
                _ => Ok(()),
            };
        }
        let body = serde_json::to_vec(&FenceRecord {
            links: self.fenced.clone(),
        })
        .map_err(std::io::Error::other)?;
        durable_write(&path, &body, 0o600)
    }

    /// Take every sandbox bridge and port administratively down, then read
    /// the links back: verified only when none is up. A down device has a
    /// noop qdisc (nothing transmits), `mirred` and XDP redirects refuse a
    /// down target, and the tun driver refuses guest writes to a down tap.
    fn raise_fence(&mut self) -> Result<()> {
        let targets = sandbox_links(&self.ops.links()?).map_err(anyhow::Error::msg)?;
        let mut added = false;
        for link in targets.iter().filter(|l| l.up) {
            if !self.fenced.iter().any(|f| same_link(f, link)) {
                self.fenced.push(link.clone());
                added = true;
            }
        }
        if added {
            self.fenced.sort();
            // Durable BEFORE the links go down, so a crash in between still
            // knows what to restore. A failed write never stops the fence.
            if let Err(err) = self.persist_fence() {
                tracing::error!(error = %err, "cannot persist the fence record");
            }
        }
        // Ports first (sorted), then bridges.
        for link in targets.iter().filter(|l| l.up) {
            if let Err(err) = self.ops.set_link(&link.name, false) {
                tracing::error!(link = %link.name, error = %format!("{err:#}"), "cannot take a sandbox link down");
            }
        }
        let after = sandbox_links(&self.ops.links()?).map_err(anyhow::Error::msg)?;
        if let Some(up) = after.iter().find(|l| l.up) {
            bail!("sandbox link `{}` is still up", up.name);
        }
        Ok(())
    }

    /// Restore the links this guard fenced (same name and ifindex; bridges
    /// before ports). Called only after a current healthy classification,
    /// a confirmed cleanup and a verified live table.
    fn lift_fence(&mut self) -> Result<()> {
        if self.fenced.is_empty() {
            return Ok(());
        }
        let current = sandbox_links(&self.ops.links()?).map_err(anyhow::Error::msg)?;
        let mut todo: Vec<&SandboxLink> = current
            .iter()
            .filter(|l| !l.up && self.fenced.iter().any(|f| same_link(f, l)))
            .collect();
        todo.sort_by_key(|l| (!l.bridge, l.name.clone()));
        for link in todo {
            self.ops.set_link(&link.name, true)?;
        }
        let after = sandbox_links(&self.ops.links()?).map_err(anyhow::Error::msg)?;
        if let Some(down) = after
            .iter()
            .find(|l| !l.up && self.fenced.iter().any(|f| same_link(f, l)))
        {
            bail!("fenced link `{}` did not come back up", down.name);
        }
        // Links that are gone (deleted VM, detached port) are dropped.
        self.fenced.clear();
        self.persist_fence().context("removing the fence record")?;
        tracing::info!("quarantine fence lifted: sandbox links restored");
        Ok(())
    }

    /// The runtime holds the sandbox lock. A kernel link alias survives
    /// guard restarts and keeps this incarnation excluded until Incus
    /// deletes the link. Incus creates a replacement with a fresh link.
    fn retire_bridge(
        &mut self,
        bridge: &str,
        ifindex: Option<u64>,
        deadline: Instant,
    ) -> Result<()> {
        let listing = self.ops.links()?;
        let links = sandbox_links(&listing).map_err(anyhow::Error::msg)?;
        let current = links.iter().find(|link| link.bridge && link.name == bridge);
        anyhow::ensure!(
            !listing
                .as_array()
                .into_iter()
                .flatten()
                .any(|link| link["master"] == bridge),
            "sandbox bridge still has an attached port"
        );
        if let Some(current) = current {
            anyhow::ensure!(Some(current.ifindex) == ifindex, "sandbox bridge changed");
            anyhow::ensure!(
                listing
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|link| link["ifname"] == bridge
                        && link
                            .pointer("/linkinfo/info_kind")
                            .is_some_and(|kind| kind == "bridge")),
                "sandbox network link is not a bridge"
            );
            anyhow::ensure!(Instant::now() < deadline, "bridge retirement expired");
            self.ops.mark_bridge_retiring(bridge)?;
        }
        self.resync(false);
        let cut = self
            .last_applied
            .as_ref()
            .context("no verified guard ruleset")?;
        anyhow::ensure!(
            !cut.live_bridges.iter().any(|name| name == bridge)
                && cut
                    .anti_spoof
                    .iter()
                    .all(|port| port.bridge != bridge || port.allow.is_none()),
            "sandbox bridge is still admitted"
        );
        anyhow::ensure!(
            self.ops.readback(cut)? == ReadbackState::Exact,
            "sandbox bridge cut is unverified"
        );
        self.ops.readback_bridge_gate(&cut.anti_spoof)
    }

    /// One pass. `renew` forces an apply (periodic dead-man renewal).
    pub(super) fn resync(&mut self, renew: bool) {
        self.refresh_root();
        let deployment = lock(&self.shared.deployment).clone();
        for attempt in 0..=MAX_DEVICE_RACE_RETRIES {
            let (quarantine, report) = match self.evaluate(&deployment) {
                Err(refusal) => (
                    Some(self.quarantine(
                        refusal.reason,
                        refusal.base,
                        refusal.path_established,
                        refusal.report.as_ref(),
                    )),
                    refusal.report,
                ),
                Ok((inputs, path, node4)) => {
                    // A transient-shaped incomplete Incus ACL group (an Incus
                    // ACL rebuild in progress) is tolerated fail-closed only
                    // for a bounded number of passes: every pass here takes a
                    // FRESH full snapshot (links + ruleset together, no
                    // tap-presence skew), so persistence means the rebuild
                    // never finished — escalate to the host quarantine.
                    if !path.rebuilding_incus_chains.is_empty()
                        && self.rebuilding_bridges_exhausted()
                    {
                        for (bridge, entry) in &self.rebuilding_bridges {
                            if !entry.escalated {
                                // Error once per escalation transition.
                                tracing::error!(
                                    bridge = %bridge,
                                    chains = %path.rebuilding_incus_chains.join(","),
                                    retries = entry.retries.saturating_sub(1),
                                    elapsed_ms = Instant::now()
                                        .saturating_duration_since(entry.first_seen)
                                        .as_millis() as u64,
                                    "incomplete Incus ACL group on a sandbox bridge \
                                     persisted past the rebuild window; quarantining the \
                                     host fail-closed"
                                );
                            }
                        }
                        for entry in self.rebuilding_bridges.values_mut() {
                            entry.escalated = true;
                        }
                        let reason = Self::rebuilding_escalation_reason(&path);
                        let quarantined = self.quarantine(reason, Some(inputs), false, Some(&path));
                        self.publish(Some(quarantined), Some(path), &deployment);
                        return;
                    }
                    // A rebuild-shaped incompleteness still within its bound:
                    // after applying this pass fail-closed, take a FRESH
                    // snapshot in this call (the RetryDeviceRace pattern).
                    let still_rebuilding = !path.rebuilding_incus_chains.is_empty();
                    match self.admit(
                        inputs.clone(),
                        &path,
                        node4.clone(),
                        renew,
                        attempt < MAX_DEVICE_RACE_RETRIES,
                    ) {
                        AdmitResult::RetryDeviceRace => {
                            tracing::info!(
                                attempt = attempt + 1,
                                "sandbox tap changed during anti-spoof apply; retrying fresh snapshot"
                            );
                            continue;
                        }
                        AdmitResult::Done(Some(q)) => (Some(q), Some(path)),
                        // Verified admit while a bridge is rebuild-shaped
                        // incomplete: re-check with a fresh snapshot NOW
                        // instead of waiting for the next monitor event /
                        // periodic backstop (a millisecond rebuild would
                        // otherwise leave the sandbox cut for seconds). The
                        // pass above already cut the bridge fail-closed; the
                        // next pass exits via the exhausted bound above
                        // (host quarantine) or re-admits once complete.
                        AdmitResult::Done(None)
                            if still_rebuilding
                                && !self.rebuilding_bridges_exhausted()
                                && attempt < MAX_DEVICE_RACE_RETRIES =>
                        {
                            tracing::debug!(
                                attempt = attempt + 1,
                                "sandbox bridge ACL group still rebuilding; re-checking with a fresh snapshot"
                            );
                            continue;
                        }
                        AdmitResult::Done(None) => (None, Some(path)),
                    }
                }
            };
            self.publish(quarantine, report, &deployment);
            return;
        }
    }

    /// A current healthy classification: settle an owed cleanup (still
    /// under quarantine), apply and verify the live table, lift the fence.
    fn admit(
        &mut self,
        inputs: GuardInputs,
        path: &PathReport,
        node4: Vec<Ipv4Net>,
        renew: bool,
        allow_device_retry: bool,
    ) -> AdmitResult {
        if self.cleanup_pending {
            let reason = self
                .quarantine_reason
                .clone()
                .unwrap_or_else(|| "conntrack_cleanup_pending".into());
            // `inputs` is a current healthy classification: the path is
            // established, only the owed cleanup holds the cut.
            let reasons = self.quarantine(reason, Some(inputs.clone()), true, Some(path));
            if self.cleanup_pending {
                return AdmitResult::Done(Some(reasons));
            }
            // If foreign rules were observed during cleanup and extended the
            // cooldown, stay quarantined rather than lifting the fence.
            if let Some((until, q_reason)) = self.foreign_rule_quarantine.clone()
                && Instant::now() < until
            {
                let reasons = self.quarantine(q_reason, Some(inputs), false, Some(path));
                return AdmitResult::Done(Some(reasons));
            }
        }
        match self.apply_and_verify(&inputs, renew, allow_device_retry) {
            Ok(ApplyOutcome::Verified) => {}
            Ok(ApplyOutcome::RetryDeviceRace) => return AdmitResult::RetryDeviceRace,
            Ok(ApplyOutcome::ForeignRulesQuarantine(reason)) => {
                let reasons = self.quarantine(reason, Some(inputs), false, Some(path));
                return AdmitResult::Done(Some(reasons));
            }
            Err(err) => {
                tracing::error!(error = %format!("{err:#}"), "apply or readback failed");
                // Fail closed with `path_established: false` if cleanup is owed
                // (e.g. cleanup-marker persistence failed before repair).
                let path_ok = !self.cleanup_pending;
                let reasons =
                    self.quarantine("readback_failed".into(), Some(inputs), path_ok, Some(path));
                return AdmitResult::Done(Some(reasons));
            }
        }
        if let Err(err) = self.lift_fence() {
            tracing::error!(error = %format!("{err:#}"), "cannot lift the quarantine fence");
            self.ceiling = None;
            self.verified_ns = None;
            self.lease_ns = None;
            return AdmitResult::Done(Some(vec!["fence_restore_failed".into()]));
        }
        if self.quarantine_reason.take().is_some() {
            let quarantined_ms = self
                .quarantine_started_at
                .map(|s| s.elapsed().as_millis() as u64)
                .unwrap_or_default();
            self.quarantine_duration_ms = Some(quarantined_ms);
            self.quarantine_recovered = true;
            tracing::info!(
                quarantines_total = self.quarantines_total,
                quarantined_ms,
                "guard recovered: sandbox forwarding restored"
            );
        }
        self.cleanup_error = None;
        self.ceiling = Some(EgressCeiling::new(&inputs, node4));
        self.generation += 1;
        self.last_good_report = Some(path.clone());
        AdmitResult::Done(None)
    }

    fn sync_bridge_gate(&self, ports: &[AntiSpoofPort]) -> Result<()> {
        if self.ops.readback_bridge_gate(ports).is_ok() {
            return Ok(());
        }
        if self
            .ops
            .apply_bridge_gate_sets(ports)
            .and_then(|()| self.ops.readback_bridge_gate(ports))
            .is_ok()
        {
            return Ok(());
        }
        self.ops.apply_bridge_gate(ports)?;
        self.ops.readback_bridge_gate(ports)
    }

    fn apply_and_verify(
        &mut self,
        inputs: &GuardInputs,
        renew: bool,
        allow_device_retry: bool,
    ) -> Result<ApplyOutcome> {
        let unchanged = self.last_applied.as_ref() == Some(inputs);
        let ensure_exact = |ops: &dyn Ops, inputs: &GuardInputs| -> Result<()> {
            match ops.readback(inputs)? {
                ReadbackState::Exact => Ok(()),
                other => bail!("inet readback mismatch after apply: {other:?}"),
            }
        };

        // 1. Install and verify `table netdev wssp_guard` BEFORE admitting any
        //    port in `table bridge wssp_guard` or `table inet wssp_guard`.
        if self.ops.readback_netdev(&inputs.anti_spoof).is_err() {
            let repaired = unchanged && !renew;
            let can_in_place = self
                .last_applied
                .as_ref()
                .is_some_and(|prev| same_port_identities(&prev.anti_spoof, &inputs.anti_spoof));
            let netdev_res = if can_in_place {
                self.ops
                    .apply_netdev_in_place(&inputs.anti_spoof)
                    .and_then(|()| self.ops.readback_netdev(&inputs.anti_spoof))
                    .or_else(|_| {
                        self.ops
                            .apply_netdev(&inputs.anti_spoof)
                            .and_then(|()| self.ops.readback_netdev(&inputs.anti_spoof))
                    })
            } else {
                self.ops
                    .apply_netdev(&inputs.anti_spoof)
                    .and_then(|()| self.ops.readback_netdev(&inputs.anti_spoof))
            };
            if let Err(err) = netdev_res {
                if allow_device_retry && is_device_not_found(&err) {
                    return Ok(ApplyOutcome::RetryDeviceRace);
                }
                return Err(err);
            }
            if repaired {
                self.repairs += 1;
                tracing::warn!("netdev anti-spoof table was missing or altered; re-applied");
            }
        }

        // 2. Admit ONLY ports whose `netdev` anti-spoof chain is now verified
        //    in `table bridge wssp_guard` (in-place set refresh when intact).
        if self.ops.readback_bridge_gate(&inputs.anti_spoof).is_err() {
            let repaired = unchanged && !renew;
            let set_res = self
                .ops
                .apply_bridge_gate_sets(&inputs.anti_spoof)
                .and_then(|()| self.ops.readback_bridge_gate(&inputs.anti_spoof));
            if let Err(set_err) = set_res {
                // If a tap vanished or changed ifindex between netdev verify
                // and bridge readback, retry a fresh snapshot without
                // recreating `bridge wssp_guard` or quarantining survivors.
                if allow_device_retry
                    && (is_device_not_found(&set_err)
                        || self.live_taps_differ_from(&inputs.anti_spoof))
                {
                    return Ok(ApplyOutcome::RetryDeviceRace);
                }
                if let Err(err) = self
                    .ops
                    .apply_bridge_gate(&inputs.anti_spoof)
                    .and_then(|()| self.ops.readback_bridge_gate(&inputs.anti_spoof))
                {
                    if allow_device_retry
                        && (is_device_not_found(&err)
                            || self.live_taps_differ_from(&inputs.anti_spoof))
                    {
                        return Ok(ApplyOutcome::RetryDeviceRace);
                    }
                    return Err(err);
                }
            }
            if repaired {
                self.repairs += 1;
                tracing::warn!("bridge port-gate table was missing or altered; re-applied");
            }
        }

        // 3. Verify/update `table inet wssp_guard` (in-place for dead-man
        //    renewals, set drift, and foreign-rule repairs).
        match self.ops.readback(inputs)? {
            ReadbackState::Exact => {
                // Renew live_bridges dead-man in-place only when there are live
                // bridges; an idle host with verified tables needs zero nft writes.
                if renew && !inputs.live_bridges.is_empty() {
                    self.ops.apply_sets(inputs, LIVE_TIMEOUT.as_secs())?;
                    ensure_exact(self.ops.as_ref(), inputs)?;
                }
            }
            ReadbackState::SetsOnlyDrift(reason) => {
                let repaired = unchanged && !renew;
                self.ops.apply_sets(inputs, LIVE_TIMEOUT.as_secs())?;
                ensure_exact(self.ops.as_ref(), inputs)?;
                if repaired {
                    self.repairs += 1;
                    tracing::warn!(%reason, "guard table sets were altered; refreshed in-place");
                }
            }
            ReadbackState::ForeignRules {
                chains,
                extra_rules,
            } => {
                let now = Instant::now();
                self.foreign_rule_repairs
                    .retain(|t| now.saturating_duration_since(*t) <= FOREIGN_RULE_WINDOW);
                self.foreign_rule_repairs.push(now);
                self.foreign_rule_repairs_total += 1;
                let process = self.recent_nft_modifier();
                let reason = Self::foreign_rule_reason(process.as_deref());
                let hint = match process.as_deref() {
                    Some("netbird") => {
                        "set NB_SKIP_NFTABLES_CHECK=true in netbird.service so NetBird does not insert rules into foreign nftables tables"
                    }
                    _ => {
                        "configure external firewall/VPN managers (for NetBird: NB_SKIP_NFTABLES_CHECK=true) not to mutate `inet wssp_guard`"
                    }
                };
                tracing::warn!(
                    process = process.as_deref().unwrap_or("unknown"),
                    chains = %chains.join(","),
                    extra_rule_count = extra_rules.len(),
                    recent_count = self.foreign_rule_repairs.len(),
                    %hint,
                    "foreign rules detected in `inet wssp_guard`; cutting forwarding, repairing chains in-place, and verifying conntrack cleanup"
                );
                if self.foreign_rule_quarantine.is_some()
                    || self.foreign_rule_repairs.len() >= FOREIGN_RULE_QUARANTINE_THRESHOLD
                {
                    let q_reason = if process.is_some() {
                        reason
                    } else if let Some((_, existing)) = &self.foreign_rule_quarantine {
                        existing.clone()
                    } else {
                        reason
                    };
                    tracing::error!(
                        reason = %q_reason,
                        recent_count = self.foreign_rule_repairs.len(),
                        %hint,
                        "repeated foreign rules in `inet wssp_guard`; quarantining to stop tampering loop"
                    );
                    self.foreign_rule_quarantine =
                        Some((now + FOREIGN_RULE_WINDOW, q_reason.clone()));
                    return Ok(ApplyOutcome::ForeignRulesQuarantine(q_reason));
                }
                // Persist a crash-durable cleanup obligation (with the full
                // affected subnet scope) BEFORE cutting and repairing; if
                // persistence fails, abort fail-closed before erasing the
                // foreign-rule evidence.
                let mut repair_subnets = subnets_from_inputs(inputs);
                if let Ok(listing) = self.ops.addresses()
                    && let Ok(live) = sandbox_runtime::guard::path::sandbox_subnets(&listing)
                {
                    repair_subnets.extend(live);
                }
                self.set_cleanup_pending(true, &repair_subnets).context(
                    "persisting durable cleanup-pending marker before foreign-rule repair",
                )?;
                let cut = inputs.quarantined().canonical();
                self.sync_bridge_gate(&cut.anti_spoof)?;
                self.ops
                    .apply_in_place_repair(&cut, LIVE_TIMEOUT.as_secs())?;
                ensure_exact(self.ops.as_ref(), &cut)?;
                let current_subnets = self.ops.addresses().and_then(|listing| {
                    sandbox_runtime::guard::path::sandbox_subnets(&listing)
                        .map_err(anyhow::Error::msg)
                })?;
                let mut target_subnets = self.cleanup_subnets.clone();
                target_subnets.extend(current_subnets);
                if !target_subnets.is_empty() {
                    let target_vec: Vec<Ipv4Net> = target_subnets.into_iter().collect();
                    self.ops.conntrack_delete(&target_vec)?;
                    let remaining = self.ops.conntrack_remaining(&target_vec)?;
                    if remaining > 0 {
                        bail!("conntrack cleanup after foreign rules left {remaining} entries");
                    }
                }
                self.set_cleanup_pending(false, &[])
                    .context("clearing cleanup-pending marker after confirmed conntrack cleanup")?;
                // Restore admitted ports and `live_bridges` in-place (zero NEW_TABLE/NEW_CHAIN).
                self.sync_bridge_gate(&inputs.anti_spoof)?;
                self.ops.apply_sets(inputs, LIVE_TIMEOUT.as_secs())?;
                ensure_exact(self.ops.as_ref(), inputs)?;
                self.repairs += 1;
            }
            ReadbackState::StructuralDrift(reason) => {
                let repaired = unchanged && !renew;
                self.ops.apply(inputs, LIVE_TIMEOUT.as_secs())?;
                ensure_exact(self.ops.as_ref(), inputs)?;
                if repaired {
                    self.repairs += 1;
                    tracing::warn!(%reason, "guard table was missing or altered; re-applied");
                }
            }
        }
        // Only clear an expired foreign-rule quarantine once fresh readback is clean.
        if self
            .foreign_rule_quarantine
            .as_ref()
            .is_some_and(|(until, _)| Instant::now() >= *until)
        {
            self.foreign_rule_quarantine = None;
        }
        self.last_applied = Some(inputs.clone());
        let now = boottime_ns()?;
        self.verified_ns = Some(now);
        self.lease_ns = Some(now + LEASE.as_nanos() as u64);
        Ok(ApplyOutcome::Verified)
    }

    fn publish(
        &mut self,
        quarantine: Option<Vec<String>>,
        report: Option<PathReport>,
        deployment: &Source,
    ) {
        let applied = self.last_applied.clone().unwrap_or_default();
        let mut reasons = Vec::new();
        let quarantined = quarantine.as_ref().map(|r| r[0].clone());
        if let Some(q) = quarantine {
            reasons.extend(q);
        }
        for (name, source) in [("root", &self.root), ("deployment", deployment)] {
            reasons.extend(source_reason(name, source));
        }
        if !domain_union_fits(&self.root, deployment) {
            reasons.push("domain_blocklist_too_large".into());
        }
        let current = report.as_ref().or(self.last_good_report.as_ref());
        let excluded: Vec<ExcludedBridge> = current.map(|r| r.excluded.clone()).unwrap_or_default();
        // A host firewall that drops `wsn-*` traffic leaves every new
        // sandbox without DHCP/DNS: unhealthy (no new sandboxes), never a
        // quarantine (it cannot let a packet skip the guard).
        let host_firewall: Vec<String> =
            current.map(|r| r.host_firewall.clone()).unwrap_or_default();
        if !host_firewall.is_empty() {
            reasons.push(format!(
                "{HOST_FIREWALL_REASON}:{}",
                host_firewall.join(",")
            ));
        }
        // Excluded bridges are reported, never fatal for the others.
        reasons.extend(
            excluded
                .iter()
                .map(|e| format!("excluded_bridge:{}:{}", e.bridge, e.reason)),
        );
        let fits = domain_union_fits(&self.root, deployment);
        // Counters, not a new status field: older readers refuse unknown
        // fields and would treat this guard as unreachable.
        let ago_ms = self
            .quarantine_started_at
            .map(|started| started.elapsed().as_millis() as usize);
        let last_ms = self
            .quarantine_duration_ms
            .map_or(ago_ms.unwrap_or_default(), |ms| ms as usize);
        let counts = [
            ("protected4", applied.protected4.len()),
            ("scope4", applied.scope4.len()),
            ("deny4", applied.deny4.len()),
            ("uplinks", applied.uplinks.len()),
            ("gateways", applied.gateways.len()),
            ("live_bridges", applied.live_bridges.len()),
            ("anti_spoof_ports", applied.anti_spoof.len()),
            ("excluded_bridges", excluded.len()),
            ("repairs", self.repairs as usize),
            (
                "foreign_rule_repairs",
                self.foreign_rule_repairs_total as usize,
            ),
            ("quarantines", self.quarantines_total as usize),
            ("last_quarantine_ago_ms", ago_ms.unwrap_or_default()),
            ("last_quarantine_ms", last_ms),
            ("fenced_links", self.fenced.len()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v as u64))
        .collect();
        let status = GuardStatus {
            guard_version: GUARD_VERSION,
            instance_id: self.instance_id.clone(),
            boot_id: self.boot_id.clone(),
            generation: self.generation,
            // The last resync fully succeeded and nothing is quarantined
            // (source health is reported in `sources`).
            ok: quarantined.is_none()
                && self.lease_ns.is_some()
                && fits
                && host_firewall.is_empty(),
            quarantined,
            reasons,
            sources: GuardSources {
                root: source_status(&self.root),
                deployment: source_status(deployment),
            },
            live_bridges: applied.live_bridges.clone(),
            gateways: applied
                .gateways
                .iter()
                .map(|pair: &GatewayPair| GuardGateway {
                    bridge: pair.bridge.clone(),
                    gateway: pair.gateway,
                })
                .collect(),
            uplinks: applied.uplinks.clone(),
            counts,
            verified_boottime_ns: self.verified_ns.unwrap_or(0),
            lease_until_boottime_ns: self.lease_ns.unwrap_or(0),
        };
        let policy = PolicyAnswer {
            root: source_policy(&self.root),
            deployment: source_policy(deployment),
        };
        if let Ok(body) = serde_json::to_vec_pretty(&status)
            && let Err(err) = durable_write(&self.shared.paths.status_file(), &body, 0o644)
        {
            tracing::warn!(error = %err, "cannot write the status file");
        }
        let ceiling = if status.ok {
            self.ceiling.clone()
        } else {
            None
        };
        *lock(&self.shared.published) = Published {
            status,
            policy,
            ceiling,
        };
    }
}

fn boottime_ns() -> Result<u64> {
    sandbox_runtime::guard::probe::boottime_now_ns().map_err(anyhow::Error::msg)
}

fn bind_socket(path: &Path) -> Result<UnixListener> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        use std::os::unix::fs::FileTypeExt as _;
        if !meta.file_type().is_socket() {
            bail!("`{}` exists and is not a socket", path.display());
        }
        std::fs::remove_file(path)
            .with_context(|| format!("removing stale `{}`", path.display()))?;
    }
    let listener =
        UnixListener::bind(path).with_context(|| format!("binding `{}`", path.display()))?;
    // Any local uid may connect; writes are authorized per request by
    // SO_PEERCRED (daemon uid only).
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

fn peer_uid(stream: &UnixStream) -> std::io::Result<u32> {
    rustix::net::sockopt::socket_peercred(stream)
        .map(|cred| cred.uid.as_raw())
        .map_err(std::io::Error::from)
}

impl Daemon {
    fn spawn_monitors(&mut self, events: &mpsc::Sender<Event>) -> Vec<std::process::Child> {
        let mut failed = None;
        let children = spawn_monitors(events, &self.last_nft_modifier, &mut failed);
        self.monitor_failed = failed;
        children
    }

    fn set_monitor_failed(&mut self, name: &'static str) {
        self.monitor_failed = Some(name);
    }

    fn has_monitor_failure(&self) -> bool {
        self.monitor_failed.is_some()
    }
}

fn spawn_monitors(
    events: &mpsc::Sender<Event>,
    last_nft_modifier: &Arc<Mutex<Option<(String, Instant)>>>,
    failed: &mut Option<&'static str>,
) -> Vec<std::process::Child> {
    let mut children = Vec::new();
    for (name, program, args) in [
        ("ip", "ip", &["monitor", "route", "address", "link"][..]),
        ("nft", "nft", &["monitor"][..]),
    ] {
        let line_tx = events.clone();
        let exit_tx = events.clone();
        let modifier = (name == "nft").then(|| last_nft_modifier.clone());
        let tracker = (name == "nft").then(|| Mutex::new(tools::NftMonitorTracker::default()));
        match tools::monitor_lines(
            program,
            args,
            move |line| {
                if let (Some(slot), Some(tracker)) = (&modifier, &tracker)
                    && let Some(proc_name) = lock(tracker).observe(line)
                {
                    *lock(slot) = Some((proc_name, Instant::now()));
                }
                let _ = line_tx.send(Event::Changed);
            },
            move || {
                let _ = exit_tx.send(Event::MonitorDied(name));
            },
        ) {
            Ok(child) => children.push(child),
            Err(err) => {
                tracing::error!(monitor = name, error = %err, "cannot start a monitor");
                *failed = Some(name);
            }
        }
    }
    children
}

pub fn run() -> Result<()> {
    let paths = Paths::system();
    preflight::check_service(&paths)?;
    let config = GuardConfig::load(&paths.config())?;
    let boot_id = sandbox_runtime::guard::probe::read_boot_id().map_err(anyhow::Error::msg)?;
    let instance_id = new_instance_id().context("instance id")?;
    std::fs::create_dir_all(paths.state_dir()).context("state directory")?;

    let (tx, rx) = mpsc::channel();
    let deployment = Source::starting(load_source(&paths.deployment_source()));
    let root = Source::starting(load_source(&paths.root_source()));
    let placeholder = placeholder_status(&instance_id, &boot_id);
    let shared = Arc::new(initial_shared(
        &root,
        placeholder,
        paths.clone(),
        deployment,
        tx.clone(),
    ));
    let mut daemon = Daemon::new(
        shared.clone(),
        Box::new(SystemOps),
        instance_id,
        boot_id,
        root,
    );

    let listener = bind_socket(&paths.socket())?;
    let server_shared: Arc<dyn Handler> = shared.clone();
    let daemon_uid = config.daemon_uid;
    std::thread::spawn(move || {
        let stop = AtomicBool::new(false);
        if let Err(err) = sandbox_runtime::guard::protocol::serve(
            &listener,
            &peer_uid,
            ServerConfig::new(daemon_uid),
            server_shared,
            &stop,
        ) {
            tracing::error!(error = %err, "guard socket stopped");
        }
    });

    let mut monitors = daemon.spawn_monitors(&tx);
    tracing::info!(
        instance = %daemon.instance_id,
        daemon_uid = config.daemon_uid,
        "wssp egress guard running"
    );
    daemon.resync(true);
    let mut next_periodic = Instant::now() + RESYNC_INTERVAL;
    let mut fingerprint = root_fingerprint(&paths.root_blocklist());
    loop {
        let wait = next_periodic
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(1));
        let mut retirements = Vec::new();
        let events = tools::coalesce(&rx, wait, Duration::from_millis(100), |event| match event {
            Event::MonitorDied(name) => Some(name),
            retirement @ Event::RetireBridge { .. } => {
                retirements.push(retirement);
                None
            }
            _ => None,
        });
        if let Some(name) = events.died.first() {
            tracing::error!(monitor = name, "monitor exited");
            daemon.set_monitor_failed(name);
        }
        let current = root_fingerprint(&paths.root_blocklist());
        let root_changed = current != fingerprint;
        fingerprint = current;
        let periodic = Instant::now() >= next_periodic;
        if periodic || events.changed || root_changed {
            daemon.resync(periodic);
            if periodic {
                next_periodic = Instant::now() + RESYNC_INTERVAL;
            }
        }
        for retirement in retirements {
            if let Event::RetireBridge {
                bridge,
                ifindex,
                deadline,
                reply,
            } = retirement
            {
                let result = match daemon.retire_bridge(&bridge, ifindex, deadline) {
                    Ok(()) => Reply::BridgeRetired {},
                    Err(err) => Reply::error(ErrorCode::Internal, err.to_string()),
                };
                let _ = reply.send(result);
            }
        }
        if daemon.has_monitor_failure() {
            for mut child in monitors.drain(..) {
                let _ = child.kill();
                let _ = child.wait();
            }
            // Drain stale exit notices from the killed monitors before
            // restarting, so they do not re-quarantine the new ones.
            std::thread::sleep(Duration::from_millis(200));
            monitors = daemon.spawn_monitors(&tx);
            while rx.try_recv().is_ok() {}
            if !daemon.has_monitor_failure() {
                let _ = tx.send(Event::Changed);
            }
        }
    }
}

fn placeholder_status(instance_id: &str, boot_id: &str) -> GuardStatus {
    let unknown = GuardSourceStatus {
        state: GuardSourceState::Unknown,
        digest: None,
    };
    GuardStatus {
        guard_version: GUARD_VERSION,
        instance_id: instance_id.to_string(),
        boot_id: boot_id.to_string(),
        generation: 0,
        ok: false,
        quarantined: None,
        reasons: vec!["starting".into()],
        sources: GuardSources {
            root: unknown.clone(),
            deployment: unknown,
        },
        live_bridges: Vec::new(),
        gateways: Vec::new(),
        uplinks: Vec::new(),
        counts: Default::default(),
        verified_boottime_ns: 0,
        lease_until_boottime_ns: 0,
    }
}

fn initial_shared(
    root: &Source,
    status: GuardStatus,
    paths: Paths,
    deployment: Source,
    tx: mpsc::Sender<Event>,
) -> Shared {
    let policy = PolicyAnswer {
        root: source_policy(root),
        deployment: source_policy(&deployment),
    };
    Shared {
        paths,
        deployment: Mutex::new(deployment),
        publish: Mutex::new(()),
        published: Mutex::new(Published {
            status,
            policy,
            ceiling: None,
        }),
        events: Mutex::new(tx),
    }
}

#[cfg(test)]
#[path = "daemon_tests.rs"]
mod tests;
