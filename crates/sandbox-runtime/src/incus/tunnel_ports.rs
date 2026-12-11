//! Preview tunnels: a sandbox's declared ports changed at runtime by
//! a server-issued `tunnel.ports` (docs/guide/tunnels.md).
//!
//! The recorded plan (`network-plans/<id>.json`) is the drift checker's
//! reference, so the live ACL and the record must move together without a
//! window a verifier could read as drift (which deletes a healthy VM) and
//! without a window where the host's client forwards an undeclared port:
//!
//! 1. `sandbox_lock` (lifecycle operations, the DNS refresh and the policy
//!    reconciler's try-lock are serialized with it);
//! 2. the DNS lease owner's `commit` lock (the lease settlement rewrites the
//!    recorded rules from a live readback under it) and a DNS transition
//!    (lockless verifiers retry instead of convicting a straddled read);
//! 3. an earlier unconfirmed change is rolled back first (one confirmed ACL
//!    write to the committed variant; a confirmed write changes the ACL's
//!    ETag, so no earlier uncertain write can land afterwards);
//! 4. check the current ACL variant on the ETag snapshot, then write ahead:
//!    the record gains `tunnel_pending` (this revision); from
//!    here every comparison accepts the committed or this variant, and the
//!    client may forward only ports both keep;
//! 5. `before_acl` stops a client forwarding anything else (its live
//!    connections close with it);
//! 6. one If-Match ACL write replaces only the tagged ingress rule;
//! 7. a fresh read-modify-write of the record commits the rule, the ports
//!    and the revision and clears the pending change.
//!
//! A crash or an uncertain write leaves the pending change: verification
//! tolerates exactly the two variants, the DNS refresh resolves it before it
//! commits anything, and the next `tunnel.ports` (the server retries until
//! acknowledged) rolls it back first. Nothing in the guest reaches any of
//! this: the only writer is the relay's server-authenticated frame.

use sandbox_protocol::{SandboxErrorCode, TunnelPortsOutcomeV11 as Outcome};

use super::acl::{ObservedRule, api_rule};
use super::client::IncusClient;
use super::network::{
    AclRule, NETWORK_PROJECT_TAG, NETWORK_SANDBOX_TAG, SandboxNetworkPlan, TUNNEL_INGRESS_RULE_TAG,
    sandbox_network_names, tunnel_ingress_rule, with_tunnel_variant,
};
use crate::TunnelPortsUpdate;
use crate::egress::{EgressSettings, TunnelPortsPending};
use crate::error::RuntimeError;

pub(super) const FIRST_ACTIVATION: &str = "tunnel_first_activation";

fn internal(message: impl Into<String>) -> RuntimeError {
    RuntimeError::new(SandboxErrorCode::Internal, message)
}

impl IncusClient {
    /// `tunnel.ports`: see the module documentation.
    pub(crate) fn update_tunnel_ports(
        &self,
        sandbox_id: &str,
        revision: u64,
        ports: &[u16],
        before_acl: &dyn Fn(&[u16]),
    ) -> Result<TunnelPortsUpdate, RuntimeError> {
        let instance = crate::default_incus_instance_name(sandbox_id);
        crate::validate_managed_instance_name(&instance)?;
        if revision == 0 || !sandbox_protocol::valid_declared_tunnel_ports(ports) {
            return Err(RuntimeError::new(
                SandboxErrorCode::ProtocolError,
                "a tunnel-port change needs a revision and 0-8 ascending ports",
            ));
        }
        let lock = self.sandbox_lock(sandbox_id);
        let _guard = lock.lock().unwrap_or_else(|err| err.into_inner());
        let answer = |outcome, revision| TunnelPortsUpdate { outcome, revision };
        self.hold_dns_commit(sandbox_id, || {
            let _transition = self.begin_dns_transition(sandbox_id);
            let Some(plan) = self.persisted_enforcement_plan_checked(sandbox_id)? else {
                return Ok(answer(Outcome::Absent, revision));
            };
            if plan.guest_ipv4().is_none() {
                return Ok(answer(Outcome::Refused, revision));
            }
            // A record whose bridge is gone (a teardown that could not
            // unlink it) is no plan to change.
            if !self.live_network_matches(&plan) {
                return Ok(answer(Outcome::Absent, revision));
            }
            self.roll_back_tunnel_pending_held(sandbox_id)?;
            let settings = recorded_settings(&plan)?;
            if revision <= settings.tunnel_revision {
                return Ok(answer(Outcome::Applied, settings.tunnel_revision));
            }
            let first = !plan.tunnel_enabled();
            if first {
                if !self.supports_live_tunnel_ports() {
                    return Ok(answer(Outcome::Refused, revision));
                }
                self.verify_instance_devices(&instance, &plan)?;
            } else if !self.probe_atomic_acl_updates() {
                return Ok(answer(Outcome::Refused, revision));
            }
            let forwardable: Vec<u16> = plan
                .tunnel_ports()
                .iter()
                .copied()
                .filter(|port| ports.contains(port))
                .collect();
            if let Err(error) = self.write_tunnel_rule(
                &plan,
                &[plan.tunnel_ports()],
                ports,
                Some(|| {
                    self.rewrite_tunnel_record(sandbox_id, |settings, _| {
                        settings.tunnel_pending = Some(TunnelPortsPending {
                            revision,
                            ports: ports.to_vec(),
                        });
                        Ok(None)
                    })?;
                    before_acl(&forwardable);
                    Ok(())
                }),
                first,
            ) {
                // Ambiguous sends keep the marker until a confirmed rollback.
                let _ = self.roll_back_tunnel_pending_held(sandbox_id);
                return Err(error);
            }
            self.rewrite_tunnel_record(sandbox_id, |settings, gateway| {
                if settings
                    .tunnel_pending
                    .as_ref()
                    .is_none_or(|pending| pending.revision != revision)
                {
                    return Err(internal("the pending tunnel-port change was replaced"));
                }
                settings.tunnel_ports = Some(ports.to_vec());
                settings.tunnel_revision = revision;
                settings.tunnel_pending = None;
                Ok(Some((gateway, ports.to_vec())))
            })?;
            Ok(answer(Outcome::Applied, revision))
        })
    }

    /// Resolve an unconfirmed change before a writer that copies the live
    /// ACL into the record (the DNS refresh). The caller holds
    /// `sandbox_lock`; this takes the commit lock itself.
    pub(crate) fn resolve_tunnel_pending_locked(
        &self,
        sandbox_id: &str,
    ) -> Result<(), RuntimeError> {
        // An unreadable record carries no change to resolve: the caller's
        // own fences refuse it (with their own error) as before.
        let pending = self
            .persisted_enforcement_plan(sandbox_id)
            .and_then(|plan| plan.settings)
            .and_then(|settings| settings.tunnel_pending);
        if pending.is_none() {
            return Ok(());
        }
        self.hold_dns_commit(sandbox_id, || {
            let _transition = self.begin_dns_transition(sandbox_id);
            self.roll_back_tunnel_pending_held(sandbox_id)
        })
    }

    /// Under `sandbox_lock` and the commit lock: one confirmed write of the
    /// committed variant, then the pending change is cleared.
    fn roll_back_tunnel_pending_held(&self, sandbox_id: &str) -> Result<(), RuntimeError> {
        let Some(plan) = self.persisted_enforcement_plan_checked(sandbox_id)? else {
            return Ok(());
        };
        let Some(pending) = plan
            .settings
            .as_ref()
            .and_then(|settings| settings.tunnel_pending.clone())
        else {
            return Ok(());
        };
        let committed = plan.tunnel_ports().to_vec();
        if !self.live_network_matches(&plan) {
            return Err(internal(
                "the pending tunnel change has no matching live network",
            ));
        }
        self.write_tunnel_rule(
            &plan,
            &[&committed, &pending.ports],
            &committed,
            None::<fn() -> Result<(), RuntimeError>>,
            plan.tunnel_first_activation,
        )?;
        self.rewrite_tunnel_record(sandbox_id, |settings, _| {
            settings.tunnel_pending = None;
            Ok(None)
        })
    }

    /// One If-Match write of the sandbox's ACL replacing only its tunnel
    /// rule with the variant for `ports`. The live rule must be one of the
    /// `allowed` variants (anything else is drift for the checker to
    /// convict, never laundered here), and the ACL must be this sandbox's.
    fn write_tunnel_rule(
        &self,
        plan: &SandboxNetworkPlan,
        allowed: &[&[u16]],
        ports: &[u16],
        write_ahead: Option<impl FnOnce() -> Result<(), RuntimeError>>,
        require_stream: bool,
    ) -> Result<(), RuntimeError> {
        // Recovery can run before hello and with preview clients disabled.
        // Qualify a cold transport here as well as on first enablement.
        let supported = if require_stream {
            self.supports_live_tunnel_ports()
        } else {
            self.probe_atomic_acl_updates()
        };
        if !supported {
            return Err(RuntimeError::new(
                SandboxErrorCode::HostRuntimeUnsupported,
                "incus CLI cannot perform the conditional tunnel ACL write",
            ));
        }
        let (_, acl_name) = sandbox_network_names(&plan.sandbox_id);
        let gateway = plan.gateway;
        self.update_acl_with_intent(
            &acl_name,
            self.agent_timeout,
            |metadata| {
                let config = &metadata["config"];
                if config[NETWORK_SANDBOX_TAG].as_str() != Some(plan.sandbox_id.as_str())
                    || config[NETWORK_PROJECT_TAG].as_str() != Some(self.project.as_str())
                {
                    return Err(super::acl::foreign_object("network acl", &acl_name));
                }
                let ingress = metadata["ingress"].as_array().cloned().unwrap_or_default();
                let live: Vec<ObservedRule> = ingress
                    .iter()
                    .map(ObservedRule::from_json)
                    .collect::<Result<_, _>>()?;
                let egress: Vec<ObservedRule> = metadata["egress"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(ObservedRule::from_json)
                    .collect::<Result<_, _>>()?;
                if !tunnel_rule_is_known_variant(&live, &egress, gateway, allowed) {
                    return Err(RuntimeError::new(
                        SandboxErrorCode::IdempotencyConflict,
                        "the sandbox's live tunnel rule differs from its recorded plan",
                    ));
                }
                let mut next: Vec<serde_json::Value> = ingress
                    .into_iter()
                    .filter(|rule| {
                        rule.get("description").and_then(serde_json::Value::as_str)
                            != Some(TUNNEL_INGRESS_RULE_TAG)
                    })
                    .collect();
                if let Some(rule) = tunnel_ingress_rule(gateway, ports) {
                    next.insert(0, api_rule(&rule));
                }
                metadata["ingress"] = next.into();
                Ok(())
            },
            write_ahead,
            require_stream,
        )
    }

    /// Fresh read-modify-write of the recorded plan's tunnel fields (other
    /// writers own the rest of the record). `edit` may return
    /// `(gateway, ports)`: the recorded tunnel rule becomes that variant.
    fn rewrite_tunnel_record(
        &self,
        sandbox_id: &str,
        edit: impl FnOnce(
            &mut EgressSettings,
            std::net::Ipv4Addr,
        ) -> Result<Option<(std::net::Ipv4Addr, Vec<u16>)>, RuntimeError>,
    ) -> Result<(), RuntimeError> {
        // Shape-checks the whole record first (an unreadable record is
        // never rewritten).
        let plan = self
            .persisted_enforcement_plan_checked(sandbox_id)?
            .ok_or_else(|| internal("the recorded plan is gone"))?;
        let path = self.plans_dir().join(format!("{sandbox_id}.json"));
        let body = std::fs::read_to_string(&path)
            .map_err(|err| internal(format!("cannot read the recorded plan: {err}")))?;
        let mut record: serde_json::Value = serde_json::from_str(&body)
            .map_err(|err| internal(format!("cannot parse the recorded plan: {err}")))?;
        let mut settings = recorded_settings(&plan)?;
        if let Some((gateway, ports)) = edit(&mut settings, plan.gateway)? {
            let rules = with_tunnel_variant(&plan.rules, gateway, &ports);
            record["rules"] = serde_json::to_value(&rules)
                .map_err(|err| internal(format!("cannot encode the plan rules: {err}")))?;
        }
        if !plan.tunnel_enabled() && settings.tunnel_pending.is_some() {
            // Keep the 1.6.0 settings shape readable while preserving the first-activation fence.
            settings.tunnel_ports = Some(Vec::new());
            record[FIRST_ACTIVATION] = true.into();
        } else {
            if plan.tunnel_first_activation && settings.tunnel_revision == 0 {
                settings.tunnel_ports = None;
            }
            record
                .as_object_mut()
                .ok_or_else(|| internal("the recorded plan is not an object"))?
                .remove(FIRST_ACTIVATION);
        }
        settings.validate()?;
        record["settings"] = serde_json::to_value(&settings)
            .map_err(|err| internal(format!("cannot encode the egress settings: {err}")))?;
        self.write_durable_record(
            &self.plans_dir(),
            &format!("{sandbox_id}.json"),
            &record.to_string(),
        )
    }

    /// Verification tolerance: the recorded rules with the tunnel rule
    /// replaced by the unconfirmed change's variant, when the record carries
    /// one (`rules` are the reference rules the caller compares against).
    pub(crate) fn tunnel_pending_variant(
        &self,
        sandbox_id: &str,
        rules: &[AclRule],
    ) -> Option<Vec<AclRule>> {
        let plan = self.persisted_enforcement_plan(sandbox_id)?;
        let pending = plan.settings.as_ref()?.tunnel_pending.as_ref()?;
        Some(with_tunnel_variant(rules, plan.gateway, &pending.ports))
    }
}

fn recorded_settings(plan: &SandboxNetworkPlan) -> Result<EgressSettings, RuntimeError> {
    plan.settings
        .clone()
        .ok_or_else(|| internal("the recorded plan has no egress settings"))
}

/// The lease settlement's tolerance (it compares every live rule with the
/// derived record): while a change is pending, the tunnel rule is compared
/// separately — the live one must be one of the two variants — and the
/// record keeps its committed rule.
pub(crate) fn tunnel_rule_is_known_variant(
    ingress: &[ObservedRule],
    egress: &[ObservedRule],
    gateway: std::net::Ipv4Addr,
    allowed: &[&[u16]],
) -> bool {
    let tagged = |rule: &ObservedRule| rule.description == TUNNEL_INGRESS_RULE_TAG;
    if egress.iter().any(tagged) || ingress.iter().skip(1).any(tagged) {
        return false;
    }
    let first = ingress.first().filter(|rule| tagged(rule));
    allowed.iter().any(
        |variant| match (tunnel_ingress_rule(gateway, variant), first) {
            (None, None) => true,
            (Some(expected), Some(rule)) => rule.matches_plan(&expected),
            _ => false,
        },
    )
}
