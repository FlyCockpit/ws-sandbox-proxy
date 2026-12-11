//! Server host reads use the user login, independently of local enrollment.

use anyhow::Result;
use serde_json::Value;

use crate::commands::resolve::{self, Resource, field};
use crate::commands::sandbox::{client, print_next_cursor};
use crate::output;

#[derive(Debug, clap::Args)]
pub struct GetArgs {
    /// Host id, slug or name on the server (uses your user login).
    pub host: String,
    /// Emit the API JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

fn guard(host: &Value) -> String {
    host.get("egressGuard").map_or_else(
        || "-".to_owned(),
        |guard| {
            let ok = guard.get("ok").and_then(Value::as_bool) == Some(true);
            let lease_active = guard.get("leaseActive").and_then(Value::as_bool) == Some(true);
            if ok {
                return if lease_active { "ok" } else { "lease expired" }.to_owned();
            }
            let mut status = guard
                .get("reason")
                .and_then(Value::as_str)
                .filter(|reason| !reason.is_empty())
                .map_or_else(|| "not ok".to_owned(), output::remote_text);
            if !lease_active {
                status.push_str(", lease expired");
            }
            status
        },
    )
}

pub(crate) fn list(args: &crate::commands::template::ListArgs) -> Result<()> {
    let page: Value = client(args.json)?
        .with_status_details()
        .get("/v1/hosts", &crate::commands::pool::page_query(args))?;
    if args.json {
        return output::json(&page);
    }
    output::line(format!(
        "{:<26} {:<26} {:<26} {:<12} {:<12} {:<8} GUARD",
        "ID", "SLUG", "LABEL", "STATUS", "RELAY", "DRAINING"
    ))?;
    if let Some(items) = page.get("items").and_then(Value::as_array) {
        for item in items {
            output::line(format!(
                "{:<26} {:<26} {:<26} {:<12} {:<12} {:<8} {}",
                field(item, "id"),
                field(item, "slug"),
                field(item, "label"),
                field(item, "status"),
                field(item, "relayStatus"),
                field(item, "draining"),
                guard(item)
            ))?;
        }
    }
    let mut command = String::from("wssp host list");
    if let Some(limit) = args.limit {
        command.push_str(&format!(" --limit {limit}"));
    }
    print_next_cursor(&page, &command)
}

pub(crate) fn get(args: &GetArgs) -> Result<()> {
    let client = client(args.json)?.with_status_details();
    let host = resolve::resolve(&client, Resource::Host, &args.host)?;
    let id = crate::commands::sandbox::segment(resolve::id_or_value(host.as_ref(), &args.host)?)?;
    let detail: Value = client.get(&format!("/v1/hosts/{id}"), &[])?;
    if args.json {
        return output::json(&detail);
    }
    for key in ["id", "slug", "label", "status", "relayStatus", "draining"] {
        output::line(format!("{key}: {}", field(&detail, key)))?;
    }
    output::line(format!("GUARD: {}", guard(&detail)))?;
    for key in [
        "capacity",
        "egressOpen",
        "openEgressForOthers",
        "guestSudoForOthers",
        "lastHeartbeatAt",
        "agentAccess",
    ] {
        output::line(format!("{key}: {}", field(&detail, key)))?;
    }
    Ok(())
}
