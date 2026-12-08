//! `wssp template list|get`: templates visible to the login's key
//! (`GET /v1/templates`, `GET /v1/templates/{id}/revisions`).

use anyhow::Result;
use serde::Serialize;
use serde_json::Value;

use crate::commands::resolve::{self, Resource, field};
use crate::commands::sandbox::{client, print_next_cursor};
use crate::output;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: TemplateCommand,
}

#[derive(Debug, clap::Subcommand)]
pub enum TemplateCommand {
    /// List templates (newest first, one bounded page).
    List(ListArgs),
    /// Show one template and its revisions.
    Get(GetArgs),
    /// List template builds or inspect one build.
    #[command(visible_alias = "build")]
    Builds(crate::commands::template_builds::Args),
}

#[derive(Debug, clap::Args)]
pub struct ListArgs {
    /// Page size, 1–100 (default 20).
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u16).range(1..=100))]
    pub limit: Option<u16>,
    /// Continue after a previous page (`nextCursor`).
    #[arg(long, value_name = "C")]
    pub cursor: Option<String>,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct GetArgs {
    /// Template id, slug or name.
    #[arg(value_name = "TEMPLATE")]
    pub id: String,
    /// Continue the revision list after a previous page (`revisionsNextCursor`).
    #[arg(long, value_name = "C")]
    pub cursor: Option<String>,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &Args) -> Result<()> {
    match &args.command {
        TemplateCommand::List(args) => list(args),
        TemplateCommand::Get(args) => get(args),
        TemplateCommand::Builds(args) => crate::commands::template_builds::run(args),
    }
}

fn list(args: &ListArgs) -> Result<()> {
    let client = client(args.json)?;
    let mut query = Vec::new();
    if let Some(limit) = args.limit {
        query.push(("limit", limit.to_string()));
    }
    if let Some(cursor) = &args.cursor {
        query.push(("cursor", cursor.clone()));
    }
    let page: Value = client.get("/v1/templates", &query)?;
    if args.json {
        return output::json(&page);
    }
    let items = page
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if items.is_empty() {
        output::line("no templates")?;
    } else {
        output::line(format!("{:<26} {:<32} LABEL", "ID", "SLUG"))?;
    }
    for item in &items {
        let archived = if item.get("archivedAt").is_some_and(|v| !v.is_null()) {
            " (archived)"
        } else {
            ""
        };
        output::line(format!(
            "{:<26} {:<32} {}{archived}",
            field(item, "id"),
            field(item, "slug"),
            field(item, "label")
        ))?;
    }
    let mut command = String::from("wssp template list");
    if let Some(limit) = args.limit {
        command.push_str(&format!(" --limit {limit}"));
    }
    print_next_cursor(&page, &command)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TemplateDetail {
    template: Value,
    revisions: Vec<Value>,
    revisions_next_cursor: Option<String>,
}

fn get(args: &GetArgs) -> Result<()> {
    let client = client(args.json)?;
    // Without discovery permission, only the supplied id is known; the
    // revisions route remains authoritative for access and existence.
    let template = resolve::resolve(&client, Resource::Template, &args.id)?
        .unwrap_or_else(|| serde_json::json!({"id": args.id}));
    let id = resolve::id(&template)?.to_owned();
    // The revisions route answers `sandbox.template_not_found` (404, exit 3)
    // for a template the key cannot see: the authoritative not-found.
    let mut query = vec![("limit", "100".to_owned())];
    if let Some(cursor) = &args.cursor {
        query.push(("cursor", cursor.clone()));
    }
    let page: Value = client.get(&format!("/v1/templates/{id}/revisions"), &query)?;
    let detail = TemplateDetail {
        template,
        revisions: page
            .get("items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        revisions_next_cursor: page
            .get("nextCursor")
            .and_then(Value::as_str)
            .map(str::to_owned),
    };
    if args.json {
        return output::json(&detail);
    }
    for key in ["id", "slug", "label", "archivedAt", "createdAt"] {
        output::line(format!("{key}: {}", field(&detail.template, key)))?;
    }
    output::line(format!(
        "{:<26} {:>4} {:>5} {:>8} {:>9} {:<10} RETIRED",
        "REVISION", "#", "vCPU", "MiB", "DISK GiB", "ARCH"
    ))?;
    for revision in &detail.revisions {
        output::line(format!(
            "{:<26} {:>4} {:>5} {:>8} {:>9} {:<10} {}",
            field(revision, "id"),
            field(revision, "revision"),
            field(revision, "cpuCount"),
            field(revision, "memoryMiB"),
            field(revision, "defaultDiskGiB"),
            field(revision, "architecture"),
            field(revision, "retiredAt")
        ))?;
    }
    if let Some(cursor) = &detail.revisions_next_cursor {
        output::line(format!(
            "more revisions: wssp template get {id} --cursor {}",
            crate::commands::sandbox::shell_quote(&output::remote_message(cursor))
        ))?;
    }
    Ok(())
}
