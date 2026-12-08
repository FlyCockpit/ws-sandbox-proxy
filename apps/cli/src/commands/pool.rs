//! Pools visible through the saved user login.

use anyhow::Result;
use serde_json::Value;

use crate::commands::resolve::{self, Resource, field, owner};
use crate::commands::sandbox::{client, print_next_cursor};
use crate::output;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: PoolCommand,
}

#[derive(Debug, clap::Subcommand)]
pub enum PoolCommand {
    /// List pools visible through your user login.
    List(crate::commands::template::ListArgs),
    /// Show one pool by id, slug or name.
    Get(GetArgs),
}

#[derive(Debug, clap::Args)]
pub struct GetArgs {
    /// Pool id, slug or name.
    pub pool: String,
    /// Emit the API JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &Args) -> Result<()> {
    match &args.command {
        PoolCommand::List(args) => list(args),
        PoolCommand::Get(args) => get(args),
    }
}

pub(crate) fn page_query(
    args: &crate::commands::template::ListArgs,
) -> Vec<(&'static str, String)> {
    let mut query = Vec::new();
    if let Some(limit) = args.limit {
        query.push(("limit", limit.to_string()));
    }
    if let Some(cursor) = &args.cursor {
        query.push(("cursor", cursor.clone()));
    }
    query
}

fn list(args: &crate::commands::template::ListArgs) -> Result<()> {
    let page: Value = client(args.json)?.get("/v1/pools", &page_query(args))?;
    if args.json {
        return output::json(&page);
    }
    output::line(format!("{:<26} {:<26} {:<32} OWNER", "ID", "SLUG", "LABEL"))?;
    if let Some(items) = page.get("items").and_then(Value::as_array) {
        for item in items {
            output::line(format!(
                "{:<26} {:<26} {:<32} {}",
                field(item, "id"),
                field(item, "slug"),
                field(item, "label"),
                owner(item)
            ))?;
        }
    }
    let mut command = String::from("wssp pool list");
    if let Some(limit) = args.limit {
        command.push_str(&format!(" --limit {limit}"));
    }
    print_next_cursor(&page, &command)
}

fn get(args: &GetArgs) -> Result<()> {
    let client = client(args.json)?;
    let pool = resolve::resolve(&client, Resource::Pool, &args.pool)?;
    let id = crate::commands::sandbox::segment(resolve::id_or_value(pool.as_ref(), &args.pool)?)?;
    let detail: Value = client.get(&format!("/v1/pools/{id}"), &[])?;
    if args.json {
        return output::json(&detail);
    }
    for key in ["id", "slug", "label", "memberCount"] {
        output::line(format!("{key}: {}", field(&detail, key)))?;
    }
    output::line(format!("owner: {}", owner(&detail)))?;
    for key in ["share", "disconnectGraceSeconds", "lease"] {
        if detail.get(key).is_some_and(|v| !v.is_null()) {
            output::line(format!("{key}: {}", field(&detail, key)))?;
        }
    }
    Ok(())
}
