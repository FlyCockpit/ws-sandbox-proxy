//! `wssp template list|get`: templates visible to the login's key
//! (`GET /v1/templates`, `GET /v1/templates/{id}/revisions`).

use std::io::{BufRead, IsTerminal, Read, Write};

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::{Value, json};

use crate::commands::resolve::{self, Resource, field};
use crate::commands::sandbox::{client, print_next_cursor, segment};
use crate::exit::{CodedError, ExitCode};
use crate::output;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: TemplateCommand,
}

#[derive(Debug, clap::Subcommand)]
pub enum TemplateCommand {
    /// List templates (newest first, one bounded page).
    List(TemplateListArgs),
    /// Show one template and its revisions.
    Get(GetArgs),
    /// Create a template from a tested community source.
    Create(CreateArgs),
    /// List template builds or inspect one build.
    #[command(visible_alias = "build")]
    Builds(crate::commands::template_builds::Args),
    /// Archive a template so it can no longer launch new sandboxes.
    Archive(ArchiveArgs),
    /// Retire a single revision of a template.
    Retire(RetireArgs),
    /// Permanently delete an archived template nothing references (needs templates:retire).
    Delete(DeleteArgs),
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
pub struct TemplateListArgs {
    #[command(flatten)]
    pub page: ListArgs,
    /// List only archived templates.
    #[arg(long)]
    pub archived: bool,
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

#[derive(Debug, clap::Args)]
pub struct ArchiveArgs {
    /// Template id, slug or name.
    #[arg(value_name = "TEMPLATE")]
    pub id: String,
    /// Confirm archiving without prompting.
    #[arg(short, long)]
    pub yes: bool,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct RetireArgs {
    /// Template id, slug or name.
    #[arg(value_name = "TEMPLATE")]
    pub id: String,
    /// Revision id or revision number (e.g. `2` or `#2`).
    #[arg(value_name = "REVISION")]
    pub revision: String,
    /// Confirm retiring without prompting.
    #[arg(short, long)]
    pub yes: bool,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct DeleteArgs {
    /// Archived template id (or archived slug/name).
    #[arg(value_name = "TEMPLATE")]
    pub id: String,
    /// Confirm deleting without prompting.
    #[arg(short, long)]
    pub yes: bool,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &Args) -> Result<()> {
    match &args.command {
        TemplateCommand::Create(args) => create(args),
        TemplateCommand::List(args) => list(args),
        TemplateCommand::Get(args) => get(args),
        TemplateCommand::Builds(args) => crate::commands::template_builds::run(args),
        TemplateCommand::Archive(args) => archive(args),
        TemplateCommand::Retire(args) => retire(args),
        TemplateCommand::Delete(args) => delete(args),
    }
}

fn list(args: &TemplateListArgs) -> Result<()> {
    let page_args = &args.page;
    let client = client(page_args.json)?;
    let mut query = Vec::new();
    if let Some(limit) = page_args.limit {
        query.push(("limit", limit.to_string()));
    }
    if let Some(cursor) = &page_args.cursor {
        query.push(("cursor", cursor.clone()));
    }
    if args.archived {
        query.push(("status", "retired".to_owned()));
    }
    let page: Value = client.get("/v1/templates", &query)?;
    if page_args.json {
        return output::json(&page);
    }
    let items = page
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if items.is_empty() {
        output::line(if args.archived {
            "no archived templates"
        } else {
            "no templates"
        })?;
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
    if args.archived {
        command.push_str(" --archived");
    }
    if let Some(limit) = page_args.limit {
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

/// Placement shared by community preparation and recipe builds.
#[derive(Debug, clap::Args)]
pub struct TargetArgs {
    /// Pool id, slug or name.
    #[arg(
        long,
        value_name = "POOL",
        conflicts_with = "host",
        required_unless_present = "host"
    )]
    pub pool: Option<String>,
    /// Host id, slug or name.
    #[arg(long, value_name = "HOST")]
    pub host: Option<String>,
}

impl TargetArgs {
    pub(crate) fn apply(&self, client: &crate::api::Client, body: &mut Value) -> Result<()> {
        if let Some(pool) = &self.pool {
            let resolved = resolve::resolve(client, Resource::Pool, pool)?;
            body["poolId"] = resolve::id_or_value(resolved.as_ref(), pool)?.into();
        }
        if let Some(host) = &self.host {
            let resolved = resolve::resolve(client, Resource::Host, host)?;
            body["sandboxHostId"] = resolve::id_or_value(resolved.as_ref(), host)?.into();
        }
        Ok(())
    }
}

#[derive(Debug, clap::Args)]
pub struct CreateArgs {
    /// Tested community source, e.g. ubuntu-26.04.
    #[arg(long, value_name = "SOURCE")]
    pub community: String,
    #[command(flatten)]
    pub target: TargetArgs,
    /// Template display label (default: the catalog label).
    #[arg(long)]
    pub label: Option<String>,
    /// Follow the prep build until it finishes.
    #[arg(long)]
    pub wait: bool,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

pub(crate) fn parse_slug(value: &str) -> Result<String, String> {
    let valid = !value.is_empty()
        && value.len() <= 63
        && value.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        });
    if valid {
        Ok(value.to_owned())
    } else {
        Err(
            "expected a template slug of at most 63 lowercase letters, digits and single hyphens"
                .into(),
        )
    }
}

/// Keep the original API error (and JSON code), adding advice only for a
/// missing write/build scope on these template routes.
pub(crate) fn write_error(error: anyhow::Error) -> anyhow::Error {
    if crate::api::api_error_of(&error).is_some_and(|api| {
        api.status == 403
            && (api.code.eq_ignore_ascii_case("forbidden")
                || api.code.to_ascii_lowercase().contains("insufficient_scope"))
    }) {
        error.context("this login cannot create, build or capture templates; log in again with 'wssp login --access write --templates' and tick \"Also create, build and capture templates\" on the approval page (or use an SDK key that holds templates:write and templates:build)")
    } else {
        error
    }
}

fn create(args: &CreateArgs) -> Result<()> {
    let client = client(args.json)?;
    let mut body = serde_json::json!({"source": args.community});
    args.target.apply(&client, &mut body)?;
    if let Some(label) = &args.label {
        body["label"] = label.clone().into();
    }
    let created: Value = client
        .mutate(crate::api::Method::Post, "/v1/templates/community", &body)
        .map_err(write_error)?;
    if !args.json {
        for key in ["id", "slug", "label"] {
            output::line(format!("{key}: {}", field(&created["template"], key)))?;
        }
        output::line(format!("existing: {}", field(&created, "existing")))?;
        output::line(format!(
            "prep build: {} ({})",
            field(&created["build"], "id"),
            field(&created["build"], "state")
        ))?;
    }
    if args.wait && !created["build"].is_null() {
        return crate::commands::template_builds::get_with_client(
            &client,
            &crate::commands::template_builds::GetArgs {
                id: resolve::id(&created["build"])?.to_owned(),
                wait: true,
                json: args.json,
            },
        );
    }
    if args.json {
        output::json(&created)?;
    }
    Ok(())
}

/// The approval-page label of the `--templates-retire` opt-in.
const TEMPLATES_RETIRE_LABEL: &str = "Also archive, retire and permanently delete templates";

/// A 403 scope refusal whose `missingScopes` names `scope`. Any other 403
/// (an inactive credential, an allowlist, a different scope) keeps the
/// server's error without scope advice.
fn refused_for_scope(error: &anyhow::Error, scope: &str) -> bool {
    crate::api::api_error_of(error).is_some_and(|api| {
        api.status == 403
            && (api.code.eq_ignore_ascii_case("forbidden")
                || api.code.to_ascii_lowercase().contains("insufficient_scope"))
            && api
                .data
                .as_ref()
                .and_then(|data| data.get("missingScopes"))
                .and_then(Value::as_array)
                .is_some_and(|missing| missing.iter().any(|s| s.as_str() == Some(scope)))
    })
}

/// Keep the original API error (and JSON code), adding advice only for a
/// missing `templates:retire` scope on template archive, retire and delete.
fn retire_scope_error(what: &'static str) -> impl Fn(anyhow::Error) -> anyhow::Error {
    move |error| {
        if refused_for_scope(&error, "templates:retire") {
            error.context(format!("this login cannot {what}; log in again with 'wssp login --access write --templates-retire' and tick \"{TEMPLATES_RETIRE_LABEL}\" on the approval page (or use an SDK key that holds templates:retire)"))
        } else {
            error
        }
    }
}

fn confirm_action(yes: bool, json_mode: bool, prompt: &str, flag_hint: &str) -> Result<()> {
    if yes {
        return Ok(());
    }
    if json_mode || !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err(anyhow::anyhow!("pass `--yes` to {flag_hint}"))
            .context(CodedError::new(ExitCode::Usage));
    }
    let mut stderr = std::io::stderr().lock();
    write!(stderr, "{prompt} [y/N] ")?;
    stderr.flush()?;
    drop(stderr);
    let mut line = String::new();
    std::io::stdin().lock().take(64).read_line(&mut line)?;
    let answer = line.trim().to_ascii_lowercase();
    if answer == "y" || answer == "yes" {
        Ok(())
    } else {
        Err(anyhow::anyhow!("cancelled")).context(CodedError::new(ExitCode::Usage))
    }
}

fn archive(args: &ArchiveArgs) -> Result<()> {
    let client = client(args.json)?;
    let resolved = resolve::resolve(&client, Resource::Template, &args.id)?;
    let id = segment(resolve::id_or_value(resolved.as_ref(), &args.id)?)?.to_owned();
    let label = resolved.as_ref().map_or_else(
        || output::remote_message(&id),
        |item| format!("{} ({})", field(item, "slug"), field(item, "id")),
    );
    confirm_action(
        args.yes,
        args.json,
        &format!("archive template {label}?"),
        &format!("archive template `{}`", output::remote_message(&id)),
    )?;
    let archived: Value = client
        .mutate(
            crate::api::Method::Post,
            &format!("/v1/templates/{id}/retire"),
            &json!({}),
        )
        .map_err(retire_scope_error("archive templates or retire revisions"))?;
    if args.json {
        return output::json(&archived);
    }
    output::line(format!(
        "archived template {} ({})",
        field(&archived, "id"),
        field(&archived, "slug")
    ))?;
    output::line(format!("archivedAt: {}", field(&archived, "archivedAt")))
}

fn resolve_revision_id(
    client: &crate::api::Client,
    template_id: &str,
    selector: &str,
) -> Result<String> {
    let number = selector
        .strip_prefix('#')
        .unwrap_or(selector)
        .parse::<u64>()
        .ok();
    let mut cursor: Option<String> = None;
    let mut seen = std::collections::HashSet::new();
    for _ in 0..100 {
        let mut query = vec![("limit", "100".to_owned())];
        if let Some(c) = &cursor {
            query.push(("cursor", c.clone()));
        }
        let page: Value =
            match client.get(&format!("/v1/templates/{template_id}/revisions"), &query) {
                Ok(page) => page,
                Err(error) if crate::api::api_error_of(&error).is_some_and(|a| a.status == 403) => {
                    return Ok(segment(selector)?.to_owned());
                }
                Err(error) => return Err(error),
            };
        if let Some(items) = page.get("items").and_then(Value::as_array) {
            for item in items {
                let Some(rev_id) = item.get("id").and_then(Value::as_str) else {
                    continue;
                };
                if rev_id == selector {
                    return Ok(segment(rev_id)?.to_owned());
                }
                if let Some(num) = number
                    && item.get("revision").and_then(Value::as_u64) == Some(num)
                {
                    return Ok(segment(rev_id)?.to_owned());
                }
            }
        }
        let Some(next) = page.get("nextCursor").and_then(Value::as_str) else {
            break;
        };
        anyhow::ensure!(
            seen.insert(next.to_owned()),
            "the revision list made no progress"
        );
        cursor = Some(next.to_owned());
    }
    Err(anyhow::anyhow!(
        "revision `{}` not found on template `{}`; run 'wssp template get {}' to see its revisions",
        output::remote_message(selector),
        output::remote_message(template_id),
        output::remote_message(template_id)
    ))
    .context(CodedError::new(ExitCode::NotFound))
}

fn retire(args: &RetireArgs) -> Result<()> {
    let client = client(args.json)?;
    let resolved = resolve::resolve(&client, Resource::Template, &args.id)?;
    let template_id = segment(resolve::id_or_value(resolved.as_ref(), &args.id)?)?.to_owned();
    let revision_id = resolve_revision_id(&client, &template_id, &args.revision)?;
    confirm_action(
        args.yes,
        args.json,
        &format!(
            "retire revision {} of template {}?",
            output::remote_message(&revision_id),
            output::remote_message(&template_id)
        ),
        &format!(
            "retire revision `{}` of template `{}`",
            output::remote_message(&revision_id),
            output::remote_message(&template_id)
        ),
    )?;
    let retired: Value = client
        .mutate(
            crate::api::Method::Post,
            &format!("/v1/templates/{template_id}/revisions/{revision_id}/retire"),
            &json!({}),
        )
        .map_err(retire_scope_error("archive templates or retire revisions"))?;
    if args.json {
        return output::json(&retired);
    }
    output::line(format!(
        "retired revision {} (#{}) of template {}",
        field(&retired, "id"),
        field(&retired, "revision"),
        field(&retired, "templateId")
    ))?;
    output::line(format!("retiredAt: {}", field(&retired, "retiredAt")))
}

fn resolve_archived_template(client: &crate::api::Client, selector: &str) -> Result<Option<Value>> {
    let mut cursor: Option<String> = None;
    let mut seen = std::collections::HashSet::new();
    let mut matches = Vec::new();
    for _ in 0..100 {
        let mut query = vec![
            ("limit", "100".to_owned()),
            ("status", "retired".to_owned()),
        ];
        if let Some(c) = &cursor {
            query.push(("cursor", c.clone()));
        }
        let page: Value = match client.get("/v1/templates", &query) {
            Ok(page) => page,
            Err(error) if crate::api::api_error_of(&error).is_some_and(|a| a.status == 403) => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        if let Some(items) = page.get("items").and_then(Value::as_array) {
            for item in items {
                if item.get("id").and_then(Value::as_str) == Some(selector) {
                    return Ok(Some(item.clone()));
                }
                if item.get("slug").and_then(Value::as_str) == Some(selector) {
                    matches.push(item.clone());
                }
            }
        }
        let Some(next) = page.get("nextCursor").and_then(Value::as_str) else {
            break;
        };
        anyhow::ensure!(
            seen.insert(next.to_owned()),
            "the archived template list made no progress"
        );
        cursor = Some(next.to_owned());
    }
    match matches.as_slice() {
        [one] => Ok(Some(one.clone())),
        [] => Ok(None),
        _ => {
            let mut message = format!(
                "archived template \"{}\" is ambiguous; it matches {} templates:",
                output::remote_message(selector),
                matches.len()
            );
            for item in &matches {
                message.push_str(&format!(
                    "\n  {}  {}  {}",
                    field(item, "id"),
                    field(item, "slug"),
                    field(item, "label")
                ));
            }
            message.push_str("\npass the template id instead");
            Err(anyhow::anyhow!(message)).context(CodedError::new(ExitCode::Conflict))
        }
    }
}

fn delete(args: &DeleteArgs) -> Result<()> {
    let client = client(args.json)?;
    let capabilities: Value = client
        .get("/v1/capabilities", &[])
        .context("could not check server capabilities for template deletion")?;
    // `DELETE /v1/templates/{id}` shipped in the same release as the
    // `templates.retire` feature, so a server advertising it can delete.
    let supported = capabilities
        .get("features")
        .and_then(Value::as_array)
        .is_some_and(|features| {
            features
                .iter()
                .any(|f| f.as_str() == Some("templates.retire"))
        });
    if !supported {
        anyhow::bail!(
            "template deletion is not supported by this server yet (it does not advertise the `templates.retire` capability); upgrade the server"
        );
    }
    let resolved = resolve_archived_template(&client, &args.id)?;
    let id = segment(resolve::id_or_value(resolved.as_ref(), &args.id)?)?.to_owned();
    let label = resolved.as_ref().map_or_else(
        || output::remote_message(&id),
        |item| format!("{} ({})", field(item, "slug"), field(item, "id")),
    );
    confirm_action(
        args.yes,
        args.json,
        &format!("permanently delete archived template {label}?"),
        &format!("delete archived template `{}`", output::remote_message(&id)),
    )?;
    let deleted: Value = client
        .send::<Value, Value>(
            crate::api::Method::Delete,
            &format!("/v1/templates/{id}"),
            None,
        )
        .map_err(retire_scope_error("permanently delete templates"))?;
    if args.json {
        return output::json(&deleted);
    }
    output::line(format!(
        "deleted template {}",
        deleted
            .get("id")
            .and_then(Value::as_str)
            .map_or_else(|| output::remote_message(&id), output::remote_message)
    ))
}
