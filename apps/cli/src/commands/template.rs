//! `wssp template list|get`: templates visible to the login's key
//! (`GET /v1/templates`, `GET /v1/templates/{id}/revisions`).

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::{Value, json};

use crate::commands::confirm;
use crate::commands::resolve::{self, Archived, Resource, field};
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
    /// Retire a revision; its tags must move or be removed.
    Retire(RetireArgs),
    /// Set or remove template tags.
    Tag(crate::commands::template_tags::Args),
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
    /// Move a tag to another revision (repeatable).
    #[arg(long, value_name = "TAG=REV", value_parser = crate::commands::template_tags::parse_move)]
    pub move_tag: Vec<(String, String)>,
    /// Remove a tag instead of moving it (repeatable).
    #[arg(long, value_name = "TAG", value_parser = crate::commands::template_tags::parse_tag)]
    pub drop_tag: Vec<String>,
    /// Confirm retiring without prompting.
    #[arg(short, long)]
    pub yes: bool,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct DeleteArgs {
    /// Template id, slug or name; only an archived template can be deleted.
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
        TemplateCommand::Tag(args) => crate::commands::template_tags::run(args),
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
    let template = resolve::template(&client, &args.id, Archived::Fallback)?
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
        let tags = crate::commands::template_tags::tags(revision);
        let truncated = revision.get("tagsTruncated").and_then(Value::as_bool) == Some(true);
        if !tags.is_empty() || truncated {
            output::line(format!(
                "  tags: {}{}",
                tags.iter()
                    .map(|tag| output::remote_text(tag))
                    .collect::<Vec<_>>()
                    .join(", "),
                if truncated {
                    " (more tags not shown)"
                } else {
                    ""
                }
            ))?;
        }
    }
    if let Some(cursor) = &detail.revisions_next_cursor {
        output::line(format!(
            "more revisions: wssp template get {id} --cursor {}",
            crate::commands::sandbox::shell_quote(&output::remote_text(cursor))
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
/// missing write/build scope or a colliding slug on these template routes.
pub(crate) fn write_error(error: anyhow::Error) -> anyhow::Error {
    if crate::api::api_error_of(&error)
        .is_some_and(|api| api.code == "sandbox.template_slug_exists")
    {
        error.context("use --template <slug> to capture into the existing template")
    } else if crate::api::api_error_of(&error).is_some_and(|api| {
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
        let id = super::sandbox::segment(resolve::id(&created["build"])?)?;
        return crate::commands::template_builds::get_with_client(
            &client,
            &crate::commands::template_builds::GetArgs {
                id: id.to_owned(),
                wait: true,
                json: args.json,
            },
        )
        .with_context(|| {
            format!("inspect build `{id}` with `wssp template builds get --wait -- {id}`")
        });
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
pub(crate) fn refused_for_scope(error: &anyhow::Error, scope: &str) -> bool {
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

fn archive(args: &ArchiveArgs) -> Result<()> {
    let pending = confirm::preflight(
        args.yes,
        args.json,
        &format!("archive template `{}`", output::remote_text(&args.id)),
    )?;
    let client = client(args.json)?;
    let resolved = resolve::template(&client, &args.id, Archived::Fallback)?;
    let id = segment(resolve::id_or_value(resolved.as_ref(), &args.id)?)?.to_owned();
    let label = resolved.as_ref().map_or_else(
        || output::remote_text(&id),
        |item| format!("{} ({})", field(item, "slug"), field(item, "id")),
    );
    pending.confirm(&format!("archive template {label}?"))?;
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

pub(crate) fn resolve_revision_id(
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
        output::remote_text(selector),
        output::remote_text(template_id),
        output::remote_text(template_id)
    ))
    .context(CodedError::new(ExitCode::NotFound))
}

fn retire(args: &RetireArgs) -> Result<()> {
    output::set_json_errors(args.json);
    let mut names = std::collections::HashSet::new();
    for name in args
        .move_tag
        .iter()
        .map(|(name, _)| name)
        .chain(args.drop_tag.iter())
    {
        if !names.insert(name.as_str()) {
            return Err(anyhow::anyhow!(
                "tag `{}` was named more than once",
                output::remote_text(name)
            ))
            .context(CodedError::new(ExitCode::Usage));
        }
    }
    let pending = confirm::preflight(
        args.yes,
        args.json,
        &format!(
            "retire revision `{}` of template `{}`",
            output::remote_text(&args.revision),
            output::remote_text(&args.id)
        ),
    )?;
    let client = client(args.json)?;
    if !names.is_empty() {
        crate::commands::template_tags::require_feature(&client)?;
    }
    let resolved = resolve::template(&client, &args.id, Archived::Fallback)?;
    let template_id = segment(resolve::id_or_value(resolved.as_ref(), &args.id)?)?.to_owned();
    let revision_id = resolve_revision_id(&client, &template_id, &args.revision)?;
    let mut moves = Vec::new();
    for (tag, selector) in &args.move_tag {
        moves.push(json!({"tag": tag, "revisionId": resolve_revision_id(&client, &template_id, selector)?}));
    }
    for tag in &args.drop_tag {
        moves.push(json!({"tag": tag, "revisionId": null}));
    }
    let revisions =
        crate::commands::template_tags::revisions(&client, &template_id).unwrap_or_default();
    let mut prompt = format!(
        "retire revision {} of template {}",
        output::remote_text(&revision_id),
        output::remote_text(&template_id)
    );
    if let Some(revision) = revisions
        .iter()
        .find(|r| r.get("id").and_then(Value::as_str) == Some(revision_id.as_str()))
    {
        if revision.get("tagsTruncated").and_then(Value::as_bool) == Some(true) {
            prompt.push_str("; revision holds more than 32 tags; remove some with `wssp template tag rm <template> <tag>` first");
        }
        for tag in crate::commands::template_tags::tags(revision) {
            let action = moves
                .iter()
                .find(|m| m["tag"].as_str() == Some(tag))
                .map_or_else(
                    || "must be moved or removed".to_owned(),
                    |m| {
                        m["revisionId"].as_str().map_or_else(
                            || "is removed".to_owned(),
                            |id| format!("moves to {}", output::remote_text(id)),
                        )
                    },
                );
            prompt.push_str(&format!("; tag {} {action}", output::remote_text(tag)));
        }
    }
    pending.confirm(&format!("{prompt}?"))?;
    let body = if moves.is_empty() {
        json!({})
    } else {
        json!({"tagMoves": moves})
    };
    let retired: Value = client
        .mutate(
            crate::api::Method::Post,
            &format!("/v1/templates/{template_id}/revisions/{revision_id}/retire"),
            &body,
        )
        .map_err(|error| {
            if crate::api::api_error_of(&error).is_some_and(|api| api.status == 409 && api.code == "sandbox.template_revision_tagged") {
                crate::commands::template_tags::tagged_error(error, &client, &template_id, &revision_id, &names, &body, resolved.as_ref())
            } else if !args.move_tag.is_empty() && (refused_for_scope(&error, "templates:write") || refused_for_scope(&error, "templates:retire")) {
                error.context(format!("moving tags while retiring needs templates:write and templates:retire; log in again with 'wssp login --access write --templates --templates-retire' and tick \"Also create, build and capture templates\" and \"{TEMPLATES_RETIRE_LABEL}\" on the approval page"))
            } else {
                retire_scope_error("archive templates or retire revisions")(error)
            }
        })?;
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

fn delete(args: &DeleteArgs) -> Result<()> {
    let pending = confirm::preflight(
        args.yes,
        args.json,
        &format!("delete template `{}`", output::remote_text(&args.id)),
    )?;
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
    // An archived name wins (only an archived template can be deleted); an
    // active one still resolves, so the server's "archive it first" answer is
    // the same for a slug as for the id. A name nothing lists goes to the
    // server as given: its not-found (rc 3) is the authoritative one.
    let resolved = match resolve::template(&client, &args.id, Archived::Prefer) {
        Err(error)
            if crate::api::api_error_of(&error).is_none()
                && crate::exit::code_for(&error) == ExitCode::NotFound =>
        {
            None
        }
        result => result?,
    };
    let id = segment(resolve::id_or_value(resolved.as_ref(), &args.id)?)?.to_owned();
    let label = resolved.as_ref().map_or_else(
        || output::remote_text(&id),
        |item| format!("{} ({})", field(item, "slug"), field(item, "id")),
    );
    pending.confirm(&format!("permanently delete template {label}?"))?;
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
            .map_or_else(|| output::remote_text(&id), output::remote_text)
    ))
}
