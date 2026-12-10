//! Template tag commands and retirement guidance.

use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::collections::HashSet;

use crate::api::{Client, Method};
use crate::commands::resolve::{Archived, field};
use crate::commands::sandbox::{client, segment, shell_quote};
use crate::commands::{confirm, resolve, template};
use crate::output;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, clap::Subcommand)]
enum Command {
    /// Point a tag at a live revision.
    Set(SetArgs),
    /// Remove a tag; creates using that name fail until it is set again.
    Rm(RemoveArgs),
}

#[derive(Debug, clap::Args)]
struct SetArgs {
    /// Template id, slug or name.
    #[arg(value_name = "TEMPLATE")]
    template: String,
    /// Tag name, e.g. `latest` or `stable`.
    #[arg(value_name = "TAG", value_parser = parse_tag)]
    tag: String,
    /// Revision id or revision number (e.g. `2` or `#2`); must be live.
    #[arg(value_name = "REVISION")]
    revision: String,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct RemoveArgs {
    /// Template id, slug or name.
    #[arg(value_name = "TEMPLATE")]
    template: String,
    /// Tag name to remove.
    #[arg(value_name = "TAG", value_parser = parse_tag)]
    tag: String,
    /// Confirm removing without prompting.
    #[arg(short, long)]
    yes: bool,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    json: bool,
}

pub(crate) fn parse_tag(value: &str) -> std::result::Result<String, String> {
    let mut bytes = value.bytes();
    if value.len() <= 64
        && bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        Ok(value.to_owned())
    } else {
        Err("expected a tag of 1–64 ASCII letters, digits, underscores, dots or hyphens, starting with a letter or digit".into())
    }
}

pub(crate) fn parse_move(value: &str) -> std::result::Result<(String, String), String> {
    let (tag, revision) = value.split_once('=').ok_or("expected TAG=REV")?;
    if revision.is_empty() || revision.contains('=') {
        return Err("expected TAG=REV".into());
    }
    Ok((parse_tag(tag)?, revision.to_owned()))
}

pub(crate) fn require_feature(client: &Client) -> Result<()> {
    let capabilities: Value = client
        .get("/v1/capabilities", &[])
        .context("could not check server capabilities for template tags")?;
    if !capabilities
        .get("features")
        .and_then(Value::as_array)
        .is_some_and(|features| {
            features
                .iter()
                .any(|f| f.as_str() == Some("templates.tags"))
        })
    {
        anyhow::bail!(
            "template tags are not supported by this server (it does not advertise the `templates.tags` capability); upgrade the server"
        );
    }
    Ok(())
}

pub(crate) fn tags(revision: &Value) -> Vec<&str> {
    revision
        .get("tags")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

pub(crate) fn revisions(client: &Client, template_id: &str) -> Result<Vec<Value>> {
    let mut result = Vec::new();
    let mut cursor: Option<String> = None;
    let mut seen = HashSet::new();
    for _ in 0..100 {
        let mut query = vec![("limit", "100".to_owned())];
        if let Some(c) = &cursor {
            query.push(("cursor", c.clone()));
        }
        let page: Value = client.get(&format!("/v1/templates/{template_id}/revisions"), &query)?;
        if let Some(items) = page.get("items").and_then(Value::as_array) {
            result.extend(items.iter().cloned());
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
    Ok(result)
}

pub(crate) fn tagged_error(
    error: anyhow::Error,
    client: &Client,
    template_id: &str,
    revision_id: &str,
    named: &HashSet<&str>,
    body: &Value,
    template: Option<&Value>,
) -> anyhow::Error {
    let Ok(items) = revisions(client, template_id) else {
        return error
            .context("tags still point at this revision; move or remove them before retiring it");
    };
    let source = items
        .iter()
        .find(|r| r.get("id").and_then(Value::as_str) == Some(revision_id));
    if source
        .and_then(|r| r.get("tagsTruncated"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        return error.context("revision holds more than 32 tags; remove some with `wssp template tag rm <template> <tag>` first");
    }
    let missing = source
        .map(tags)
        .unwrap_or_default()
        .into_iter()
        .filter(|tag| !named.contains(tag))
        .collect::<Vec<_>>();
    if missing.is_empty() {
        return error
            .context("tags still point at this revision; move or remove them before retiring it");
    }
    let archived = template
        .and_then(|t| t.get("archivedAt"))
        .is_some_and(|v| !v.is_null());
    let community = template
        .and_then(|t| t.get("community"))
        .is_some_and(Value::is_object);
    let mut candidates = items
        .iter()
        .filter(|r| {
            !archived
                && (!community
                    || r.pointer("/source/kind").and_then(Value::as_str) == Some("BUILD"))
                && r.get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| id != revision_id)
                && r.get("retiredAt").is_some_and(Value::is_null)
                && !r
                    .get("pendingVerify")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                && r.pointer("/source/kind").and_then(Value::as_str) != Some("UPSTREAM")
        })
        .collect::<Vec<_>>();
    candidates
        .sort_by_key(|r| std::cmp::Reverse(r.get("revision").and_then(Value::as_u64).unwrap_or(0)));
    let mut base = format!(
        "wssp template retire {} {}",
        shell_quote(&output::remote_text(template_id)),
        shell_quote(&output::remote_text(revision_id))
    );
    if let Some(existing) = body.get("tagMoves").and_then(Value::as_array) {
        for entry in existing {
            if let Some(tag) = entry.get("tag").and_then(Value::as_str) {
                if let Some(id) = entry.get("revisionId").and_then(Value::as_str) {
                    base.push_str(&format!(
                        " --move-tag {}",
                        shell_quote(&format!(
                            "{}={}",
                            output::remote_text(tag),
                            output::remote_text(id)
                        ))
                    ));
                } else {
                    base.push_str(&format!(
                        " --drop-tag {}",
                        shell_quote(&output::remote_text(tag))
                    ));
                }
            }
        }
    }
    let drops = missing
        .iter()
        .map(|tag| format!(" --drop-tag {}", shell_quote(&output::remote_text(tag))))
        .collect::<String>();
    let mut counts = candidates
        .iter()
        .filter_map(|r| {
            let id = r.get("id").and_then(Value::as_str)?;
            let count = if r.get("tagsTruncated").and_then(Value::as_bool) == Some(true) {
                32
            } else {
                tags(r).len()
            };
            Some((id, count))
        })
        .collect::<std::collections::HashMap<_, _>>();
    if let Some(existing) = body.get("tagMoves").and_then(Value::as_array) {
        for entry in existing {
            if let Some(count) = entry
                .get("revisionId")
                .and_then(Value::as_str)
                .and_then(|id| counts.get_mut(id))
            {
                *count += 1;
            }
        }
    }
    let mut moves = String::new();
    let mut any_move = false;
    for tag in &missing {
        let destination = candidates
            .iter()
            .filter_map(|r| r.get("id").and_then(Value::as_str))
            .find(|id| counts.get(id).is_some_and(|count| *count < 32));
        if let Some(id) = destination {
            *counts.get_mut(id).expect("candidate capacity exists") += 1;
            any_move = true;
            moves.push_str(&format!(
                " --move-tag {}",
                shell_quote(&format!(
                    "{}={}",
                    output::remote_text(tag),
                    output::remote_text(id)
                ))
            ));
        } else {
            moves.push_str(&format!(
                " --drop-tag {}",
                shell_quote(&output::remote_text(tag))
            ));
        }
    }
    let advice = if any_move {
        format!("retry with `{base}{moves}` or `{base}{drops}` to remove the tags")
    } else if archived {
        format!("retry with `{base}{drops}` to remove the tags")
    } else {
        format!(
            "retry with `{base}{drops}` to remove the tags, or use `wssp template archive {}`",
            shell_quote(&output::remote_text(template_id))
        )
    };
    error.context(format!("tag(s) {} point at revision {}; retiring it would leave them pointing at nothing; {advice}", missing.iter().map(|tag| format!("`{}`", output::remote_text(tag))).collect::<Vec<_>>().join(", "), output::remote_text(revision_id)))
}

pub fn run(args: &Args) -> Result<()> {
    match &args.command {
        Command::Set(args) => {
            output::set_json_errors(args.json);
            let client = client(args.json)?;
            require_feature(&client)?;
            let resolved = resolve::template(&client, &args.template, Archived::Fallback)?;
            let id = segment(resolve::id_or_value(resolved.as_ref(), &args.template)?)?;
            let revision = template::resolve_revision_id(&client, id, &args.revision)?;
            let result: Value = client
                .mutate(
                    Method::Put,
                    &format!("/v1/templates/{id}/tags/{}", args.tag),
                    &json!({"revisionId": revision}),
                )
                .map_err(template::write_error)?;
            if args.json {
                return output::json(&result);
            }
            let label = resolved
                .as_ref()
                .map_or_else(|| output::remote_text(id), |item| field(item, "slug"));
            output::line(format!(
                "tag {} of template {label} now points at revision {}",
                field(&result, "tag"),
                field(&result, "revisionId")
            ))
        }
        Command::Rm(args) => {
            output::set_json_errors(args.json);
            let pending = confirm::preflight(
                args.yes,
                args.json,
                &format!("remove tag `{}`", output::remote_text(&args.tag)),
            )?;
            let client = client(args.json)?;
            require_feature(&client)?;
            let resolved = resolve::template(&client, &args.template, Archived::Fallback)?;
            let id = segment(resolve::id_or_value(resolved.as_ref(), &args.template)?)?;
            pending.confirm(&format!("remove tag {} from template {}? creates using this tag will fail until it is set again", output::remote_text(&args.tag), output::remote_text(id)))?;
            let result: Value = client
                .send::<Value, Value>(
                    Method::Delete,
                    &format!("/v1/templates/{id}/tags/{}", args.tag),
                    None,
                )
                .map_err(|error| {
                    if crate::api::api_error_of(&error).is_some_and(|api| {
                        api.status == 404 && api.code == "sandbox.template_not_found"
                    }) {
                        error.context(format!(
                            "tag {} is not set on template {}",
                            output::remote_text(&args.tag),
                            output::remote_text(&args.template)
                        ))
                    } else {
                        template::write_error(error)
                    }
                })?;
            if args.json {
                return output::json(&result);
            }
            output::line(format!(
                "removed tag {} from template {}",
                field(&result, "tag"),
                field(&result, "templateId")
            ))
        }
    }
}
