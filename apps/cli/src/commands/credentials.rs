//! `wssp credentials …`: manage login definitions and inspect saved tool sign-ins
//! (`/v1/credential-definitions`, `/v1/credentials`). Values are write-only and
//! are never returned, accepted, printed or logged here.

use std::io::Read;
use std::path::PathBuf;

use anyhow::{Context, Result};
use serde_json::{Value, json};

use crate::api::{Client, Method};
use crate::commands::resolve::field;
use crate::commands::sandbox::{client, print_next_cursor, segment};
use crate::commands::template::ListArgs;
use crate::exit::{CodedError, ExitCode};
use crate::output;

const MAX_PAGES: usize = 100;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: CredentialsCommand,
}

#[derive(Debug, clap::Subcommand)]
pub enum CredentialsCommand {
    /// List, inspect, add or archive login definitions.
    #[command(visible_alias = "definition")]
    Definitions(DefinitionsArgs),
    /// List saved tool sign-ins visible to this login (metadata only).
    List(ListArgs),
    /// Show metadata for one saved tool sign-in (never prints a value).
    Get(GetArgs),
}

#[derive(Debug, clap::Args)]
pub struct DefinitionsArgs {
    #[command(subcommand)]
    pub command: DefinitionsCommand,
}

#[derive(Debug, clap::Subcommand)]
pub enum DefinitionsCommand {
    /// List login definition versions (newest first, one bounded page).
    List(ListArgs),
    /// Show one login definition version and its document.
    Get(DefinitionGetArgs),
    /// Validate a login definition file locally and upload it as the next version.
    Add(AddDefinitionArgs),
    /// Archive a login definition version so new logins cannot pin it.
    Archive(ArchiveDefinitionArgs),
}

#[derive(Debug, clap::Args)]
pub struct GetArgs {
    /// Tool sign-in id or name.
    #[arg(value_name = "LOGIN")]
    pub id: String,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct DefinitionGetArgs {
    /// Login definition id or unique active slug.
    #[arg(value_name = "DEFINITION")]
    pub id: String,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct ArchiveDefinitionArgs {
    /// Login definition id.
    #[arg(value_name = "ID")]
    pub id: String,
    /// Confirm archiving without prompting; required with `--json` or when stdin is not a terminal.
    #[arg(short, long)]
    pub yes: bool,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct AddDefinitionArgs {
    /// Path to a JSON login definition v1 file (validated locally before upload).
    #[arg(value_name = "FILE")]
    pub file: PathBuf,
    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

pub fn run(args: &Args) -> Result<()> {
    match &args.command {
        CredentialsCommand::Definitions(args) => run_definitions(args),
        CredentialsCommand::List(args) => list_credentials(args),
        CredentialsCommand::Get(args) => get_credential(args),
    }
}

fn run_definitions(args: &DefinitionsArgs) -> Result<()> {
    match &args.command {
        DefinitionsCommand::List(args) => list_definitions(args),
        DefinitionsCommand::Get(args) => get_definition(args),
        DefinitionsCommand::Add(args) => add_definition(args),
        DefinitionsCommand::Archive(args) => archive_definition(args),
    }
}

fn is_scope_forbidden(error: &anyhow::Error) -> bool {
    crate::api::api_error_of(error).is_some_and(|api| {
        api.status == 403
            && (api.code.eq_ignore_ascii_case("forbidden")
                || api.code.to_ascii_lowercase().contains("insufficient_scope"))
    })
}

pub(crate) fn read_error(error: anyhow::Error) -> anyhow::Error {
    if is_scope_forbidden(&error) {
        error.context("this login cannot read tool sign-ins or definitions; log in again with 'wssp login --access write --credentials read' and tick \"Read saved tool sign-ins and definitions\" on the approval page (or use an SDK key that holds credentials:read)")
    } else {
        error
    }
}

pub(crate) fn write_error(error: anyhow::Error) -> anyhow::Error {
    if is_scope_forbidden(&error) {
        error.context("this login cannot manage tool sign-ins or definitions; log in again with 'wssp login --access write --credentials write' and tick \"Manage saved tool sign-ins and definitions\" on the approval page (or use an SDK key that holds credentials:write)")
    } else {
        error
    }
}

pub(crate) fn use_error(error: anyhow::Error) -> anyhow::Error {
    if is_scope_forbidden(&error) {
        error.context("this login cannot use tool sign-ins in sandboxes; log in again with 'wssp login --access write --credentials use:<login>' (or '--credentials use:all' for all logins) and confirm the tool sign-in grant on the approval page (or use an SDK key that holds credentials:use and sandboxes:manage)")
    } else {
        error
    }
}

fn page_query(args: &ListArgs) -> Vec<(&'static str, String)> {
    let mut query = Vec::new();
    if let Some(limit) = args.limit {
        query.push(("limit", limit.to_string()));
    }
    if let Some(cursor) = &args.cursor {
        query.push(("cursor", cursor.clone()));
    }
    query
}

fn list_definitions(args: &ListArgs) -> Result<()> {
    let client = client(args.json)?;
    let query = page_query(args);
    let page: Value = client
        .get("/v1/credential-definitions", &query)
        .map_err(read_error)?;
    if args.json {
        return output::json(&page);
    }
    let items = page
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if items.is_empty() {
        output::line("no login definitions")?;
    } else {
        output::line(format!(
            "{:<26} {:<24} {:>3} {:<28} ARCHIVED",
            "ID", "SLUG", "VER", "DISPLAY NAME"
        ))?;
    }
    for item in &items {
        output::line(format!(
            "{:<26} {:<24} {:>3} {:<28} {}",
            field(item, "id"),
            field(item, "slug"),
            field(item, "version"),
            field(item, "displayName"),
            field(item, "archivedAt")
        ))?;
    }
    let mut command = String::from("wssp credentials definitions list");
    if let Some(limit) = args.limit {
        command.push_str(&format!(" --limit {limit}"));
    }
    print_next_cursor(&page, &command)
}

fn get_definition(args: &DefinitionGetArgs) -> Result<()> {
    let client = client(args.json)?;
    let id = match segment(&args.id) {
        Ok(id) => match client.get::<Value>(&format!("/v1/credential-definitions/{id}"), &[]) {
            Ok(detail) => return print_definition_detail(&detail, args.json),
            Err(error)
                if crate::api::api_error_of(&error)
                    .is_some_and(|api| api.code == "credential.definition_not_found") =>
            {
                resolve_definition_id(&client, &args.id)?.unwrap_or_else(|| id.to_owned())
            }
            Err(error) => return Err(read_error(error)),
        },
        Err(_) => resolve_definition_id(&client, &args.id)?.ok_or_else(|| {
            anyhow::anyhow!(
                "login definition `{}` not found; run 'wssp credentials definitions list' to see your definitions",
                output::remote_text(&args.id)
            )
            .context(CodedError::new(ExitCode::NotFound))
        })?,
    };
    let detail: Value = client
        .get(
            &format!("/v1/credential-definitions/{}", segment(&id)?),
            &[],
        )
        .map_err(read_error)?;
    print_definition_detail(&detail, args.json)
}

fn print_definition_detail(detail: &Value, json_mode: bool) -> Result<()> {
    if json_mode {
        return output::json(detail);
    }
    for key in [
        "id",
        "slug",
        "version",
        "displayName",
        "digest",
        "archivedAt",
        "createdAt",
    ] {
        output::line(format!("{key}: {}", field(detail, key)))?;
    }
    if let Some(warnings) = detail.get("warnings").and_then(Value::as_array) {
        for warning in warnings.iter().filter_map(Value::as_str) {
            output::line(format!("warning: {}", output::remote_text(warning)))?;
        }
    }
    if let Some(document) = detail.get("document") {
        output::line(format!(
            "document: {}",
            output::remote_text(&format!("{document}"))
        ))?;
    }
    Ok(())
}

fn read_bounded_definition_file(path: &std::path::Path) -> Result<String> {
    let limit = login_definition::limits::DOCUMENT_TEXT_MAX_BYTES;
    let file = std::fs::File::open(path)
        .with_context(|| format!("could not open definition file `{}`", path.display()))
        .context(CodedError::new(ExitCode::Usage))?;
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("could not read definition file `{}`", path.display()))?;
    if bytes.is_empty() {
        return Err(anyhow::anyhow!(
            "definition file `{}` is empty",
            path.display()
        ))
        .context(CodedError::new(ExitCode::Usage));
    }
    if bytes.len() > limit {
        return Err(anyhow::anyhow!(
            "definition file `{}` exceeds the {limit}-byte limit",
            path.display()
        ))
        .context(CodedError::new(ExitCode::Usage));
    }
    String::from_utf8(bytes)
        .with_context(|| format!("definition file `{}` must be valid UTF-8", path.display()))
        .context(CodedError::new(ExitCode::Usage))
}

fn validate_definition_locally(text: &str) -> Result<login_definition::ParsedDefinition> {
    // The server's create order: the shared name rule first (with the refused
    // character), then the definition parser, whose accepted set stays put for
    // stored, digest-pinned definitions.
    if let Some(code_point) = serde_json::from_str::<Value>(text)
        .ok()
        .as_ref()
        .and_then(|document| document.get("displayName"))
        .and_then(Value::as_str)
        .and_then(crate::display_text::display_text_problem)
    {
        return Err(anyhow::anyhow!(
            "invalid login definition (`definition.invalid`): `displayName`: {}",
            crate::display_text::display_text_message(&code_point)
        ))
        .context(CodedError::new(ExitCode::Usage));
    }
    login_definition::parse_definition_str(text)
        .map(|(_, parsed)| parsed)
        .map_err(|err| {
            let issues = err
                .issues
                .iter()
                .map(|issue| {
                    if issue.path.is_empty() {
                        issue.message.clone()
                    } else {
                        format!("`{}`: {}", issue.path, issue.message)
                    }
                })
                .collect::<Vec<_>>()
                .join("; ");
            anyhow::anyhow!(
                "invalid login definition (`{}`): {issues}",
                err.code.as_str()
            )
            .context(CodedError::new(ExitCode::Usage))
        })
}

fn add_definition(args: &AddDefinitionArgs) -> Result<()> {
    output::set_json_errors(args.json);
    let text = read_bounded_definition_file(&args.file)?;
    let _parsed = validate_definition_locally(&text)?;
    let client = client(args.json)?;
    let created: Value = client
        .send(
            Method::Post,
            "/v1/credential-definitions",
            Some(&json!({ "text": text })),
        )
        .map_err(write_error)?;
    if args.json {
        return output::json(&created);
    }
    for key in ["id", "slug", "version", "displayName", "digest"] {
        output::line(format!("{key}: {}", field(&created, key)))?;
    }
    if let Some(warnings) = created.get("warnings").and_then(Value::as_array) {
        for warning in warnings.iter().filter_map(Value::as_str) {
            output::warning(output::remote_text(warning))?;
        }
    }
    Ok(())
}

fn archive_definition(args: &ArchiveDefinitionArgs) -> Result<()> {
    let client = client(args.json)?;
    let id = segment(&args.id)?;
    let shown = output::remote_text(id);
    crate::commands::confirm::destructive(
        args.yes,
        args.json,
        &format!("archive login definition `{shown}`? New logins can no longer pin it"),
        &format!("archive login definition `{shown}`"),
    )?;
    let archived: Value = client
        .send::<Value, Value>(
            Method::Delete,
            &format!("/v1/credential-definitions/{id}"),
            None,
        )
        .map_err(write_error)?;
    if args.json {
        return output::json(&archived);
    }
    output::line(format!(
        "archived login definition {} ({} v{})",
        field(&archived, "id"),
        field(&archived, "slug"),
        field(&archived, "version")
    ))?;
    output::line(format!("archivedAt: {}", field(&archived, "archivedAt")))
}

fn list_credentials(args: &ListArgs) -> Result<()> {
    let client = client(args.json)?;
    let query = page_query(args);
    let page: Value = client.get("/v1/credentials", &query).map_err(read_error)?;
    if args.json {
        return output::json(&page);
    }
    let items = page
        .get("items")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if items.is_empty() {
        output::line("no tool sign-ins")?;
    } else {
        output::line(format!(
            "{:<26} {:<24} {:<24} {:<10} DELIVERY",
            "ID", "NAME", "DEFINITION", "MODE"
        ))?;
    }
    for item in &items {
        let def = item.get("definition").map_or_else(
            || "-".to_owned(),
            |d| format!("{} v{}", field(d, "slug"), field(d, "version")),
        );
        output::line(format!(
            "{:<26} {:<24} {:<24} {:<10} {}",
            field(item, "id"),
            field(item, "name"),
            def,
            field(item, "mode"),
            field(item, "delivery")
        ))?;
    }
    let mut command = String::from("wssp credentials list");
    if let Some(limit) = args.limit {
        command.push_str(&format!(" --limit {limit}"));
    }
    print_next_cursor(&page, &command)
}

fn get_credential(args: &GetArgs) -> Result<()> {
    let client = client(args.json)?;
    let id = match segment(&args.id) {
        Ok(id) => match client.get::<Value>(&format!("/v1/credentials/{id}"), &[]) {
            Ok(detail) => return print_credential_detail(&detail, args.json),
            Err(error)
                if crate::api::api_error_of(&error)
                    .is_some_and(|api| api.code == "credential.not_found") =>
            {
                resolve_credential_id(&client, &args.id)?
            }
            Err(error) => return Err(read_error(error)),
        },
        Err(_) => resolve_credential_id(&client, &args.id)?,
    };
    let detail: Value = client
        .get(&format!("/v1/credentials/{}", segment(&id)?), &[])
        .map_err(read_error)?;
    print_credential_detail(&detail, args.json)
}

fn print_credential_detail(detail: &Value, json_mode: bool) -> Result<()> {
    if json_mode {
        return output::json(detail);
    }
    for key in [
        "id",
        "name",
        "mode",
        "delivery",
        "copyBack",
        "checkpointIntervalMin",
        "foreignAllowed",
        "definitionDigest",
        "createdAt",
        "updatedAt",
    ] {
        output::line(format!("{key}: {}", field(detail, key)))?;
    }
    if let Some(def) = detail.get("definition") {
        output::line(format!(
            "definition: {} ({} v{}, {})",
            field(def, "id"),
            field(def, "slug"),
            field(def, "version"),
            field(def, "displayName")
        ))?;
    }
    Ok(())
}

fn resolve_definition_id(client: &Client, selector: &str) -> Result<Option<String>> {
    let mut cursor: Option<String> = None;
    let mut seen = std::collections::HashSet::new();
    let mut matches = Vec::new();
    for _ in 0..MAX_PAGES {
        let mut query = vec![("limit", "100".to_owned())];
        if let Some(c) = &cursor {
            query.push(("cursor", c.clone()));
        }
        let page: Value = match client.get("/v1/credential-definitions", &query) {
            Ok(page) => page,
            Err(error) if crate::api::api_error_of(&error).is_some_and(|a| a.status == 403) => {
                return Ok(None);
            }
            Err(error) => return Err(read_error(error)),
        };
        if let Some(items) = page.get("items").and_then(Value::as_array) {
            for item in items {
                if item.get("id").and_then(Value::as_str) == Some(selector) {
                    return Ok(Some(selector.to_owned()));
                }
                if item.get("archivedAt").is_some_and(|v| !v.is_null()) {
                    continue;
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
            "the login definition list made no progress"
        );
        cursor = Some(next.to_owned());
    }
    match matches.as_slice() {
        [one] => Ok(Some(
            one.get("id")
                .and_then(Value::as_str)
                .context("login definition has no id")?
                .to_owned(),
        )),
        [] => Ok(None),
        _ => Err(anyhow::Error::new(output::Listing {
            head: format!(
                "login definition \"{}\" is ambiguous; it matches {} active versions:",
                output::remote_text(selector),
                matches.len()
            ),
            items: matches
                .iter()
                .map(|item| {
                    format!(
                        "{}  {}  v{}",
                        field(item, "id"),
                        field(item, "slug"),
                        field(item, "version")
                    )
                })
                .collect(),
            tail: Some("pass the definition id instead".to_owned()),
        }))
        .context(CodedError::new(ExitCode::Conflict)),
    }
}

/// Resolve a tool sign-in id or name to its `credentialId`. If the key lacks
/// `credentials:read` (HTTP 403), resolve against the key's live allowlist
/// (`GET /v1/key`), then fall back to using `selector` as a literal id.
pub(crate) fn resolve_credential_id(client: &Client, selector: &str) -> Result<String> {
    resolve_credential(client, selector).map(|(id, _)| id)
}

/// The boolean records a literal fallback after name lookup was unavailable.
pub(crate) fn resolve_credential(client: &Client, selector: &str) -> Result<(String, bool)> {
    let mut cursor: Option<String> = None;
    let mut seen = std::collections::HashSet::new();
    let mut seen_ids = std::collections::HashSet::new();
    let mut exact_names = Vec::new();
    let mut ci_names = Vec::new();
    let needle_ci = selector.trim().to_lowercase();
    for _ in 0..MAX_PAGES {
        let mut query = vec![("limit", "100".to_owned())];
        if let Some(c) = &cursor {
            query.push(("cursor", c.clone()));
        }
        let page: Value = match client.get("/v1/credentials", &query) {
            Ok(page) => page,
            Err(error) if crate::api::api_error_of(&error).is_some_and(|a| a.status == 403) => {
                return resolve_from_self_key(client, selector);
            }
            Err(error) => return Err(read_error(error)),
        };
        if let Some(items) = page.get("items").and_then(Value::as_array) {
            for item in items {
                let Some(id) = item.get("id").and_then(Value::as_str) else {
                    continue;
                };
                if id == selector {
                    return Ok((segment(id)?.to_owned(), false));
                }
                if !seen_ids.insert(id.to_owned()) {
                    continue;
                }
                if let Some(name) = item.get("name").and_then(Value::as_str) {
                    if name == selector {
                        exact_names.push(item.clone());
                    } else if name.trim().to_lowercase() == needle_ci {
                        ci_names.push(item.clone());
                    }
                }
            }
        }
        let Some(next) = page.get("nextCursor").and_then(Value::as_str) else {
            break;
        };
        anyhow::ensure!(
            seen.insert(next.to_owned()),
            "the credentials list made no progress"
        );
        cursor = Some(next.to_owned());
    }
    let matches = if exact_names.is_empty() {
        ci_names
    } else {
        exact_names
    };
    match matches.as_slice() {
        [one] => Ok((
            segment(
                one.get("id")
                    .and_then(Value::as_str)
                    .context("credential has no id")?,
            )?
            .to_owned(),
            false,
        )),
        [] => Err(anyhow::anyhow!(
            "tool sign-in `{}` not found; run 'wssp credentials list' to see your tool sign-ins",
            output::remote_text(selector)
        ))
        .context(CodedError::new(ExitCode::NotFound)),
        _ => Err(anyhow::Error::new(output::Listing {
            head: format!(
                "tool sign-in \"{}\" is ambiguous; it matches {} tool sign-ins:",
                output::remote_text(selector),
                matches.len()
            ),
            items: matches
                .iter()
                .map(|item| format!("{}  {}", field(item, "id"), field(item, "name")))
                .collect(),
            tail: Some("pass the tool sign-in id instead".to_owned()),
        }))
        .context(CodedError::new(ExitCode::Conflict)),
    }
}

/// Fallback when a key holds `credentials:use` without `credentials:read`:
/// inspect `GET /v1/key` (which requires no scope) to resolve names inside the
/// key's live login allowlist before falling back to a literal credential id.
fn resolve_from_self_key(client: &Client, selector: &str) -> Result<(String, bool)> {
    if let Ok(key) = client.get::<crate::commands::login::KeyInfo>("/v1/key", &[]) {
        if let Some(exact_id) = key.credentials.iter().find(|c| c.id == selector) {
            return Ok((segment(&exact_id.id)?.to_owned(), false));
        }
        let exact: Vec<_> = key
            .credentials
            .iter()
            .filter(|c| c.name == selector)
            .collect();
        let needle_ci = selector.trim().to_lowercase();
        let matches: Vec<_> = if exact.is_empty() {
            key.credentials
                .iter()
                .filter(|c| c.name.trim().to_lowercase() == needle_ci)
                .collect()
        } else {
            exact
        };
        if let [one] = matches.as_slice() {
            return Ok((segment(&one.id)?.to_owned(), false));
        }
        if matches.len() > 1 {
            return Err(anyhow::Error::new(output::Listing {
                head: format!(
                    "tool sign-in \"{}\" is ambiguous; it matches {} allowlisted tool sign-ins:",
                    output::remote_text(selector),
                    matches.len()
                ),
                items: matches
                    .iter()
                    .map(|item| {
                        format!(
                            "{}  {}",
                            output::remote_text(&item.id),
                            output::remote_text(&item.name)
                        )
                    })
                    .collect(),
                tail: Some("pass the tool sign-in id instead".to_owned()),
            }))
            .context(CodedError::new(ExitCode::Conflict));
        }
    }
    Ok((segment(selector)?.to_owned(), true))
}

pub(crate) fn credential_use_error(error: anyhow::Error, unresolved: bool) -> anyhow::Error {
    if unresolved
        && crate::api::api_error_of(&error).is_some_and(|api| {
            api.status == 404 && (api.code == "credential.not_found" || api.code == "NOT_FOUND")
        })
    {
        error.context("resolving a tool sign-in by name needs credentials:read; log in again with 'wssp login --access write --credentials read,use:<login>' (or read,use:all), or pass the credential id from 'wssp credentials list' with a login that has credentials:read")
    } else {
        use_error(error)
    }
}
