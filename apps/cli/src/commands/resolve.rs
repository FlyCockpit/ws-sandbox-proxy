//! Bounded name resolution for resources visible to the user login.

use anyhow::{Context, Result};
use serde_json::Value;

use crate::api::Client;
use crate::exit::{CodedError, ExitCode};
use crate::output;

const MAX_PAGES: usize = 100;

#[derive(Clone, Copy)]
pub(crate) enum Resource {
    Pool,
    Host,
    Template,
}

impl Resource {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Pool => "pool",
            Self::Host => "host",
            Self::Template => "template",
        }
    }

    fn path(self) -> String {
        format!("/v1/{}s", self.name())
    }
}

/// Safe human rendering of API fields; JSON output retains the original values.
pub(crate) fn field(value: &Value, key: &str) -> String {
    match value.get(key) {
        Some(Value::String(text)) => output::remote_message(text),
        Some(Value::Null) | None => "-".to_owned(),
        Some(other) => output::remote_message(&other.to_string()),
    }
}

pub(crate) fn owner(value: &Value) -> String {
    value
        .get("owner")
        .map_or_else(|| "you".to_owned(), |owner| field(owner, "name"))
}

pub(crate) fn id(value: &Value) -> Result<&str> {
    crate::commands::sandbox::segment(
        value
            .get("id")
            .and_then(Value::as_str)
            .context("resource has no id")?,
    )
}

fn page(client: &Client, resource: Resource, cursor: Option<&str>) -> Result<Value> {
    let mut query = vec![("limit", "100".to_owned())];
    if let Some(cursor) = cursor {
        query.push(("cursor", cursor.to_owned()));
    }
    client.get(&resource.path(), &query)
}

/// Scan all pages, or stop as soon as the visitor finds an exact id. Repeated
/// cursors (including cycles) cannot silently produce a partial resolution.
fn scan(
    resource: Resource,
    mut fetch: impl FnMut(Option<&str>) -> Result<Value>,
    mut visit: impl FnMut(&Value) -> bool,
    searching: Option<&str>,
) -> Result<()> {
    let mut cursor: Option<String> = None;
    let mut seen = std::collections::HashSet::new();
    let mut searched = 0;
    for _ in 0..MAX_PAGES {
        let page = fetch(cursor.as_deref())?;
        if let Some(items) = page.get("items").and_then(Value::as_array) {
            searched += items.len();
            for item in items {
                if visit(item) {
                    return Ok(());
                }
            }
        }
        let Some(next) = page.get("nextCursor").and_then(Value::as_str) else {
            return Ok(());
        };
        anyhow::ensure!(
            seen.insert(next.to_owned()),
            "the {} list made no progress",
            resource.name()
        );
        cursor = Some(next.to_owned());
    }
    let name = resource.name();
    if let Some(value) = searching {
        anyhow::bail!(
            "searched {searched} {name}s without finding {name} `{}` (the search stops after {MAX_PAGES} pages)",
            output::remote_message(value)
        );
    }
    anyhow::bail!("the {name} list search stops after {MAX_PAGES} pages")
}

pub(crate) fn all(client: &Client, resource: Resource) -> Result<Vec<Value>> {
    let mut items = Vec::new();
    scan(
        resource,
        |cursor| page(client, resource, cursor),
        |item| {
            items.push(item.clone());
            false
        },
        None,
    )?;
    Ok(items)
}

/// Discovery is optional for literal ids. Only an HTTP 403 permits callers to
/// use the original value; every other lookup failure remains authoritative.
pub(crate) fn resolve(client: &Client, resource: Resource, value: &str) -> Result<Option<Value>> {
    match resolve_with(resource, value, |cursor| page(client, resource, cursor)) {
        Ok(found) => Ok(Some(found)),
        Err(error) if crate::api::api_error_of(&error).is_some_and(|api| api.status == 403) => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn id_or_value<'a>(resolved: Option<&'a Value>, value: &'a str) -> Result<&'a str> {
    match resolved {
        Some(found) => id(found),
        None => Ok(value),
    }
}

fn resolve_with(
    resource: Resource,
    value: &str,
    fetch: impl FnMut(Option<&str>) -> Result<Value>,
) -> Result<Value> {
    let mut exact = None;
    let mut slugs = Vec::new();
    let mut labels = Vec::new();
    let label = value.trim().to_lowercase();
    let mut ids = std::collections::HashSet::new();
    scan(
        resource,
        fetch,
        |item| {
            if item.get("id").and_then(Value::as_str) == Some(value) {
                exact = Some(item.clone());
                return true;
            }
            if matches!(resource, Resource::Template)
                && item.get("archivedAt").is_some_and(|v| !v.is_null())
            {
                return false;
            }
            // A resource repeated across pages is still a single match.
            if let Some(id) = item.get("id").and_then(Value::as_str)
                && !ids.insert(id.to_owned())
            {
                return false;
            }
            if item.get("slug").and_then(Value::as_str) == Some(value) {
                slugs.push(item.clone());
            }
            if item
                .get("label")
                .and_then(Value::as_str)
                .is_some_and(|text| text.trim().to_lowercase() == label)
            {
                labels.push(item.clone());
            }
            false
        },
        Some(value),
    )?;
    if let Some(exact) = exact {
        return Ok(exact);
    }
    let matches = if slugs.is_empty() { labels } else { slugs };
    let name = resource.name();
    match matches.as_slice() {
        [found] => Ok(found.clone()),
        [] => Err(anyhow::anyhow!(
            "{name} `{}` not found; run 'wssp {name} list' to see your {name}s",
            output::remote_message(value)
        ))
        .context(CodedError::new(ExitCode::NotFound)),
        _ => {
            let mut message = format!(
                "{name} \"{}\" is ambiguous; it matches {} {name}s:",
                output::remote_message(value),
                matches.len()
            );
            for item in &matches {
                message.push_str(&format!(
                    "\n  {}  {}  {}  (owner: {})",
                    field(item, "id"),
                    field(item, "slug"),
                    field(item, "label"),
                    owner(item)
                ));
            }
            message.push_str(&format!(
                "\npass the id instead, e.g. --{name} {}",
                field(&matches[0], "id")
            ));
            Err(anyhow::anyhow!(message)).context(CodedError::new(ExitCode::Conflict))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rows(items: Value) -> Value {
        json!({"items":items,"nextCursor":null})
    }

    #[test]
    fn id_wins_over_slug_and_label_and_stops_early() {
        let found = resolve_with(Resource::Pool, "chosen", |_| {
            Ok(json!({"items":[
            {"id":"other","slug":"chosen","label":"chosen"},
            {"id":"chosen","slug":"different"}
        ],"nextCursor":"more"}))
        })
        .unwrap();
        assert_eq!(found["id"], "chosen");
    }

    #[test]
    fn slug_wins_over_trimmed_case_insensitive_label() {
        let items = rows(json!([
            {"id":"a","slug":"different","label":" NAME "},
            {"id":"b","slug":"name","label":"Different"}
        ]));
        assert_eq!(
            resolve_with(Resource::Host, "name", |_| Ok(items.clone())).unwrap()["id"],
            "b"
        );
        assert_eq!(
            resolve_with(Resource::Host, " NaMe ", |_| Ok(items.clone())).unwrap()["id"],
            "a"
        );
    }

    #[test]
    fn ambiguity_lists_matches_and_owners() {
        let error = resolve_with(Resource::Pool, "same", |_| {
            Ok(rows(json!([
                {"id":"a","slug":"same","label":"One"},
                {"id":"b","slug":"same","label":"Two","owner":{"name":"Alice"}}
            ])))
        })
        .unwrap_err();
        assert_eq!(crate::exit::code_for(&error), ExitCode::Conflict);
        let message = crate::exit::message_for(&error);
        for needle in [
            "matches 2 pools",
            "a  same  One  (owner: you)",
            "b  same  Two  (owner: Alice)",
            "--pool a",
        ] {
            assert!(message.contains(needle), "{message}");
        }
    }

    #[test]
    fn archived_templates_only_match_by_id_and_not_found_has_hint() {
        let item = rows(json!([{"id":"a","slug":"old","label":"Old","archivedAt":"date"}]));
        for value in ["old", " OLD "] {
            let error = resolve_with(Resource::Template, value, |_| Ok(item.clone())).unwrap_err();
            assert_eq!(crate::exit::code_for(&error), ExitCode::NotFound);
            assert!(crate::exit::message_for(&error).contains("run 'wssp template list'"));
        }
        assert_eq!(
            resolve_with(Resource::Template, "a", |_| Ok(item.clone())).unwrap()["id"],
            "a"
        );
    }

    #[test]
    fn scans_pages_before_deciding_slug_or_label() {
        let mut calls = 0;
        let found = resolve_with(Resource::Pool, "pick", |cursor| {
            calls += 1;
            Ok(if cursor.is_none() {
                json!({"items":[{"id":"a","label":"pick"}],"nextCursor":"second"})
            } else {
                assert_eq!(cursor, Some("second"));
                rows(json!([{"id":"b","slug":"pick"}]))
            })
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(found["id"], "b");
    }

    #[test]
    fn exact_id_on_a_later_page_beats_earlier_slug_matches() {
        let found = resolve_with(Resource::Pool, "chosen", |cursor| {
            Ok(if cursor.is_none() {
                json!({"items":[{"id":"a","slug":"chosen"},{"id":"b","slug":"chosen"}],"nextCursor":"second"})
            } else {
                json!({"items":[{"id":"chosen","slug":"different"}],"nextCursor":"unused"})
            })
        }).unwrap();
        assert_eq!(found["id"], "chosen");
    }

    #[test]
    fn guards_no_progress_and_page_cap() {
        let error = resolve_with(Resource::Pool, "missing", |_| {
            Ok(json!({"items":[],"nextCursor":"same"}))
        })
        .unwrap_err();
        assert!(error.to_string().contains("made no progress"));
        let mut pages = 0;
        let error = resolve_with(Resource::Pool, "missing", |_| {
            pages += 1;
            Ok(json!({"items":[],"nextCursor":pages.to_string()}))
        })
        .unwrap_err();
        assert_eq!(pages, 100);
        assert!(error.to_string().contains("stops after 100 pages"));
    }
}
