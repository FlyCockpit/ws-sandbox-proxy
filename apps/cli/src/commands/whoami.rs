//! `wssp whoami`: the user login of this machine and, unless `--offline`,
//! what the server says about its key (`GET /v1/key`).

use anyhow::Result;
use serde::Serialize;

use crate::api::Client;
use crate::commands::login::{
    CredentialUseSummary, Granted, KeyInfo, can_author_templates, can_retire_templates,
    credential_permissions, format_credential_permissions,
};
use crate::output;
use crate::user_state::{CredentialSource, require_credential};

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Show only the saved login; make no network call.
    #[arg(long)]
    pub offline: bool,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WhoAmI<'a> {
    source: CredentialSource,
    server: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    templates: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    templates_retire: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credentials: Option<Vec<&'static str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential_use: Option<CredentialUseSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    login: Option<Granted<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<KeyInfo>,
}

pub fn run(args: &Args) -> Result<()> {
    output::set_json_errors(args.json);
    let credential = require_credential()?;
    let key = if args.offline {
        None
    } else {
        Some(Client::new(&credential)?.get::<KeyInfo>("/v1/key", &[])?)
    };
    let effective_scopes = key.as_ref().map(|key| key.scopes.as_slice()).or_else(|| {
        credential
            .login
            .as_ref()
            .map(|login| login.scopes.as_slice())
    });
    let key_credential_names: Option<Vec<String>> = key
        .as_ref()
        .filter(|key| {
            key.credential_mode
                .as_deref()
                .is_some_and(|mode| mode.eq_ignore_ascii_case("selected"))
        })
        .map(|key| key.credentials.iter().map(|c| c.name.clone()).collect());
    let effective_credential_use = match (&key, &credential.login) {
        (Some(key), _) => CredentialUseSummary::of(
            &key.scopes,
            Some(key.resource_mode.as_str()),
            key.credential_mode.as_deref(),
            &[],
            key_credential_names.as_deref(),
        ),
        (None, Some(login)) => CredentialUseSummary::of(
            &login.scopes,
            Some("allOwned"),
            login.credential_mode.as_deref(),
            &login.credential_ids,
            None,
        ),
        (None, None) => None,
    };
    let view = WhoAmI {
        source: credential.source,
        server: &credential.origin,
        login: credential.login.as_ref().map(Granted::of),
        templates: effective_scopes.map(can_author_templates),
        templates_retire: effective_scopes.map(can_retire_templates),
        credentials: effective_scopes.map(credential_permissions),
        credential_use: effective_credential_use,
        key,
    };
    if args.json {
        return output::json(&view);
    }
    let key_slugs: Option<Vec<String>> = view
        .key
        .as_ref()
        .filter(|key| key.pool_mode.eq_ignore_ascii_case("selected"))
        .map(|key| key.pools.iter().map(|p| p.slug.clone()).collect());
    match &view.login {
        Some(login) => login.print(key_slugs.as_deref(), key_credential_names.as_deref())?,
        None => {
            output::line(format!("server: {}", output::remote_text(view.server)))?;
            output::line("login: `WSSP_API_KEY` from the environment")?;
        }
    }
    if view.key.is_some() || view.login.is_none() {
        if let Some(templates) = view.templates {
            output::line(format!("key template authoring: {templates}"))?;
        }
        if let Some(templates_retire) = view.templates_retire {
            output::line(format!(
                "key template archive, retire and delete: {templates_retire}"
            ))?;
        }
        if let Some(credentials) = &view.credentials {
            output::line(format!(
                "key credentials: {}",
                format_credential_permissions(credentials, view.credential_use.as_ref())
            ))?;
        }
    }
    if let Some(key) = &view.key {
        for line in key_lines(key, view.login.is_some()) {
            output::line(line)?;
        }
    }
    Ok(())
}

fn key_lines(key: &KeyInfo, has_login: bool) -> Vec<String> {
    let mut lines = vec![
        format!(
            "key: {} ({}, {})",
            output::remote_text(&key.name),
            output::remote_text(&key.id),
            output::remote_text(&key.origin)
        ),
        format!(
            "scopes: {}",
            key.scopes
                .iter()
                .map(|scope| output::remote_text(scope))
                .collect::<Vec<_>>()
                .join(" ")
        ),
    ];
    // A saved login already printed its pools (as slugs) above.
    if !has_login && key.pool_mode == "selected" {
        let pools: Vec<String> = key
            .pools
            .iter()
            .map(|p| output::remote_text(&p.slug))
            .collect();
        lines.push(format!("key pools: {}", pools.join(", ")));
    }
    let limit = key
        .max_live_sandboxes
        .map_or_else(|| "no limit".to_owned(), |n| format!("limit {n}"));
    lines.push(format!("live sandboxes: {} ({limit})", key.live_sandboxes));
    lines.push(format!(
        "key expires: {}",
        output::remote_text(key.expires_at.as_deref().unwrap_or("never"))
    ));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_key_field_is_one_line_but_json_stays_raw() {
        let hostile = "value\u{202e}\x1b\n\tforged";
        let key: KeyInfo = serde_json::from_value(serde_json::json!({
            "id":hostile,"name":hostile,"origin":hostile,"scopes":[hostile],
            "resourceMode":"allOwned","poolMode":"selected",
            "pools":[{"id":hostile,"slug":hostile,"label":hostile}],
            "ownSandboxesOnly":false,"expiresAt":hostile,"maxLiveSandboxes":null,"liveSandboxes":0
        }))
        .unwrap();
        for has_login in [false, true] {
            for line in key_lines(&key, has_login) {
                let line = crate::output::one_line(&line);
                assert!(
                    !line.trim_end().chars().any(output::is_terminal_unsafe),
                    "{line:?}"
                );
            }
        }
        assert_eq!(serde_json::to_value(&key).unwrap()["id"], hostile);
        assert!(crate::output::one_line(&key_lines(&key, false)[0]).contains("\\u202e"));
    }
}
