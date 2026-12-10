//! `wssp login`: request a user login through the device flow.

use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::auth::{
    DeviceFlowTiming, MAX_LOGIN_DURATION, approval_url, is_invalid_scope_refusal, poll_device_flow,
    start_device_authorization,
};
use crate::exit::{CodedError, ExitCode};
use crate::host_role::HostRole;
use crate::output;
use crate::user_state::{UserLogin, UserStore, validate_sdk_key};

/// The device authorization scope of a user login.
pub const USER_LOGIN_SCOPE: &str = "user-login";

/// Shown on an enrolled host: the daemon user can read this login.
pub const HOST_MACHINE_WARNING: &str = "this machine is an enrolled wssp host: host commands that agents run here (`hosts:execute`, `hosts:files`) run as this user and could read the saved login; prefer `wssp login` on a machine that is not a host, or a short expiry and read access";

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Server origin, e.g. `https://wssp.example.com` (default: the origin of the current login).
    #[arg(long, value_name = "URL")]
    pub server: Option<String>,

    /// Add PEM CA certificates to webpki roots for this server (saved with the login; `WSSP_CA_FILE` overrides).
    #[arg(long, value_name = "PATH")]
    pub ca_file: Option<PathBuf>,

    /// Request read or write access.
    #[arg(long, value_enum)]
    pub access: Option<Access>,

    /// Request template creation, builds and capture (requires --access write).
    #[arg(long, requires = "access")]
    pub templates: bool,

    /// Request archiving, retiring and permanently deleting templates (requires --access write).
    #[arg(long, requires = "access")]
    pub templates_retire: bool,

    /// Request tool sign-in scopes: `read`, `write`, `use:<login>[,<login>…]`, or `use:all` (repeatable; requires --access write).
    #[arg(long, value_name = "SPEC", requires = "access")]
    pub credentials: Vec<String>,

    /// Request up to 50 distinct pool IDs or slugs, separated by commas.
    #[arg(long, value_delimiter = ',', value_name = "REF", value_parser = parse_pool)]
    pub pools: Vec<String>,

    /// Request access only to sandboxes created by this login.
    #[arg(long)]
    pub own_only: bool,

    /// Request a live sandbox limit (1 to 1000).
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..=1000))]
    pub limit: Option<u32>,

    /// Request an expiry in days (1, 7, 30, or 90).
    #[arg(long, value_name = "DAYS", value_parser = parse_expiry)]
    pub expires: Option<u32>,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

impl Access {
    fn label(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct CredentialRequest {
    read: bool,
    write: bool,
    use_mode: Option<CredentialUseRequest>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum CredentialUseRequest {
    All,
    Selected(Vec<String>),
}

fn is_valid_credential_ref(value: &str) -> bool {
    let utf16_len = value.encode_utf16().count();
    utf16_len > 0
        && utf16_len <= 191
        && value.trim() == value
        && !value.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn encode_credential_ref(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_' | b'.' | b'~') {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn parse_credential_specs(specs: &[String]) -> Result<CredentialRequest> {
    let mut req = CredentialRequest::default();
    for spec in specs {
        if spec.is_empty() {
            return Err(anyhow::anyhow!(
                "--credentials cannot be empty; use `read`, `write`, `use:<login>[,<login>…]`, or `use:all`"
            ))
            .context(CodedError::new(ExitCode::Usage));
        }
        let parts: Vec<&str> = spec.split(',').collect();
        let mut idx = 0;
        while idx < parts.len() {
            let part = parts[idx];
            match part {
                "read" => {
                    if req.read {
                        return Err(anyhow::anyhow!(
                            "--credentials permissions must be distinct"
                        ))
                        .context(CodedError::new(ExitCode::Usage));
                    }
                    req.read = true;
                    idx += 1;
                }
                "write" => {
                    if req.write {
                        return Err(anyhow::anyhow!(
                            "--credentials permissions must be distinct"
                        ))
                        .context(CodedError::new(ExitCode::Usage));
                    }
                    req.write = true;
                    idx += 1;
                }
                "use" => {
                    return Err(anyhow::anyhow!(
                        "--credentials use requires login names or `all` (e.g. `--credentials use:<login>` or `--credentials use:all`)"
                    ))
                    .context(CodedError::new(ExitCode::Usage));
                }
                other if other.starts_with("use:") => {
                    let first = &other["use:".len()..];
                    let mut refs: Vec<&str> = Vec::with_capacity(parts.len() - idx);
                    refs.push(first);
                    refs.extend_from_slice(&parts[idx + 1..]);
                    if refs.len() == 1 && refs[0] == "all" {
                        match &req.use_mode {
                            Some(CredentialUseRequest::All) => {
                                return Err(anyhow::anyhow!(
                                    "--credentials use:all may be given only once"
                                ))
                                .context(CodedError::new(ExitCode::Usage));
                            }
                            Some(CredentialUseRequest::Selected(_)) => {
                                return Err(anyhow::anyhow!(
                                    "cannot combine `--credentials use:all` with specific logins"
                                ))
                                .context(CodedError::new(ExitCode::Usage));
                            }
                            None => req.use_mode = Some(CredentialUseRequest::All),
                        }
                    } else {
                        if matches!(req.use_mode, Some(CredentialUseRequest::All)) {
                            return Err(anyhow::anyhow!(
                                "cannot combine `--credentials use:all` with specific logins"
                            ))
                            .context(CodedError::new(ExitCode::Usage));
                        }
                        let selected = match &mut req.use_mode {
                            Some(CredentialUseRequest::Selected(existing)) => existing,
                            None => {
                                req.use_mode = Some(CredentialUseRequest::Selected(Vec::new()));
                                match &mut req.use_mode {
                                    Some(CredentialUseRequest::Selected(v)) => v,
                                    _ => unreachable!(),
                                }
                            }
                            Some(CredentialUseRequest::All) => unreachable!(),
                        };
                        for login_ref in refs {
                            if login_ref == "all" {
                                return Err(anyhow::anyhow!(
                                    "cannot combine `use:all` with specific logins"
                                ))
                                .context(CodedError::new(ExitCode::Usage));
                            }
                            if !is_valid_credential_ref(login_ref) {
                                return Err(anyhow::anyhow!(
                                    "invalid login ref `{login_ref}` in `--credentials use:`"
                                ))
                                .context(CodedError::new(ExitCode::Usage));
                            }
                            if selected.iter().any(|existing| existing == login_ref) {
                                return Err(anyhow::anyhow!(
                                    "duplicate login `{login_ref}` in `--credentials use:`"
                                ))
                                .context(CodedError::new(ExitCode::Usage));
                            }
                            selected.push(login_ref.to_owned());
                        }
                        if selected.len() > 50 {
                            return Err(anyhow::anyhow!(
                                "--credentials use: accepts at most 50 distinct logins"
                            ))
                            .context(CodedError::new(ExitCode::Usage));
                        }
                    }
                    break;
                }
                other => {
                    return Err(anyhow::anyhow!(
                        "invalid --credentials value `{other}`; expected `read`, `write`, `use:<login>[,<login>…]`, or `use:all`"
                    ))
                    .context(CodedError::new(ExitCode::Usage));
                }
            }
        }
    }
    Ok(req)
}

fn parse_expiry(value: &str) -> Result<u32, String> {
    match value {
        "1" => Ok(1),
        "7" => Ok(7),
        "30" => Ok(30),
        "90" => Ok(90),
        _ => Err("expiry must be 1, 7, 30, or 90 days".into()),
    }
}

fn parse_pool(value: &str) -> Result<String, String> {
    let bytes = value.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 191
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
    {
        return Err("pool refs must start with a letter or digit and contain at most 191 letters, digits, underscores or hyphens".into());
    }
    Ok(value.to_owned())
}

impl Args {
    fn validate(&self) -> Result<()> {
        if self.templates && self.access != Some(Access::Write) {
            return Err(anyhow::anyhow!("--templates requires --access write"))
                .context(CodedError::new(ExitCode::Usage));
        }
        if self.templates_retire && self.access != Some(Access::Write) {
            return Err(anyhow::anyhow!(
                "--templates-retire requires --access write"
            ))
            .context(CodedError::new(ExitCode::Usage));
        }
        if !self.credentials.is_empty() && self.access != Some(Access::Write) {
            return Err(anyhow::anyhow!("--credentials requires --access write"))
                .context(CodedError::new(ExitCode::Usage));
        }
        parse_credential_specs(&self.credentials)?;
        let distinct: std::collections::HashSet<_> = self.pools.iter().collect();
        if self.pools.len() > 50 || distinct.len() != self.pools.len() {
            return Err(anyhow::anyhow!(
                "--pools accepts at most 50 distinct pool refs"
            ))
            .context(CodedError::new(ExitCode::Usage));
        }
        if self.expires.is_some_and(|d| ![1, 7, 30, 90].contains(&d)) {
            return Err(anyhow::anyhow!("--expires must be 1, 7, 30, or 90 days"))
                .context(CodedError::new(ExitCode::Usage));
        }
        Ok(())
    }

    fn credential_request(&self) -> CredentialRequest {
        parse_credential_specs(&self.credentials).unwrap_or_default()
    }

    fn scope(&self) -> String {
        let mut tokens = vec![USER_LOGIN_SCOPE.to_owned()];
        if let Some(access) = self.access {
            tokens.push(format!("access:{}", access.label()));
        }
        if self.templates {
            tokens.push("templates".into());
        }
        if self.templates_retire {
            tokens.push("templates-retire".into());
        }
        let creds = self.credential_request();
        let mut rw = Vec::new();
        if creds.read {
            rw.push("read");
        }
        if creds.write {
            rw.push("write");
        }
        if !rw.is_empty() {
            tokens.push(format!("credentials:{}", rw.join(",")));
        }
        match &creds.use_mode {
            Some(CredentialUseRequest::All) => tokens.push("credentials-use-all".into()),
            Some(CredentialUseRequest::Selected(refs)) if !refs.is_empty() => {
                let encoded = refs
                    .iter()
                    .map(|r| encode_credential_ref(r))
                    .collect::<Vec<_>>()
                    .join(",");
                tokens.push(format!("credentials-use:{encoded}"));
            }
            _ => {}
        }
        if !self.pools.is_empty() {
            tokens.push(format!("pools:{}", self.pools.join(",")));
        }
        if self.own_only {
            tokens.push("own-only".into());
        }
        if let Some(n) = self.limit {
            tokens.push(format!("limit:{n}"));
        }
        if let Some(n) = self.expires {
            tokens.push(format!("expires:{n}"));
        }
        tokens.join(" ")
    }

    fn description(&self) -> String {
        let mut parts = Vec::new();
        if let Some(access) = self.access {
            parts.push(format!("{} access", access.label()));
        }
        if self.templates {
            parts.push("template authoring".into());
        }
        if self.templates_retire {
            parts.push("template archiving, retirement and deletion".into());
        }
        let creds = self.credential_request();
        let mut cred_parts = Vec::new();
        if creds.read {
            cred_parts.push("read".to_owned());
        }
        if creds.write {
            cred_parts.push("write".to_owned());
        }
        match &creds.use_mode {
            Some(CredentialUseRequest::All) => cred_parts.push("use (all)".to_owned()),
            Some(CredentialUseRequest::Selected(refs)) if !refs.is_empty() => {
                cred_parts.push(format!("use ({})", refs.join(", ")));
            }
            _ => {}
        }
        if !cred_parts.is_empty() {
            parts.push(format!("credentials {}", cred_parts.join(", ")));
        }
        if !self.pools.is_empty() {
            parts.push(format!("pools {}", self.pools.join(", ")));
        }
        if self.own_only {
            parts.push("only sandboxes this login creates".into());
        }
        if let Some(n) = self.limit {
            parts.push(format!("at most {n} live sandboxes"));
        }
        if let Some(n) = self.expires {
            parts.push(format!("expires after {n} days"));
        }
        if parts.is_empty() {
            "nothing specific (the approval page pre-selects read access; pass --access write for write access)".into()
        } else {
            parts.join(", ")
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Exchanged {
    key_id: String,
    secret: String,
    name: String,
    email: String,
    scopes: Vec<String>,
    pool_mode: String,
    pool_ids: Vec<String>,
    #[serde(default)]
    credential_mode: Option<String>,
    #[serde(default)]
    credential_ids: Vec<String>,
    own_sandboxes_only: bool,
    expires_at: Option<String>,
    max_live_sandboxes: Option<u32>,
    #[serde(default)]
    expires_in_days: Option<u32>,
}

impl Exchanged {
    // Login fields are persisted data; Granted::lines owns human escaping.
    fn into_login(self, origin: String, ca_file: Option<PathBuf>) -> UserLogin {
        UserLogin {
            origin,
            key_id: self.key_id,
            name: crate::output::remote_text(&self.name),
            secret: self.secret,
            scopes: self.scopes,
            pool_mode: self.pool_mode,
            pool_ids: self.pool_ids,
            credential_mode: self.credential_mode,
            credential_ids: self.credential_ids,
            own_sandboxes_only: self.own_sandboxes_only,
            expires_at: self.expires_at,
            max_live_sandboxes: self.max_live_sandboxes,
            user_email: crate::output::remote_text(&self.email),
            created_at: crate::user_state::utc_now_iso(),
            ca_file,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Started<'a> {
    user_code: &'a str,
    verification_uri: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    verification_uri_complete: Option<&'a str>,
    expires_in: u64,
    interval: u64,
    requested: &'a str,
}

/// The `--json` success object of `wssp login`.
#[derive(Serialize)]
struct LoggedIn<'a> {
    #[serde(flatten)]
    granted: Granted<'a>,
    /// What human mode prints as `warning: …` on stderr.
    warnings: Vec<String>,
}

/// What a login grants, as `wssp login` and `wssp whoami --offline` print it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Granted<'a> {
    pub server: &'a str,
    pub key_id: &'a str,
    pub name: &'a str,
    pub user_email: &'a str,
    pub access: &'static str,
    pub scopes: &'a [String],
    pub templates: bool,
    pub templates_retire: bool,
    pub credentials: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_use: Option<CredentialUseSummary>,
    pub pool_mode: &'a str,
    pub pool_ids: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_mode: Option<&'a str>,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    pub credential_ids: &'a [String],
    pub own_sandboxes_only: bool,
    pub max_live_sandboxes: Option<u32>,
    pub expires_at: Option<&'a str>,
    pub created_at: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum CredentialUseSummary {
    All(&'static str),
    AllowlistUnavailable(&'static str),
    Selected(Vec<String>),
}

impl CredentialUseSummary {
    pub fn of(
        scopes: &[String],
        resource_mode: Option<&str>,
        credential_mode: Option<&str>,
        credential_ids: &[String],
        live_names: Option<&[String]>,
    ) -> Option<Self> {
        if !scopes.iter().any(|s| s == "credentials:use") {
            return None;
        }
        if credential_mode.is_some_and(|m| m.eq_ignore_ascii_case("selected")) {
            let list = match live_names {
                Some(names) => names.to_vec(),
                None => credential_ids.to_vec(),
            };
            Some(Self::Selected(list))
        } else if credential_mode.is_some_and(|m| {
            m.eq_ignore_ascii_case("allOwned") || m.eq_ignore_ascii_case("ALL_OWNED")
        }) {
            Some(Self::All("all"))
        } else if resource_mode.is_some_and(|m| m.eq_ignore_ascii_case("allowlist")) {
            Some(Self::AllowlistUnavailable("allowlist"))
        } else {
            Some(Self::All("all"))
        }
    }
}

impl<'a> Granted<'a> {
    pub fn of(login: &'a UserLogin) -> Self {
        let credential_use = CredentialUseSummary::of(
            &login.scopes,
            Some("allOwned"),
            login.credential_mode.as_deref(),
            &login.credential_ids,
            None,
        );
        Self {
            server: &login.origin,
            key_id: &login.key_id,
            name: &login.name,
            user_email: &login.user_email,
            access: login.access(),
            scopes: &login.scopes,
            templates: can_author_templates(&login.scopes),
            templates_retire: can_retire_templates(&login.scopes),
            credentials: credential_permissions(&login.scopes),
            credential_use,
            pool_mode: &login.pool_mode,
            pool_ids: &login.pool_ids,
            credential_mode: login.credential_mode.as_deref(),
            credential_ids: &login.credential_ids,
            own_sandboxes_only: login.own_sandboxes_only,
            max_live_sandboxes: login.max_live_sandboxes,
            expires_at: login.expires_at.as_deref(),
            created_at: &login.created_at,
        }
    }

    /// Human lines. `pool_slugs`: the selected pools' slugs from `GET /v1/key`
    /// when that answered; `credential_names`: the selected logins' names from
    /// `GET /v1/key` when that answered.
    pub fn print(
        &self,
        pool_slugs: Option<&[String]>,
        credential_names: Option<&[String]>,
    ) -> Result<()> {
        for line in self.lines(pool_slugs, credential_names) {
            output::line(line)?;
        }
        Ok(())
    }

    // Saved/JSON fields stay raw; human fields must be escaped at this boundary.
    fn lines(
        &self,
        pool_slugs: Option<&[String]>,
        credential_names: Option<&[String]>,
    ) -> Vec<String> {
        let mut lines = vec![
            format!("server: {}", output::remote_text(self.server)),
            format!("user: {}", output::remote_text(self.user_email)),
            format!(
                "login: {} ({})",
                output::remote_text(self.name),
                output::remote_text(self.key_id)
            ),
            format!("access: {}", self.access),
            format!("template authoring: {}", self.templates),
            format!(
                "template archive, retire and delete: {}",
                self.templates_retire
            ),
        ];
        let cred_use = CredentialUseSummary::of(
            self.scopes,
            Some("allOwned"),
            self.credential_mode,
            self.credential_ids,
            credential_names,
        );
        lines.push(format!(
            "credentials: {}",
            format_credential_permissions(&self.credentials, cred_use.as_ref())
        ));
        let pools = pools_line(self.pool_mode, self.pool_ids, pool_slugs);
        lines.push(format!("pools: {pools}"));
        lines.push(format!(
            "sandboxes: {}",
            if self.own_sandboxes_only {
                "only those this login creates"
            } else {
                "all of yours"
            }
        ));
        lines.push(format!(
            "live sandbox limit: {}",
            self.max_live_sandboxes
                .map_or_else(|| "none".to_owned(), |n| n.to_string())
        ));
        lines.push(format!(
            "expires: {}",
            output::remote_text(self.expires_at.unwrap_or("never"))
        ));
        lines
    }
}

/// Template authoring needs both template mutation scopes.
pub fn can_author_templates(scopes: &[String]) -> bool {
    ["templates:write", "templates:build"]
        .iter()
        .all(|required| scopes.iter().any(|scope| scope == required))
}

/// Template retirement (archive templates, retire revisions, delete archived).
pub fn can_retire_templates(scopes: &[String]) -> bool {
    scopes.iter().any(|scope| scope == "templates:retire")
}

/// Opted-in tool sign-in permissions granted to this key, in canonical order.
pub fn credential_permissions(scopes: &[String]) -> Vec<&'static str> {
    [
        ("credentials:read", "read"),
        ("credentials:write", "write"),
        ("credentials:use", "use"),
    ]
    .into_iter()
    .filter_map(|(scope, label)| scopes.iter().any(|s| s == scope).then_some(label))
    .collect()
}

pub fn format_credential_permissions(
    perms: &[&str],
    credential_use: Option<&CredentialUseSummary>,
) -> String {
    if perms.is_empty() {
        return "none".to_owned();
    }
    perms
        .iter()
        .map(|perm| {
            if *perm != "use" {
                return (*perm).to_owned();
            }
            match credential_use {
                Some(CredentialUseSummary::All(_)) => "use (all)".to_owned(),
                Some(CredentialUseSummary::AllowlistUnavailable(_)) => {
                    "use (allowlist unavailable)".to_owned()
                }
                Some(CredentialUseSummary::Selected(items)) if items.is_empty() => {
                    "use (none)".to_owned()
                }
                Some(CredentialUseSummary::Selected(items)) => {
                    let list = items
                        .iter()
                        .map(|item| output::remote_text(item))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("use ({list})")
                }
                None => "use".to_owned(),
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// `GET /v1/key` (packages/sandbox-contracts/src/keys.ts `keyInfoSchema`).
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyInfo {
    pub id: String,
    pub name: String,
    pub origin: String,
    pub scopes: Vec<String>,
    pub resource_mode: String,
    pub pool_mode: String,
    pub pools: Vec<KeyPool>,
    #[serde(default)]
    pub credential_mode: Option<String>,
    #[serde(default)]
    pub credentials: Vec<KeyCredential>,
    pub own_sandboxes_only: bool,
    pub expires_at: Option<String>,
    pub max_live_sandboxes: Option<u32>,
    pub live_sandboxes: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct KeyPool {
    pub id: String,
    pub slug: String,
    pub label: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct KeyCredential {
    pub id: String,
    pub name: String,
}

/// The `pools:` value: slugs when known, the saved ids otherwise.
fn pools_line(pool_mode: &str, pool_ids: &[String], pool_slugs: Option<&[String]>) -> String {
    if !pool_mode.eq_ignore_ascii_case("selected") {
        return "all usable pools".to_owned();
    }
    match pool_slugs {
        Some(slugs) => slugs
            .iter()
            .map(|slug| output::remote_text(slug))
            .collect::<Vec<_>>()
            .join(", "),
        None => pool_ids
            .iter()
            .map(|id| output::remote_text(id))
            .collect::<Vec<_>>()
            .join(", "),
    }
}

/// One best-effort `GET /v1/key` with the login just saved (never the
/// environment's credentials), for selected pool slugs and login names.
fn lookup_key(login: &UserLogin, ca_file: Option<PathBuf>) -> Option<KeyInfo> {
    let selected_pools = login.pool_mode.eq_ignore_ascii_case("selected");
    let selected_creds = login
        .credential_mode
        .as_deref()
        .is_some_and(|mode| mode.eq_ignore_ascii_case("selected"));
    if !selected_pools && !selected_creds {
        return None;
    }
    let credential = crate::user_state::UserCredential {
        origin: login.origin.clone(),
        secret: login.secret.clone(),
        source: crate::user_state::CredentialSource::File,
        login: None,
        ca_file,
    };
    crate::api::Client::new(&credential)
        .and_then(|client| {
            client.request(
                crate::api::Method::Get,
                "/v1/key",
                &[],
                crate::api::Body::None,
                None,
                std::time::Duration::from_secs(10),
            )
        })
        .ok()
}

pub fn run(args: &Args, role: HostRole) -> Result<()> {
    output::set_json_errors(args.json);
    args.validate()?;
    let store = UserStore::open()?;
    let previous = store.read().ok().flatten();
    drop(store);
    let server = match (&args.server, &previous) {
        (Some(server), _) => server.clone(),
        (None, Some(login)) => login.origin.clone(),
        (None, None) => {
            return Err(anyhow::anyhow!(
                "no server: pass `--server <url>` (for example `wssp login --server https://wssp.example.com`)"
            ))
            .context(CodedError::new(ExitCode::Usage));
        }
    };
    let origin = crate::auth::canonical_control_plane_origin(&server)
        .context("invalid `--server`")
        .context(CodedError::new(ExitCode::Usage))?;
    // Human mode warns up front; `--json` reports warnings only in the
    // success object, so a failure stays one JSON error line.
    let mut warnings: Vec<String> = Vec::new();
    if role.is_enrolled() {
        if args.json {
            warnings.push(HOST_MACHINE_WARNING.to_owned());
        } else {
            output::warning(HOST_MACHINE_WARNING)?;
        }
    }
    let env_ca = std::env::var_os("WSSP_CA_FILE").map(PathBuf::from);
    // `--ca-file` is saved; an environment CA stays an invocation override;
    // without either, a re-login to the same server keeps the saved CA file.
    let kept_ca = previous
        .as_ref()
        .filter(|login| login.origin == origin)
        .and_then(|login| login.ca_file.clone());
    let selected = args.ca_file.clone().or(env_ca).or(kept_ca.clone());
    let trust = crate::tls::Trust::load(selected.as_deref())?;
    let saved_ca_file = if args.ca_file.is_some() {
        trust.ca_file.clone()
    } else {
        kept_ca
    };

    let login_started = Instant::now();
    let scope = args.scope();
    let deadline = login_started + MAX_LOGIN_DURATION;
    let start = |scope| start_device_authorization(&trust, &origin, scope, deadline, !args.json);
    let started = match start(&scope) {
        Err(error) if scope != USER_LOGIN_SCOPE && is_invalid_scope_refusal(&error) => {
            let warning = "this server does not accept login requests; choose the access on the approval page";
            if args.json {
                warnings.push(warning.to_owned());
            } else {
                output::warning(warning)?;
            }
            start(USER_LOGIN_SCOPE)?
        }
        result => result?,
    };
    let approval = approval_url(&started)?;
    let timing = DeviceFlowTiming::new(&started, login_started);
    if args.json {
        output::json(&Started {
            user_code: &started.user_code,
            verification_uri: &started.verification_uri,
            verification_uri_complete: started.verification_uri_complete.as_deref(),
            expires_in: timing.expires_in.as_secs(),
            interval: timing.interval.as_secs(),
            requested: &scope,
        })?;
    } else {
        output::line(format!("requesting: {}", args.description()))?;
        output::line(format!(
            "user code: {}",
            output::remote_text(&started.user_code)
        ))?;
        output::line(format!(
            "open this URL in a signed-in browser: {}",
            output::remote_text(&approval)
        ))?;
        output::diagnostic(
            "approve only if you started this login yourself; waiting for approval…",
        )?;
    }
    let deadline = timing.deadline;
    let exchanged: Exchanged = poll_device_flow(&timing, !args.json, || {
        crate::auth::exchange(
            &trust,
            &origin,
            "/rpc/userLogins/exchangeDeviceCode",
            serde_json::json!({ "deviceCode": started.device_code }),
            "wssp login",
            deadline,
        )
    })?;
    // From here on the key exists on the server: no deadline check may drop
    // it, and a login that cannot be saved is revoked again.
    validate_sdk_key(&exchanged.secret)
        .context("the server returned a credential that is not a `wssp_sdk_` key")?;
    let key_id = exchanged.key_id.clone();
    let expires_in_days = exchanged.expires_in_days;
    let login = exchanged.into_login(origin.clone(), saved_ca_file);
    let saved = (|| -> Result<()> {
        anyhow::ensure!(
            !login.key_id.is_empty(),
            "the server returned a login without a key id"
        );
        UserStore::open()?.write(&login)
    })();
    if let Err(error) = saved {
        return Err(revoke_unsaved(&login, selected, &key_id, error));
    }
    let mut late = Vec::new();
    if let Some(previous) = previous.filter(|p| p.key_id != login.key_id) {
        late.push(format!(
            "replaced the previous login `{}` ({}); it stays valid until it expires or you revoke it under Settings → wssp CLI",
            output::remote_text(&previous.name),
            output::remote_text(&previous.key_id)
        ));
    }
    if crate::user_state::env_credential_present() {
        late.push(format!(
            "`{}` or `{}` is set: user commands in this environment use them, not the saved login",
            crate::user_state::API_KEY_ENV,
            crate::user_state::SERVER_ENV
        ));
    }
    let cred_req = args.credential_request();
    let key_info = if !args.json
        || !args.pools.is_empty()
        || matches!(cred_req.use_mode, Some(CredentialUseRequest::Selected(_)))
    {
        lookup_key(&login, selected)
    } else {
        None
    };
    let pools = key_info.as_ref().map(|k| k.pools.as_slice());
    let creds = key_info.as_ref().map(|k| k.credentials.as_slice());
    late.extend(grant_warnings(args, &login, pools, creds, expires_in_days));
    let mut granted = Granted::of(&login);
    let credential_names: Option<Vec<String>> = key_info
        .as_ref()
        .filter(|k| {
            k.credential_mode
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case("selected"))
        })
        .map(|k| k.credentials.iter().map(|c| c.name.clone()).collect());
    if credential_names.is_some() {
        granted.credential_use = CredentialUseSummary::of(
            &login.scopes,
            Some("allOwned"),
            login.credential_mode.as_deref(),
            &login.credential_ids,
            credential_names.as_deref(),
        );
    }
    if args.json {
        warnings.extend(late);
        output::json(&LoggedIn { granted, warnings })
    } else {
        for warning in late {
            output::warning(warning)?;
        }
        output::line("logged in")?;
        let slugs = key_info
            .as_ref()
            .filter(|k| k.pool_mode.eq_ignore_ascii_case("selected"))
            .map(|k| {
                k.pools
                    .iter()
                    .map(|pool| pool.slug.clone())
                    .collect::<Vec<_>>()
            });
        granted.print(slugs.as_deref(), credential_names.as_deref())
    }
}

fn grant_warnings(
    args: &Args,
    login: &UserLogin,
    pools: Option<&[KeyPool]>,
    credentials: Option<&[KeyCredential]>,
    expires_in_days: Option<u32>,
) -> Vec<String> {
    let mut warnings = Vec::new();
    if let Some(access) = args.access
        && access.label() != login.access()
    {
        warnings.push(format!(
            "the approver granted {} access; you asked for {}",
            login.access(),
            access.label()
        ));
    }
    if args.templates && !can_author_templates(&login.scopes) {
        warnings.push("you asked for templates; the approval did not grant them".into());
    }
    if args.templates_retire && !can_retire_templates(&login.scopes) {
        warnings
            .push("you asked for template archiving, retirement and deletion; the approval did not grant it".into());
    }
    let granted_creds = credential_permissions(&login.scopes);
    let cred_req = args.credential_request();
    if cred_req.read && !granted_creds.contains(&"read") {
        warnings.push("you asked for credentials:read; the approval did not grant it".into());
    }
    if cred_req.write && !granted_creds.contains(&"write") {
        warnings.push("you asked for credentials:write; the approval did not grant it".into());
    }
    match &cred_req.use_mode {
        Some(CredentialUseRequest::All) => {
            let selected_only = login
                .credential_mode
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case("selected"));
            if !granted_creds.contains(&"use") || selected_only {
                warnings.push(
                    "you asked for credentials:use (all logins); the approval did not grant all logins".into(),
                );
            }
        }
        Some(CredentialUseRequest::Selected(requested_refs)) => {
            if !granted_creds.contains(&"use") {
                warnings
                    .push("you asked for credentials:use; the approval did not grant it".into());
            } else if !login
                .credential_mode
                .as_deref()
                .is_some_and(|m| m.eq_ignore_ascii_case("selected"))
            {
                warnings.push(
                    "the approver granted attaching all tool sign-ins; you asked for selected logins".into(),
                );
            } else if let Some(granted_list) = credentials {
                let matches = requested_refs.iter().all(|requested| {
                    granted_list
                        .iter()
                        .any(|c| &c.id == requested || &c.name == requested)
                }) && granted_list.iter().all(|c| {
                    requested_refs
                        .iter()
                        .any(|requested| &c.id == requested || &c.name == requested)
                });
                if !matches {
                    warnings.push(
                        "the approver granted different tool sign-ins than you requested".into(),
                    );
                }
            } else if !requested_refs
                .iter()
                .all(|requested| login.credential_ids.contains(requested))
                || requested_refs.len() != login.credential_ids.len()
            {
                warnings.push(
                    "could not verify whether the granted tool sign-ins match the requested refs"
                        .into(),
                );
            }
        }
        None => {}
    }
    if !args.pools.is_empty() {
        if !login.pool_mode.eq_ignore_ascii_case("selected") {
            warnings
                .push("the approver granted all usable pools; you asked for selected pools".into());
        } else if let Some(pools) = pools {
            let matches = args.pools.iter().all(|requested| {
                pools
                    .iter()
                    .any(|pool| &pool.id == requested || &pool.slug == requested)
            }) && pools.iter().all(|pool| {
                args.pools
                    .iter()
                    .any(|requested| &pool.id == requested || &pool.slug == requested)
            });
            if !matches {
                warnings.push("the approver granted different pools than you requested".into());
            }
        } else if !args
            .pools
            .iter()
            .all(|requested| login.pool_ids.contains(requested))
            || args.pools.len() != login.pool_ids.len()
        {
            warnings.push(
                "could not verify whether the granted pools match the requested pool refs".into(),
            );
        }
    }
    if args.own_only && !login.own_sandboxes_only {
        warnings.push("the approver granted access to all your sandboxes; you asked for only sandboxes this login creates".into());
    }
    if let Some(requested) = args.limit
        && login.max_live_sandboxes != Some(requested)
    {
        let actual = login.max_live_sandboxes.map_or_else(
            || "no live sandbox limit".to_owned(),
            |n| format!("a live sandbox limit of {n}"),
        );
        warnings.push(format!(
            "the approver granted {actual}; you asked for {requested}"
        ));
    }
    if let Some(requested) = args.expires {
        match expires_in_days {
            Some(actual) if requested != actual => warnings.push(format!(
                "the approver granted an expiry of {actual} days; you asked for {requested}"
            )),
            None => warnings.push(format!(
                "could not verify the granted expiry against your request (--expires {requested}); check `expires:` below"
            )),
            _ => {}
        }
    }
    warnings
}

/// Best effort: revoke a minted key that could not be saved (`DELETE /v1/key`
/// with the new key itself), and report both.
fn revoke_unsaved(
    login: &UserLogin,
    ca_file: Option<PathBuf>,
    key_id: &str,
    error: anyhow::Error,
) -> anyhow::Error {
    let credential = crate::user_state::UserCredential {
        origin: login.origin.clone(),
        secret: login.secret.clone(),
        source: crate::user_state::CredentialSource::File,
        login: None,
        ca_file,
    };
    let revoked = crate::api::Client::new(&credential).and_then(|client| {
        client.send::<serde_json::Value, serde_json::Value>(
            crate::api::Method::Delete,
            "/v1/key",
            None,
        )
    });
    let label = if key_id.is_empty() {
        "the new key".to_owned()
    } else {
        format!("the new key `{}`", output::remote_text(key_id))
    };
    match revoked {
        Ok(_) => error.context(format!(
            "saving the login failed; {label} was revoked on the server"
        )),
        Err(revoke) => error.context(format!(
            "saving the login failed and revoking {label} also failed ({}); revoke it on the dashboard's SDK keys page",
            crate::exit::message_for(&revoke)
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        args: Args,
    }

    fn args(values: &[&str]) -> Args {
        TestCli::try_parse_from(values).unwrap().args
    }

    #[test]
    fn saved_login_data_keeps_zwnj_and_all_human_fields_are_one_line() {
        let hostile = "value\u{200c}\u{202e}\x1b\n\tforged";
        let exchanged = Exchanged {
            key_id: hostile.into(),
            name: hostile.into(),
            email: hostile.into(),
            secret: String::new(),
            scopes: vec!["credentials:use".into()],
            pool_mode: "selected".into(),
            pool_ids: vec![hostile.into()],
            credential_mode: Some("selected".into()),
            credential_ids: vec![hostile.into()],
            own_sandboxes_only: false,
            expires_at: Some(hostile.into()),
            max_live_sandboxes: None,
            expires_in_days: None,
        };
        let login = exchanged.into_login(hostile.into(), None);
        // The same serialization as login.json, without changing a real user store.
        let saved: UserLogin =
            serde_json::from_slice(&serde_json::to_vec(&login).unwrap()).unwrap();
        assert_eq!(saved.name, hostile);
        assert_eq!(saved.user_email, hostile);
        let granted = Granted::of(&saved);
        assert_eq!(serde_json::to_value(&granted).unwrap()["name"], hostile);
        for slugs in [None, Some(saved.pool_ids.as_slice())] {
            // As the one-line writer prints them.
            let lines: Vec<String> = granted
                .lines(slugs, Some(&saved.credential_ids))
                .iter()
                .map(|line| crate::output::one_line(line))
                .collect();
            for line in &lines {
                assert!(
                    !line.trim_end().chars().any(output::is_terminal_unsafe),
                    "{line:?}"
                );
            }
            assert!(
                lines.iter().any(
                    |line| line.starts_with("login: ") && line.contains("value\u{200c}\\u202e")
                )
            );
            assert!(
                lines
                    .iter()
                    .any(|line| line.starts_with("user: ") && line.contains("value\u{200c}\\u202e"))
            );
        }
        assert_eq!(pools_line("selected", &[], None), "");
        assert_eq!(pools_line("all", &[], None), "all usable pools");
    }

    #[test]
    fn login_request_scope_vectors() {
        assert_eq!(args(&["test"]).scope(), "user-login");
        for (flags, expected) in [
            (vec!["--access", "read"], "user-login access:read"),
            (vec!["--access", "write"], "user-login access:write"),
            (
                vec!["--pools", "build,gpu,pool_ID-1"],
                "user-login pools:build,gpu,pool_ID-1",
            ),
            (vec!["--own-only"], "user-login own-only"),
            (vec!["--limit", "1"], "user-login limit:1"),
            (vec!["--limit", "1000"], "user-login limit:1000"),
            (vec!["--expires", "1"], "user-login expires:1"),
            (vec!["--expires", "7"], "user-login expires:7"),
            (vec!["--expires", "30"], "user-login expires:30"),
            (vec!["--expires", "90"], "user-login expires:90"),
        ] {
            let mut input = vec!["test"];
            input.extend(flags);
            assert_eq!(args(&input).scope(), expected);
        }
        let pools = (0..50)
            .map(|n| format!("pool-{n}"))
            .collect::<Vec<_>>()
            .join(",");
        let max = args(&["test", "--pools", &pools]);
        assert!(max.validate().is_ok());
        assert_eq!(max.scope(), format!("user-login pools:{pools}"));
        let all = args(&[
            "test",
            "--access",
            "write",
            "--templates",
            "--templates-retire",
            "--credentials",
            "read",
            "--credentials",
            "use:codex,My Login",
            "--pools",
            "build,gpu",
            "--own-only",
            "--limit",
            "3",
            "--expires",
            "90",
        ]);
        assert!(all.validate().is_ok());
        assert_eq!(
            all.scope(),
            "user-login access:write templates templates-retire credentials:read credentials-use:codex,My%20Login pools:build,gpu own-only limit:3 expires:90"
        );
        assert_eq!(
            all.description(),
            "write access, template authoring, template archiving, retirement and deletion, credentials read, use (codex, My Login), pools build, gpu, only sandboxes this login creates, at most 3 live sandboxes, expires after 90 days"
        );
        let use_all = args(&["test", "--access", "write", "--credentials", "use:all"]);
        assert!(use_all.validate().is_ok());
        assert_eq!(
            use_all.scope(),
            "user-login access:write credentials-use-all"
        );
        // Unicode boundary matches TypeScript UTF-16 code units: 70 CJK chars (210 UTF-8 bytes) is valid, 192 is invalid.
        let cjk70 = format!("use:{}", "漢".repeat(70));
        assert!(
            args(&["test", "--access", "write", "--credentials", &cjk70])
                .validate()
                .is_ok()
        );
        let cjk192 = format!("use:{}", "漢".repeat(192));
        assert!(
            args(&["test", "--access", "write", "--credentials", &cjk192])
                .validate()
                .is_err()
        );
        for bad in [
            vec!["test", "--access", "write", "--credentials", "read,read"],
            vec!["test", "--access", "write", "--credentials", "use"],
            vec!["test", "--access", "write", "--credentials", "use:"],
            vec![
                "test",
                "--access",
                "write",
                "--credentials",
                "use:all,codex",
            ],
            vec![
                "test",
                "--access",
                "write",
                "--credentials",
                "use:all",
                "--credentials",
                "use:codex",
            ],
            vec!["test", "--access", "read", "--templates-retire"],
            vec!["test", "--access", "read", "--credentials", "read"],
        ] {
            assert!(args(&bad).validate().is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn login_request_validation() {
        for values in [
            vec!["test", "--access", "admin"],
            vec!["test", "--pools", "bad.pool"],
            vec!["test", "--pools", "a,,b"],
            vec!["test", "--limit", "0"],
            vec!["test", "--limit", "1001"],
        ] {
            assert!(TestCli::try_parse_from(values).is_err());
        }
        assert!(TestCli::try_parse_from(["test", "--expires", "2"]).is_err());
        assert!(args(&["test", "--pools", "a,a"]).validate().is_err());
        let many = (0..51)
            .map(|n| format!("p{n}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(args(&["test", "--pools", &many]).validate().is_err());
    }

    #[test]
    fn login_request_grant_warnings() {
        let request = args(&[
            "test",
            "--access",
            "write",
            "--pools",
            "build",
            "--own-only",
            "--limit",
            "3",
            "--expires",
            "7",
        ]);
        let login: UserLogin = serde_json::from_value(serde_json::json!({"origin":"http://localhost/", "keyId":"id", "name":"name", "secret":"secret", "scopes":["sandboxes:read"], "poolMode":"ALL_USABLE", "poolIds":[], "ownSandboxesOnly":false, "maxLiveSandboxes":1, "expiresAt":null, "userEmail":"a", "createdAt":""})).unwrap();
        let warnings = grant_warnings(&request, &login, None, None, None);
        assert_eq!(warnings.len(), 5, "{warnings:?}");
        assert!(warnings.contains(&"could not verify the granted expiry against your request (--expires 7); check `expires:` below".to_owned()));
        assert!(warnings[0].contains("granted read access; you asked for write"));
        for actual in [1, 30] {
            let warnings = grant_warnings(&request, &login, None, None, Some(actual));
            assert!(warnings.contains(&format!(
                "the approver granted an expiry of {actual} days; you asked for 7"
            )));
        }
        assert_eq!(
            grant_warnings(&request, &login, None, None, Some(7)).len(),
            4
        );
    }
    #[test]
    fn requested_pool_refs_compare_as_sets() {
        let mut login: UserLogin = serde_json::from_value(serde_json::json!({"origin":"http://localhost/", "keyId":"id", "name":"name", "secret":"secret", "scopes":["sandboxes:read"], "poolMode":"SELECTED", "poolIds":["a"], "ownSandboxesOnly":false, "maxLiveSandboxes":null, "expiresAt":null, "userEmail":"a", "createdAt":""})).unwrap();
        let a = KeyPool {
            id: "a".into(),
            slug: "build".into(),
            label: "A".into(),
        };
        let b = KeyPool {
            id: "b".into(),
            slug: "gpu".into(),
            label: "B".into(),
        };
        let request = args(&["test", "--pools", "a,build"]);
        assert!(
            grant_warnings(&request, &login, Some(&[a, b]), None, None)
                .iter()
                .any(|w| w.contains("different pools"))
        );
        let a = KeyPool {
            id: "a".into(),
            slug: "build".into(),
            label: "A".into(),
        };
        assert!(
            grant_warnings(&request, &login, Some(std::slice::from_ref(&a)), None, None).is_empty()
        );
        login.pool_ids = vec!["a".into()];
        assert!(
            grant_warnings(
                &args(&["test", "--pools", "build"]),
                &login,
                Some(&[a]),
                None,
                None
            )
            .is_empty()
        );
    }
}
