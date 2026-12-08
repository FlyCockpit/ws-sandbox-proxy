//! `wssp login`: request a user login through the device flow.

use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::auth::{
    DeviceFlowTiming, MAX_LOGIN_DURATION, approval_url, poll_device_flow,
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

    fn scope(&self) -> String {
        let mut tokens = vec![USER_LOGIN_SCOPE.to_owned()];
        if let Some(access) = self.access {
            tokens.push(format!("access:{}", access.label()));
        }
        if self.templates {
            tokens.push("templates".into());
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
    own_sandboxes_only: bool,
    expires_at: Option<String>,
    max_live_sandboxes: Option<u32>,
    #[serde(default)]
    expires_in_days: Option<u32>,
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
    pub pool_mode: &'a str,
    pub pool_ids: &'a [String],
    pub own_sandboxes_only: bool,
    pub max_live_sandboxes: Option<u32>,
    pub expires_at: Option<&'a str>,
    pub created_at: &'a str,
}

impl<'a> Granted<'a> {
    pub fn of(login: &'a UserLogin) -> Self {
        Self {
            server: &login.origin,
            key_id: &login.key_id,
            name: &login.name,
            user_email: &login.user_email,
            access: login.access(),
            scopes: &login.scopes,
            templates: can_author_templates(&login.scopes),
            pool_mode: &login.pool_mode,
            pool_ids: &login.pool_ids,
            own_sandboxes_only: login.own_sandboxes_only,
            max_live_sandboxes: login.max_live_sandboxes,
            expires_at: login.expires_at.as_deref(),
            created_at: &login.created_at,
        }
    }

    /// Human lines. `pool_slugs`: the selected pools' slugs from `GET /v1/key`
    /// when that answered; otherwise the saved pool ids are shown.
    pub fn print(&self, pool_slugs: Option<&[String]>) -> Result<()> {
        output::line(format!("server: {}", self.server))?;
        output::line(format!("user: {}", self.user_email))?;
        output::line(format!("login: {} ({})", self.name, self.key_id))?;
        output::line(format!("access: {}", self.access))?;
        output::line(format!("template authoring: {}", self.templates))?;
        let pools = pools_line(self.pool_mode, self.pool_ids, pool_slugs);
        output::line(format!("pools: {pools}"))?;
        output::line(format!(
            "sandboxes: {}",
            if self.own_sandboxes_only {
                "only those this login creates"
            } else {
                "all of yours"
            }
        ))?;
        output::line(format!(
            "live sandbox limit: {}",
            self.max_live_sandboxes
                .map_or_else(|| "none".to_owned(), |n| n.to_string())
        ))?;
        output::line(format!("expires: {}", self.expires_at.unwrap_or("never")))
    }
}

/// Template authoring needs both template mutation scopes.
pub fn can_author_templates(scopes: &[String]) -> bool {
    ["templates:write", "templates:build"]
        .iter()
        .all(|required| scopes.iter().any(|scope| scope == required))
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

/// The `pools:` value: slugs when known, the saved ids otherwise.
fn pools_line(pool_mode: &str, pool_ids: &[String], pool_slugs: Option<&[String]>) -> String {
    if !pool_mode.eq_ignore_ascii_case("selected") {
        return "all usable pools".to_owned();
    }
    match pool_slugs {
        Some(slugs) => slugs
            .iter()
            .map(|slug| output::remote_message(slug))
            .collect::<Vec<_>>()
            .join(", "),
        None => pool_ids.join(", "),
    }
}

/// One best-effort `GET /v1/key` with the login just saved (never the
/// environment's credentials), for the pool slugs. Single attempt, short
/// timeout; any failure falls back to the saved pool ids.
fn lookup_pools(login: &UserLogin, ca_file: Option<PathBuf>) -> Option<Vec<KeyPool>> {
    if !login.pool_mode.eq_ignore_ascii_case("selected") {
        return None;
    }
    let credential = crate::user_state::UserCredential {
        origin: login.origin.clone(),
        secret: login.secret.clone(),
        source: crate::user_state::CredentialSource::File,
        login: None,
        ca_file,
    };
    let key: KeyInfo = crate::api::Client::new(&credential)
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
        .ok()?;
    Some(key.pools)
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
    let started = match start_device_authorization(&trust, &origin, &scope, deadline) {
        Err(error) if scope != USER_LOGIN_SCOPE && is_invalid_scope_refusal(&error) => {
            let warning = "this server does not accept login requests; choose the access on the approval page";
            if args.json {
                warnings.push(warning.to_owned());
            } else {
                output::warning(warning)?;
            }
            start_device_authorization(&trust, &origin, USER_LOGIN_SCOPE, deadline)?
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
        output::line(format!("user code: {}", started.user_code))?;
        output::line(format!("open this URL in a signed-in browser: {approval}"))?;
        output::diagnostic(
            "approve only if you started this login yourself; waiting for approval…",
        )?;
    }
    let deadline = timing.deadline;
    let exchanged: Exchanged = poll_device_flow(&timing, || {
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
    let login = UserLogin {
        origin: origin.clone(),
        key_id: exchanged.key_id,
        name: crate::output::remote_message(&exchanged.name),
        secret: exchanged.secret,
        scopes: exchanged.scopes,
        pool_mode: exchanged.pool_mode,
        pool_ids: exchanged.pool_ids,
        own_sandboxes_only: exchanged.own_sandboxes_only,
        expires_at: exchanged.expires_at,
        max_live_sandboxes: exchanged.max_live_sandboxes,
        user_email: crate::output::remote_message(&exchanged.email),
        created_at: crate::user_state::utc_now_iso(),
        ca_file: saved_ca_file,
    };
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
            previous.name, previous.key_id
        ));
    }
    if crate::user_state::env_credential_present() {
        late.push(format!(
            "`{}` or `{}` is set: user commands in this environment use them, not the saved login",
            crate::user_state::API_KEY_ENV,
            crate::user_state::SERVER_ENV
        ));
    }
    let pools = if !args.json || !args.pools.is_empty() {
        lookup_pools(&login, selected)
    } else {
        None
    };
    late.extend(grant_warnings(
        args,
        &login,
        pools.as_deref(),
        expires_in_days,
    ));
    let granted = Granted::of(&login);
    if args.json {
        warnings.extend(late);
        output::json(&LoggedIn { granted, warnings })
    } else {
        for warning in late {
            output::warning(warning)?;
        }
        output::line("logged in")?;
        let slugs = pools.map(|pools| pools.into_iter().map(|pool| pool.slug).collect::<Vec<_>>());
        granted.print(slugs.as_deref())
    }
}

fn is_invalid_scope_refusal(error: &anyhow::Error) -> bool {
    const PREFIX: &str = "device authorization failed with HTTP status 400: ";
    error.chain().any(|cause| {
        cause.to_string().strip_prefix(PREFIX).is_some_and(|body| {
            match serde_json::from_str::<serde_json::Value>(body) {
                Ok(value) => value.get("error").and_then(|e| e.as_str()) == Some("invalid_scope"),
                // `remote_message` truncates long bodies to 512 characters:
                // accept only the exact JSON member, never a mention in prose.
                Err(_) => body.starts_with(r#"{"error":"invalid_scope""#),
            }
        })
    })
}

fn grant_warnings(
    args: &Args,
    login: &UserLogin,
    pools: Option<&[KeyPool]>,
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
        format!("the new key `{}`", output::remote_message(key_id))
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
            "user-login access:write pools:build,gpu own-only limit:3 expires:90"
        );
        assert_eq!(
            all.description(),
            "write access, pools build, gpu, only sandboxes this login creates, at most 3 live sandboxes, expires after 90 days"
        );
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
    fn invalid_scope_refusal_requires_exact_status_and_json_error() {
        let prefix = "device authorization failed with HTTP status";
        let yes = anyhow::anyhow!(
            r#"{prefix} 400: {{"error":"invalid_scope","error_description":"not supported"}}"#
        )
        .context("outer context");
        assert!(is_invalid_scope_refusal(&yes));
        // A body truncated by `remote_message` still carries the exact member.
        let truncated = anyhow::anyhow!(
            r#"{prefix} 400: {{"error":"invalid_scope","error_description":"Device authoriz"#
        );
        assert!(is_invalid_scope_refusal(&truncated));
        for message in [
            format!(
                r#"{prefix} 400: {{"error":"invalid_client","error_description":"see \"error\":\"invalid_scope\" docs"#
            ),
            format!(
                r#"{prefix} 400: {{"error":"invalid_client","details":{{"error":"invalid_scope"}},"more":"truncated"#
            ),
            format!(r#"{prefix} 401: {{"error":"invalid_scope"}}"#),
            format!(
                r#"{prefix} 400: {{"error":"invalid_client","error_description":"invalid_scope"}}"#
            ),
            format!("{prefix} 400: invalid_scope"),
        ] {
            assert!(!is_invalid_scope_refusal(&anyhow::anyhow!(message)));
        }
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
        let warnings = grant_warnings(&request, &login, None, None);
        assert_eq!(warnings.len(), 5, "{warnings:?}");
        assert!(warnings.contains(&"could not verify the granted expiry against your request (--expires 7); check `expires:` below".to_owned()));
        assert!(warnings[0].contains("granted read access; you asked for write"));
        for actual in [1, 30] {
            let warnings = grant_warnings(&request, &login, None, Some(actual));
            assert!(warnings.contains(&format!(
                "the approver granted an expiry of {actual} days; you asked for 7"
            )));
        }
        assert_eq!(grant_warnings(&request, &login, None, Some(7)).len(), 4);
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
            grant_warnings(&request, &login, Some(&[a, b]), None)
                .iter()
                .any(|w| w.contains("different pools"))
        );
        let a = KeyPool {
            id: "a".into(),
            slug: "build".into(),
            label: "A".into(),
        };
        assert!(grant_warnings(&request, &login, Some(std::slice::from_ref(&a)), None).is_empty());
        login.pool_ids = vec!["a".into()];
        assert!(
            grant_warnings(
                &args(&["test", "--pools", "build"]),
                &login,
                Some(&[a]),
                None
            )
            .is_empty()
        );
    }
}
