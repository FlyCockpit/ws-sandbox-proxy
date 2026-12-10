//! Device flow wire contract and credential resolution. No compatibility shapes.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::Deserialize;
use url::{Host, Url};

use crate::config::validate_env_name;
use crate::exit::{CodedError, ExitCode};
use crate::state::{AuthStore, CredentialKind, DeviceCredential};

pub const MAX_LOGIN_DURATION: Duration = Duration::from_secs(600);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Starting backoff when a retryable refusal carries no positive delay.
const INITIAL_RATE_LIMIT_BACKOFF: Duration = Duration::from_secs(2);
/// Upper bound on local backoff (server-requested waits stay bounded by expiry).
const MAX_RATE_LIMIT_BACKOFF: Duration = Duration::from_secs(60);
/// Maximum wall-clock retry window when starting a device flow hits HTTP 429.
const MAX_START_RETRY_DURATION: Duration = Duration::from_secs(60);
/// Maximum retries on HTTP 429 when starting a device flow (bounds sleep-recorded tests too).
const MAX_START_RATE_LIMIT_RETRIES: usize = 5;

#[derive(Debug)]
pub struct ResolvedConnect {
    pub server_url: String,
    pub host_id: String,
    pub secret: String,
}

pub fn resolve_connect(
    server_override: Option<&str>,
    host_id_override: Option<&str>,
    token_env_override: Option<&str>,
) -> Result<ResolvedConnect> {
    let store = AuthStore::open(None)?;
    let (config, device) = store.snapshot()?;
    let token_env = token_env_override.or(config.host_token_env.as_deref());
    let server_url = server_override
        .or_else(|| {
            if token_env.is_none() {
                device.as_ref().map(|d| d.origin.as_str())
            } else {
                None
            }
        })
        .or(config.server_url.as_deref())
        .context(
            "server URL is not configured; pass `--server` or run `wssp host config set-server`",
        )?;
    let origin = canonical_control_plane_origin(server_url)?;
    if let Some(env) = token_env {
        let secret = host_token_from_env(env)?;
        return Ok(ResolvedConnect {
            server_url: origin,
            host_id: host_id_override
                .context("host id is required with a dashboard host token; pass `--host-id`")?
                .to_owned(),
            secret,
        });
    }
    let device = device.context("no credential selected; run `wssp host enroll --slug <slug> --server <url>` or `wssp host enroll --token-env <ENV_VAR>`")?;
    if device.origin != origin {
        anyhow::bail!(
            "device credential was issued for `{}`; run `wssp host enroll` again to change servers",
            crate::output::remote_text(&device.origin)
        );
    }
    if host_id_override.is_some_and(|id| id != device.host_id) {
        anyhow::bail!(
            "device credential is bound to host `{}`",
            crate::output::remote_text(&device.host_id)
        );
    }
    Ok(ResolvedConnect {
        server_url: origin,
        host_id: device.host_id,
        secret: device.secret,
    })
}

pub fn host_token_from_env(env: &str) -> Result<String> {
    validate_env_name(env)?;
    let secret = std::env::var(env)
        .with_context(|| format!("reading host token from environment variable `{env}`"))?;
    validate_product_secret(&secret, "wssp_host_")?;
    Ok(secret)
}

pub fn validate_product_secret(secret: &str, prefix: &str) -> Result<()> {
    let valid = secret.strip_prefix(prefix).is_some_and(|suffix| {
        suffix.len() == 43
            && suffix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    });
    anyhow::ensure!(valid, "invalid product credential format");
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct DeviceCodeStartResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: Option<String>,
    pub expires_in: u64,
    pub interval: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeviceCredentialExchangeResponse {
    credential_id: String,
    user_id: String,
    host_id: String,
    secret: String,
}

#[derive(Deserialize)]
struct RpcResponse<T> {
    json: T,
}

#[derive(Deserialize)]
struct RpcErrorBody {
    code: String,
    message: Option<String>,
    data: Option<RpcErrorData>,
}

impl RpcErrorBody {
    fn device_flow_error(&self) -> Option<&str> {
        self.data.as_ref()?.device_flow_error.as_deref()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcErrorData {
    device_flow_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceFlowState {
    Pending,
    SlowDown,
    Denied,
    Expired,
}

#[derive(Debug)]
pub enum ExchangeError {
    DeviceFlow(DeviceFlowState),
    Retry {
        status: u16,
        requested: Option<Duration>,
    },
    Other(anyhow::Error),
}
impl From<anyhow::Error> for ExchangeError {
    fn from(error: anyhow::Error) -> Self {
        Self::Other(error)
    }
}

/// Parse an HTTP `Retry-After` header value (RFC 9110 §10.2.3: delta-seconds
/// or IMF-fixdate) into a delay in seconds. Returns `None` for past dates or
/// unparseable values; numeric values that overflow `u64` saturate to
/// `u64::MAX` so callers treat them as exceeding their deadline.
pub(crate) fn parse_retry_after_header(value: &str) -> Option<u64> {
    parse_retry_after_header_at(value, SystemTime::now())
}

pub(crate) fn retry_after(headers: &ureq::http::HeaderMap) -> Option<u64> {
    headers
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .and_then(parse_retry_after_header)
        .filter(|&seconds| seconds > 0)
}

const ERROR_BODY_MAX_BYTES: u64 = 64 * 1024;

/// Preserve the status and headers when an error body is too large, invalid,
/// or interrupted. Only callers decoding a known envelope use the text.
pub(crate) fn read_error_body(body: &mut ureq::Body) -> String {
    body.with_config()
        .limit(ERROR_BODY_MAX_BYTES)
        .read_to_string()
        .unwrap_or_default()
}

pub(crate) fn retryable_status_message(status: u16) -> &'static str {
    match status {
        429 => "the server is rate limiting requests",
        503 => "the server is temporarily unavailable",
        504 => "the upstream server timed out",
        _ => "the server refused the request",
    }
}

fn parse_retry_after_header_at(value: &str, now: SystemTime) -> Option<u64> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Some(trimmed.parse::<u64>().unwrap_or(u64::MAX));
    }
    parse_imf_fixdate_seconds(trimmed, now)
}

/// Parse an IMF-fixdate (`Wed, 21 Oct 2015 07:28:00 GMT`) into positive seconds
/// from `now`.
fn parse_imf_fixdate_seconds(value: &str, now: SystemTime) -> Option<u64> {
    let parts: Vec<&str> = value.split_ascii_whitespace().collect();
    if parts.len() != 6 || !parts[0].ends_with(',') || parts[5] != "GMT" {
        return None;
    }
    let day: u32 = parts[1].parse().ok()?;
    let month: u32 = match parts[2] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[3].parse().ok()?;
    if !(1970..=9999).contains(&year) {
        return None;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return None,
    };
    if day == 0 || day > max_day {
        return None;
    }
    let mut hms = parts[4].split(':');
    let hour: u32 = hms.next()?.parse().ok()?;
    let min: u32 = hms.next()?.parse().ok()?;
    let sec: u32 = hms.next()?.parse().ok()?;
    if hms.next().is_some() || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let sec = sec.min(59);
    let days = days_from_civil(year, month, day);
    let target = days * 86_400 + i64::from(hour) * 3_600 + i64::from(min) * 60 + i64::from(sec);
    let now_secs = i64::try_from(now.duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
    if target <= now_secs {
        return None;
    }
    u64::try_from(target - now_secs).ok()
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Positive retry delay from either the HTTP `Retry-After` header or a JSON
/// `retryAfterSeconds` field; when both are present, takes the stricter floor.
fn extract_retry_after(header_retry_after: Option<u64>, body: &str) -> Option<Duration> {
    let body_retry_after = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|wire| {
            wire.pointer("/json/data/retryAfterSeconds")
                .or_else(|| wire.pointer("/error/retryAfterSeconds"))
                .or_else(|| wire.pointer("/retryAfterSeconds"))
                .and_then(serde_json::Value::as_u64)
        })
        .filter(|&n| n > 0);
    let header_retry_after = header_retry_after.filter(|&n| n > 0);
    let seconds = match (body_retry_after, header_retry_after) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    seconds.map(Duration::from_secs)
}

struct PostResponse {
    status: u16,
    retry_after: Option<u64>,
    body: String,
}

#[derive(Debug, Deserialize)]
struct DeviceStartRefusal {
    #[serde(rename = "error")]
    code: String,
    #[serde(rename = "error_description")]
    description: Option<String>,
}

impl std::fmt::Display for DeviceStartRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", crate::output::remote_text(&self.code))?;
        if let Some(description) = &self.description {
            write!(f, ": {}", crate::output::remote_text(description))?;
        }
        Ok(())
    }
}

impl std::error::Error for DeviceStartRefusal {}

pub(crate) fn is_invalid_scope_refusal(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<DeviceStartRefusal>()
        .is_some_and(|refusal| refusal.code == "invalid_scope")
}

pub fn device_login_scope(host_slug: &str) -> String {
    format!("host-slug:{host_slug}")
}

pub fn remaining(deadline: Instant) -> Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    anyhow::ensure!(!remaining.is_zero(), "device authorization expired");
    Ok(remaining)
}

// One request builder: redirect refusal, all phase timeouts, body limit, transport gate.
fn post(
    trust: &crate::tls::Trust,
    server: &str,
    path: &str,
    request: serde_json::Value,
    deadline: Instant,
) -> Result<PostResponse> {
    let url = control_plane_url(server)?.join(path)?;
    let timeout = remaining(deadline)?.min(REQUEST_TIMEOUT);
    let mut builder = ureq::Agent::config_builder()
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(timeout))
        .timeout_resolve(Some(timeout.min(Duration::from_secs(5))))
        .timeout_connect(Some(timeout.min(Duration::from_secs(5))))
        .timeout_send_request(Some(timeout))
        .timeout_send_body(Some(timeout))
        .timeout_recv_response(Some(timeout))
        .timeout_recv_body(Some(timeout));
    if direct_loopback_cleartext(server)? {
        builder = builder.proxy(None);
    }
    let agent = trust.http_agent(builder.build())?;
    let mut response = agent
        .post(url.as_str())
        .header("Accept", "application/json")
        .header("Content-Type", "application/json")
        .header("x-csrf-token", "orpc")
        .send_json(request)
        .map_err(|error| crate::tls::control_plane_error(server, error))
        .context("device authorization HTTP request failed")?;
    let status = response.status().as_u16();
    let retry_after = retry_after(response.headers());
    let body = if status == 200 {
        let body = response
            .body_mut()
            .with_config()
            .limit(ERROR_BODY_MAX_BYTES)
            .read_to_string()
            .context("reading device authorization response")?;
        remaining(deadline)?;
        body
    } else {
        read_error_body(response.body_mut())
    };
    Ok(PostResponse {
        status,
        retry_after,
        body,
    })
}

/// Start a device authorization for `scope` (`host-slug:<slug>` for a host
/// enrollment, `user-login` for `wssp login`). Retries HTTP 429 within a
/// bounded window, honoring `Retry-After` regardless of response body shape.
pub fn start_device_authorization(
    trust: &crate::tls::Trust,
    server: &str,
    scope: &str,
    deadline: Instant,
    report_waits: bool,
) -> Result<DeviceCodeStartResponse> {
    let start_deadline = deadline.min(Instant::now() + MAX_START_RETRY_DURATION);
    let mut backoff = INITIAL_RATE_LIMIT_BACKOFF;
    let mut retries = 0usize;
    let response = loop {
        let response = post(
            trust,
            server,
            "/api/auth/device/code",
            serde_json::json!({
                "client_id": "wssp", "scope": scope,
            }),
            start_deadline,
        )?;
        if response.status != 429 {
            break response;
        }
        let requested = extract_retry_after(response.retry_after, &response.body);
        let delay = device_retry_delay(requested, &mut backoff);
        let left = start_deadline.saturating_duration_since(Instant::now());
        if retries < MAX_START_RATE_LIMIT_RETRIES && delay < left {
            retries += 1;
            tracing::debug!(?delay, retries, "device authorization start rate limited");
            report_device_wait(report_waits, 429, delay);
            poll_sleep(delay);
            continue;
        }
        let detail = match requested {
            Some(d) => format!("try again in {} s", d.as_secs()),
            None => "try again later".to_owned(),
        };
        return Err(anyhow::anyhow!(
            "device authorization rate limited (HTTP 429); {detail}"
        ))
        .context(CodedError::new(ExitCode::Retryable));
    };
    if response.status != 200 {
        let context = format!("device authorization failed (HTTP {})", response.status);
        if response.status == 400
            && let Ok(refusal) = serde_json::from_str::<DeviceStartRefusal>(&response.body)
        {
            return Err(anyhow::Error::new(refusal).context(context));
        }
        anyhow::bail!("{context}; try starting a new device authorization");
    }
    let started: DeviceCodeStartResponse =
        serde_json::from_str(&response.body).context("parsing device authorization response")?;
    anyhow::ensure!(
        !started.device_code.is_empty() && !started.user_code.is_empty() && started.expires_in > 0,
        "invalid device authorization response"
    );
    verification_url(&started.verification_uri)?;
    if let Some(url) = &started.verification_uri_complete {
        verification_url(url)?;
    }
    Ok(started)
}

/// One oRPC device-code exchange: `json` is the request input, the answer is
/// the oRPC `json` payload on 200, else classified by `ERROR_CONTRACT` (with
/// HTTP 429 and 503 handled regardless of body shape).
/// `again` names the command to run after a terminal refusal.
pub fn exchange<T: serde::de::DeserializeOwned>(
    trust: &crate::tls::Trust,
    server: &str,
    path: &str,
    json: serde_json::Value,
    again: &str,
    deadline: Instant,
) -> std::result::Result<T, ExchangeError> {
    let response = post(
        trust,
        server,
        path,
        serde_json::json!({ "json": json }),
        deadline,
    )?;
    if response.status != 200 {
        return Err(classify_exchange_error(
            response.status,
            response.retry_after,
            &response.body,
            again,
        ));
    }
    let RpcResponse { json: parsed }: RpcResponse<T> =
        serde_json::from_str(&response.body).context("parsing device credential response")?;
    Ok(parsed)
}

pub fn exchange_device_code(
    trust: &crate::tls::Trust,
    server: &str,
    code: &str,
    slug: &str,
    deadline: Instant,
) -> std::result::Result<DeviceCredential, ExchangeError> {
    let parsed: DeviceCredentialExchangeResponse = exchange(
        trust,
        server,
        "/rpc/hostCredentials/exchangeDeviceCode",
        serde_json::json!({ "deviceCode": code, "hostSlug": slug }),
        "wssp host enroll",
        deadline,
    )?;
    if parsed.credential_id.is_empty() || parsed.user_id.is_empty() || parsed.host_id.is_empty() {
        return Err(anyhow::anyhow!("missing device credential identity").into());
    }
    validate_product_secret(&parsed.secret, "wssp_device_")?;
    Ok(DeviceCredential {
        credential_id: parsed.credential_id,
        host_id: parsed.host_id,
        host_slug: slug.to_owned(),
        origin: canonical_control_plane_origin(server)?,
        kind: CredentialKind::Device,
        secret: parsed.secret,
        generation: String::new(),
    })
}

/// How long a started device flow may be polled, and how often.
pub struct DeviceFlowTiming {
    pub expires_in: Duration,
    pub deadline: Instant,
    pub interval: Duration,
}

impl DeviceFlowTiming {
    pub fn new(started: &DeviceCodeStartResponse, login_started: Instant) -> Self {
        let expires_in = Duration::from_secs(started.expires_in).min(MAX_LOGIN_DURATION);
        Self {
            expires_in,
            deadline: login_started + expires_in,
            interval: Duration::from_secs(started.interval.max(1)),
        }
    }
}

/// The RFC 8628 poll loop shared by `wssp host enroll` and `wssp login`:
/// wait the interval, honor `slow_down` (+5 s) and a rate limit's
/// `Retry-After`, stop on denial or expiry. `attempt` runs one exchange
/// and returns its typed outcome.
pub fn poll_device_flow<T>(
    timing: &DeviceFlowTiming,
    report_waits: bool,
    mut attempt: impl FnMut() -> std::result::Result<T, ExchangeError>,
) -> Result<T> {
    let deadline = timing.deadline;
    let mut interval = timing.interval;
    let mut next_wait = None;
    let mut backoff = INITIAL_RATE_LIMIT_BACKOFF;
    loop {
        let wait = next_wait.take().unwrap_or(interval);
        if wait >= remaining(deadline)? {
            anyhow::bail!("device authorization expired");
        }
        poll_sleep(wait);
        remaining(deadline)?;
        match attempt() {
            Ok(value) => return Ok(value),
            Err(ExchangeError::DeviceFlow(DeviceFlowState::Pending)) => {
                backoff = INITIAL_RATE_LIMIT_BACKOFF;
                tracing::debug!("device authorization pending");
            }
            Err(ExchangeError::DeviceFlow(DeviceFlowState::SlowDown)) => {
                backoff = INITIAL_RATE_LIMIT_BACKOFF;
                interval = slowed_down_interval(interval);
                tracing::debug!(?interval, "device authorization polling too fast");
            }
            Err(ExchangeError::Retry { status, requested }) => {
                let delay = interval.max(device_retry_delay(requested, &mut backoff));
                if delay >= deadline.saturating_duration_since(Instant::now()) {
                    let reason = retryable_status_message(status);
                    anyhow::bail!(
                        "{reason} (HTTP {status}); device authorization expired or will expire before the next retry; start a new device authorization"
                    );
                }
                next_wait = Some(delay);
                report_device_wait(report_waits, status, delay);
            }
            Err(ExchangeError::DeviceFlow(DeviceFlowState::Denied)) => {
                anyhow::bail!("device authorization denied");
            }
            Err(ExchangeError::DeviceFlow(DeviceFlowState::Expired)) => {
                anyhow::bail!("device authorization expired");
            }
            Err(ExchangeError::Other(error)) => return Err(error),
        }
    }
}

fn device_retry_delay(requested: Option<Duration>, backoff: &mut Duration) -> Duration {
    requested.unwrap_or_else(|| {
        let delay = *backoff;
        *backoff = (delay * 2).min(MAX_RATE_LIMIT_BACKOFF);
        delay
    })
}

fn report_device_wait(enabled: bool, status: u16, delay: Duration) {
    if enabled {
        let reason = retryable_status_message(status);
        let _ = crate::output::diagnostic(format!(
            "{reason} (HTTP {status}); retrying in {} s",
            delay.as_secs()
        ));
    }
}

fn slowed_down_interval(interval: Duration) -> Duration {
    interval.saturating_add(Duration::from_secs(5))
}

fn poll_sleep(duration: Duration) {
    #[cfg(debug_assertions)]
    if let Ok(record) = std::env::var("WSSP_TEST_RECORD_SLEEP") {
        let _ = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(record)
            .and_then(|mut file| {
                use std::io::Write;
                writeln!(file, "{}", duration.as_secs())
            });
        return;
    }
    std::thread::sleep(duration);
}

#[derive(Clone, Copy)]
enum ContractOutcome {
    Flow(DeviceFlowState),
    Terminal,
}
// Mirrors docs/design/device-flow-contract.md, including terminal rows.
// HTTP 429 and 503 are handled before consulting this table.
const ERROR_CONTRACT: &[(u16, &str, Option<&str>, ContractOutcome)] = &[
    (
        400,
        "BAD_REQUEST",
        Some("authorization_pending"),
        ContractOutcome::Flow(DeviceFlowState::Pending),
    ),
    (
        400,
        "BAD_REQUEST",
        Some("slow_down"),
        ContractOutcome::Flow(DeviceFlowState::SlowDown),
    ),
    (
        400,
        "BAD_REQUEST",
        Some("expired_token"),
        ContractOutcome::Flow(DeviceFlowState::Expired),
    ),
    (400, "BAD_REQUEST", None, ContractOutcome::Terminal),
    (
        403,
        "FORBIDDEN",
        Some("access_denied"),
        ContractOutcome::Flow(DeviceFlowState::Denied),
    ),
    (403, "FORBIDDEN", None, ContractOutcome::Terminal),
    (404, "NOT_FOUND", None, ContractOutcome::Terminal),
    (409, "CONFLICT", None, ContractOutcome::Terminal),
];

fn classify_exchange_error(
    status: u16,
    retry_after: Option<u64>,
    body: &str,
    again: &str,
) -> ExchangeError {
    if matches!(status, 429 | 503) {
        let requested = extract_retry_after(retry_after, body);
        if status == 503
            && requested.is_none()
            && serde_json::from_str::<RpcResponse<RpcErrorBody>>(body).is_ok_and(|wire| {
                wire.json.code == "SERVICE_UNAVAILABLE"
                    && wire.json.device_flow_error() == Some("authorization_pending")
            })
        {
            return ExchangeError::DeviceFlow(DeviceFlowState::Pending);
        }
        return ExchangeError::Retry { status, requested };
    }
    let terminal = |message: &str| {
        ExchangeError::Other(anyhow::anyhow!(
            "device credential exchange failed (HTTP {status}): {}; run `{again}` again",
            crate::output::remote_text(message)
        ))
    };
    let Ok(RpcResponse { json: error }) = serde_json::from_str::<RpcResponse<RpcErrorBody>>(body)
    else {
        return terminal("no device authorization details received");
    };
    let outcome = ERROR_CONTRACT
        .iter()
        .find(|(s, c, t, _)| *s == status && *c == error.code && *t == error.device_flow_error())
        .map(|row| row.3);
    match outcome {
        Some(ContractOutcome::Flow(state)) => ExchangeError::DeviceFlow(state),
        _ => terminal(error.message.as_deref().unwrap_or(&error.code)),
    }
}

pub(crate) fn direct_loopback_cleartext(server: &str) -> Result<bool> {
    let url = control_plane_url(server)?;
    Ok(url.scheme() == "http")
}

/// All server transports use this validator. No credentials, query or fragment in server URLs.
fn transport_url(value: &str) -> Result<Url> {
    let url = Url::parse(value).context("invalid URL")?;
    anyhow::ensure!(url.host().is_some(), "URL requires a host");
    match url.scheme() {
        "https" | "wss" => {}
        "http" | "ws" => {
            let loopback = match url.host() {
                Some(Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
                Some(Host::Ipv4(ip)) => ip.is_loopback(),
                Some(Host::Ipv6(ip)) => ip.is_loopback(),
                None => false,
            };
            anyhow::ensure!(
                loopback,
                "cleartext transport is allowed only on loopback; use HTTPS/WSS"
            );
        }
        _ => anyhow::bail!("URL must use http, https, ws, or wss"),
    }
    Ok(url)
}

pub fn control_plane_url(value: &str) -> Result<Url> {
    let mut url = transport_url(value)?;
    anyhow::ensure!(
        url.username().is_empty() && url.password().is_none(),
        "URL must not contain user information"
    );

    anyhow::ensure!(
        url.query().is_none() && url.fragment().is_none(),
        "server URL must not contain query or fragment"
    );
    let scheme = match url.scheme() {
        "ws" => "http",
        "wss" => "https",
        other => other,
    }
    .to_owned();
    url.set_scheme(&scheme)
        .map_err(|_| anyhow::anyhow!("invalid server scheme"))?;
    Ok(url)
}
pub fn canonical_control_plane_origin(value: &str) -> Result<String> {
    let mut url = control_plane_url(value)?;
    url.set_path("/");
    // url normalizes default ports itself; never discard a non-default port.
    Ok(url.to_string())
}
pub fn relay_url(value: &str) -> Result<Url> {
    let mut url = control_plane_url(value)?.join("/ws/sandbox-host")?;
    let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
    url.set_scheme(scheme)
        .map_err(|_| anyhow::anyhow!("invalid relay scheme"))?;
    Ok(url)
}
fn verification_url(value: &str) -> Result<Url> {
    let url = transport_url(value)?;
    anyhow::ensure!(
        matches!(url.scheme(), "http" | "https"),
        "verification URI must use https or loopback http"
    );
    Ok(url)
}
pub fn approval_url(started: &DeviceCodeStartResponse) -> Result<String> {
    let value = started
        .verification_uri_complete
        .as_ref()
        .unwrap_or(&started.verification_uri);
    // Return the URL we validated: parsing removes raw tabs/newlines and normalizes it.
    Ok(verification_url(value)?.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_returns_the_validated_normalized_url() {
        let mut started = DeviceCodeStartResponse {
            device_code: String::new(),
            user_code: String::new(),
            verification_uri: "https://EXAMPLE.com/approve\t\n\r?code=abc".into(),
            verification_uri_complete: None,
            expires_in: 60,
            interval: 5,
        };
        assert_eq!(
            approval_url(&started).unwrap(),
            "https://example.com/approve?code=abc"
        );
        assert!(started.verification_uri.contains('\n'));
        started.verification_uri_complete = Some("https://example.com/complete?code=abc".into());
        assert_eq!(
            approval_url(&started).unwrap(),
            "https://example.com/complete?code=abc"
        );
        started.verification_uri_complete = Some("http://example.com/approve".into());
        assert!(approval_url(&started).is_err());
    }

    #[test]
    fn exact_contract_cross_product() {
        for status in [200, 201, 302, 400, 401, 403, 404, 409, 429, 500, 503] {
            for code in [
                "BAD_REQUEST",
                "FORBIDDEN",
                "NOT_FOUND",
                "CONFLICT",
                "TOO_MANY_REQUESTS",
                "SERVICE_UNAVAILABLE",
                "UNKNOWN",
            ] {
                for tag in [
                    None,
                    Some("authorization_pending"),
                    Some("slow_down"),
                    Some("expired_token"),
                    Some("access_denied"),
                    Some("unknown"),
                ] {
                    let mut data = serde_json::json!({"retryAfterSeconds":2});
                    if let Some(tag) = tag {
                        data["deviceFlowError"] = tag.into();
                    }
                    let body = serde_json::json!({"json":{"code":code,"data":data}}).to_string();
                    let actual =
                        match classify_exchange_error(status, None, &body, "wssp host enroll") {
                            ExchangeError::DeviceFlow(state) => format!("{state:?}"),
                            ExchangeError::Retry {
                                status: retry_status,
                                requested,
                            } => {
                                assert_eq!(retry_status, status);
                                assert_eq!(requested, Some(Duration::from_secs(2)));
                                "Retry".into()
                            }
                            ExchangeError::Other(_) => "Terminal".into(),
                        };
                    let expected = match (status, code, tag) {
                        (400, "BAD_REQUEST", Some("authorization_pending")) => "Pending",
                        (400, "BAD_REQUEST", Some("slow_down")) => "SlowDown",
                        (400, "BAD_REQUEST", Some("expired_token")) => "Expired",
                        (403, "FORBIDDEN", Some("access_denied")) => "Denied",
                        (429 | 503, _, _) => "Retry",
                        _ => "Terminal",
                    };
                    assert_eq!(actual, expected, "{status}/{code}/{tag:?}");
                }
            }
        }
    }
    #[test]
    fn any_429_is_rate_limited_regardless_of_body_shape() {
        for retry in [
            serde_json::Value::Null,
            serde_json::json!(0),
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!("1"),
        ] {
            let body = serde_json::json!({"json":{"code":"TOO_MANY_REQUESTS","data":{"retryAfterSeconds":retry}}}).to_string();
            assert!(matches!(
                classify_exchange_error(429, None, &body, "wssp host enroll"),
                ExchangeError::Retry {
                    status: 429,
                    requested: None
                }
            ));
            assert!(matches!(
                classify_exchange_error(429, Some(7), &body, "wssp host enroll"),
                ExchangeError::Retry { status: 429, requested: Some(d) } if d == Duration::from_secs(7)
            ));
        }
        // Plain middleware JSON, proxy HTML, or empty body with HTTP 429 all stay alive.
        for body in [
            r#"{"error":"Too many attempts. Please wait a moment and try again."}"#,
            "<html>429 Too Many Requests</html>",
            "",
        ] {
            assert!(matches!(
                classify_exchange_error(429, Some(5), body, "wssp login"),
                ExchangeError::Retry { status: 429, requested: Some(d) } if d == Duration::from_secs(5)
            ));
            assert!(matches!(
                classify_exchange_error(429, None, body, "wssp login"),
                ExchangeError::Retry {
                    status: 429,
                    requested: None
                }
            ));
        }
        // When both header and envelope give a positive delay, the stricter floor wins.
        let body = serde_json::json!({"json":{"code":"TOO_MANY_REQUESTS","data":{"retryAfterSeconds":120}}}).to_string();
        assert!(matches!(
            classify_exchange_error(429, Some(10), &body, "wssp host enroll"),
            ExchangeError::Retry { status: 429, requested: Some(d) } if d == Duration::from_secs(120)
        ));
        assert!(matches!(
            classify_exchange_error(429, Some(150), &body, "wssp host enroll"),
            ExchangeError::Retry { status: 429, requested: Some(d) } if d == Duration::from_secs(150)
        ));
    }
    #[test]
    fn parses_retry_after_delta_seconds_and_http_dates() {
        let now = UNIX_EPOCH + Duration::from_secs(1_445_412_470); // 2015-10-21 07:27:50 GMT
        assert_eq!(parse_retry_after_header_at("5", now), Some(5));
        assert_eq!(parse_retry_after_header_at(" 12 ", now), Some(12));
        assert_eq!(parse_retry_after_header_at("0", now), Some(0));
        assert_eq!(parse_retry_after_header_at("-5", now), None);
        assert_eq!(parse_retry_after_header_at("", now), None);
        assert_eq!(
            parse_retry_after_header_at("999999999999999999999999999999", now),
            Some(u64::MAX)
        );
        assert_eq!(
            parse_retry_after_header_at("Wed, 21 Oct 2015 07:28:00 GMT", now),
            Some(10)
        );
        assert_eq!(
            parse_retry_after_header_at("Wed, 21 Oct 2015 07:27:50 GMT", now),
            None
        );
        assert_eq!(
            parse_retry_after_header_at("Wed, 21 Oct 2015 07:27:00 GMT", now),
            None
        );
        assert_eq!(
            parse_retry_after_header_at("Thu, 30 Feb 2024 00:00:00 GMT", now),
            None
        );
        assert_eq!(parse_retry_after_header_at("not-a-date", now), None);
    }
    #[test]
    fn slow_down_adds_five_seconds_without_an_artificial_cap() {
        assert_eq!(
            slowed_down_interval(Duration::from_secs(5)),
            Duration::from_secs(10)
        );
        assert_eq!(
            slowed_down_interval(Duration::from_secs(118)),
            Duration::from_secs(123)
        );
    }
    #[test]
    fn transport_origin_preserves_port_and_converts_schemes() {
        assert_eq!(
            canonical_control_plane_origin("wss://EXAMPLE.test:443/path").unwrap(),
            "https://example.test/"
        );
        assert_eq!(
            canonical_control_plane_origin("http://127.0.0.1:3010/path").unwrap(),
            "http://127.0.0.1:3010/"
        );
        assert_ne!(
            canonical_control_plane_origin("http://127.0.0.1:3010").unwrap(),
            canonical_control_plane_origin("http://127.0.0.1:3011").unwrap()
        );
        assert_eq!(
            relay_url("https://example.test:444").unwrap().as_str(),
            "wss://example.test:444/ws/sandbox-host"
        );
        for url in [
            "http://127.23.1.2",
            "ws://[::1]",
            "http://localhost",
            "https://example.test",
            "wss://example.test",
        ] {
            assert!(control_plane_url(url).is_ok(), "{url}");
        }
        for url in [
            "http://192.0.2.1",
            "ws://example.test",
            "http://localhost.evil",
            "ftp://localhost",
            "https://user:password@example.test",
            "file:///tmp/a",
            "https://example.test?token=a",
        ] {
            assert!(control_plane_url(url).is_err(), "{url}");
        }
        assert!(verification_url("https://different-web.test/en-US/device?user_code=123").is_ok());
        assert!(verification_url("http://[::1]:3000/device").is_ok());
        assert!(verification_url("http://web.test/device").is_err());
    }
}
