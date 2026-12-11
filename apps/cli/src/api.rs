//! `/v1` HTTP client for the user commands (`wssp sandbox …`, `wssp template
//! …`, `wssp whoami`, `wssp logout`).
//!
//! Same transport rules as the device flow (`src/auth.rs`): HTTPS, or
//! cleartext only on loopback (then without a proxy); the extra CA trust of
//! `crate::tls`; no redirects; bounded timeouts and bodies. Every request
//! carries `Authorization: Bearer wssp_sdk_…` and nothing else identifying.
//!
//! A non-2xx answer becomes an [`ApiError`] (the `/v1` error envelope of
//! packages/sandbox-contracts/src/errors.ts) with a [`CodedError`] for its
//! exit code; see [`exit_code_for`].

use std::fmt::Write;
use std::io::Read;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::exit::{CodedError, ExitCode};
use crate::user_state::UserCredential;

/// A plain request; held reads add their hold to this.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest JSON answer accepted (a full sandbox page is well below this).
const JSON_BODY_MAX_BYTES: u64 = 8 * 1024 * 1024;
/// Upper bound of one download (`TRANSFER_MAX_BYTES`).
pub const TRANSFER_MAX_BYTES: u64 = 1024 * 1024 * 1024;
/// Longest server hold of one long-poll read (`OPERATION_WAIT_MAX_MS`).
pub const WAIT_MAX_MS: u64 = 25_000;
/// The hold this client asks for on long-poll reads.
pub const WAIT_MS: u64 = 20_000;

/// One `/v1` error answer.
#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: u16,
    pub code: String,
    pub message: String,
    /// The envelope's `data`, else its other typed fields; `None` when bare.
    pub data: Option<Value>,
    pub retry_after_seconds: Option<u64>,
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Raw (bounded) data: the JSON `message` keeps it; the one-line
        // writer escapes it for a person.
        write!(
            f,
            "`{}`: {}",
            crate::output::remote_text(&self.code),
            crate::output::remote_text(&self.message)
        )?;
        if let Some(seconds) = self.retry_after_seconds {
            write!(f, "; server retry delay: {seconds} s")?;
        }
        Ok(())
    }
}

impl std::error::Error for ApiError {}

impl ApiError {
    pub fn exit_code(&self) -> ExitCode {
        exit_code_for(self.status, &self.code)
    }
}

/// Codes that mean "a limit was reached" (exit 9) rather than a plain conflict.
pub fn is_limit_code(code: &str) -> bool {
    matches!(
        code,
        "sandbox.key_limit_reached"
            | "sandbox.capacity_queue_full"
            | "template.build_concurrency"
            | "template.build_minutes_exhausted"
    ) || code.contains("quota")
        || code.ends_with("limit")
        || code.ends_with("limit_reached")
}

/// The exit code of a `/v1` answer (README "Exit codes").
pub fn exit_code_for(status: u16, code: &str) -> ExitCode {
    match status {
        401 => ExitCode::NotLoggedIn,
        403 => ExitCode::Forbidden,
        409 if is_limit_code(code) => ExitCode::LimitReached,
        409 => ExitCode::Conflict,
        429 | 502 | 503 | 504 => ExitCode::Retryable,
        404 => ExitCode::NotFound,
        400 | 413 | 415 => ExitCode::Usage,
        _ => ExitCode::Failure,
    }
}

fn status_code_name(status: u16) -> &'static str {
    match status {
        400 => "BAD_REQUEST",
        401 => "UNAUTHORIZED",
        403 => "FORBIDDEN",
        404 => "NOT_FOUND",
        405 => "METHOD_NOT_SUPPORTED",
        409 => "CONFLICT",
        413 => "PAYLOAD_TOO_LARGE",
        415 => "UNSUPPORTED_MEDIA_TYPE",
        429 => "TOO_MANY_REQUESTS",
        502 => "BAD_GATEWAY",
        503 => "SERVICE_UNAVAILABLE",
        504 => "GATEWAY_TIMEOUT",
        _ => "HTTP_ERROR",
    }
}

/// A `/v1` answer that is not the error envelope (a proxy page, or a refused
/// upgrade, whose body the server's adapter drops): its status only.
fn bare_error(status: u16, retry_after: Option<u64>) -> ApiError {
    ApiError {
        status,
        code: status_code_name(status).to_owned(),
        message: if matches!(status, 429 | 503 | 504) {
            format!(
                "{} (HTTP {status})",
                crate::auth::retryable_status_message(status)
            )
        } else {
            format!("the server answered HTTP {status}")
        },
        data: None,
        retry_after_seconds: retry_after,
    }
}

/// Whether a header value is a catalog code or reason (`sandbox.state_conflict`,
/// `connect_host_outdated`): at most 64 of `[A-Za-z0-9_.]`.
fn is_catalog_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

/// The error of a refused WebSocket upgrade: the envelope when a body came,
/// else the code and reason of its `X-Wssp-Error-Code` / `X-Wssp-Error-Reason`
/// headers (the server's Node adapter answers a refused upgrade with an empty
/// body), else its status only.
pub fn parse_refusal(
    status: u16,
    body: &str,
    retry_after: Option<u64>,
    code: Option<&str>,
    reason: Option<&str>,
) -> ApiError {
    if let Some(parsed) = parse_envelope(status, body, retry_after) {
        return parsed;
    }
    let Some(code) = code.filter(|code| is_catalog_token(code)) else {
        return bare_error(status, retry_after);
    };
    ApiError {
        code: code.to_owned(),
        data: reason
            .filter(|reason| is_catalog_token(reason))
            .map(|reason| serde_json::json!({ "reason": reason })),
        ..bare_error(status, retry_after)
    }
}

/// Parse a `/v1` error body; a body that is not the envelope (a proxy page)
/// keeps only its status.
pub fn parse_error(status: u16, body: &str, retry_after: Option<u64>) -> ApiError {
    parse_envelope(status, body, retry_after).unwrap_or_else(|| bare_error(status, retry_after))
}

/// The `/v1` error envelope of a body, if it is one.
fn parse_envelope(status: u16, body: &str, retry_after: Option<u64>) -> Option<ApiError> {
    let Ok(Value::Object(mut root)) = serde_json::from_str::<Value>(body) else {
        return None;
    };
    let Some(Value::Object(mut error)) = root.remove("error") else {
        return None;
    };
    let Some(Value::String(code)) = error.remove("code") else {
        return None;
    };
    let message = error.remove("message");
    error.remove("requestId");
    let body_retry = error
        .get("retryAfterSeconds")
        .and_then(Value::as_u64)
        .filter(|&n| n > 0);
    let header_retry = retry_after.filter(|&n| n > 0);
    let retry_after_seconds = match (body_retry, header_retry) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    let data = match error.remove("data") {
        Some(data) => Some(data),
        None if error.is_empty() => None,
        None => Some(Value::Object(error)),
    };
    let mut message = message
        .and_then(|value| match value {
            Value::String(message) if !message.trim().is_empty() => Some(message),
            _ => None,
        })
        .unwrap_or_else(|| bare_error(status, None).message);
    if code == "BAD_REQUEST"
        && let Some(issues) = data
            .as_ref()
            .and_then(|data| data.get("issues"))
            .and_then(Value::as_array)
    {
        let issues = issues
            .iter()
            .filter_map(validation_issue)
            .collect::<Vec<_>>();
        if !issues.is_empty() {
            let _ = write!(message, " {}", issues.join("; "));
        }
    }
    Some(ApiError {
        status,
        code: crate::output::remote_text(&code),
        message: crate::output::remote_text(&message),
        data,
        retry_after_seconds,
    })
}

/// Format a validation path with dotted field names and bracketed indexes.
fn validation_issue(issue: &Value) -> Option<String> {
    let reason = issue.get("message")?.as_str()?.trim();
    if reason.is_empty() {
        return None;
    }
    let mut field = String::new();
    for part in issue.get("path")?.as_array()? {
        if let Some(index) = part.as_u64() {
            let _ = write!(field, "[{index}]");
        } else {
            let name = part.as_str()?;
            if !field.is_empty() {
                field.push('.');
            }
            field.push_str(name);
        }
    }
    Some(if field.is_empty() {
        reason.to_owned()
    } else {
        format!("`{field}`: {reason}")
    })
}

/// Wrap an [`ApiError`] with its exit code.
pub fn into_error(error: ApiError) -> anyhow::Error {
    let code = error.exit_code();
    anyhow::Error::new(error).context(CodedError::new(code))
}

/// The first [`ApiError`] in an error chain.
pub fn api_error_of(err: &anyhow::Error) -> Option<&ApiError> {
    err.chain()
        .find_map(|cause| cause.downcast_ref::<ApiError>())
}

/// The action was refused on its last attempt, but an earlier attempt's
/// outcome could not be confirmed. Do not retry against a different resource.
#[derive(Debug)]
pub(crate) struct EarlierSubmissionUnknown(pub String);

impl std::fmt::Display for EarlierSubmissionUnknown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "an earlier submission may have been accepted (idempotency key `{}`); replay only the same API request with this key",
            self.0
        )
    }
}

pub(crate) const SANDBOX_NOT_FOUND: &str = "sandbox.not_found";
pub(crate) const UPLOAD_SANDBOX_NOT_FOUND: &str = "NOT_FOUND";

pub(crate) fn sandbox_id_refused(err: &anyhow::Error, code: &str) -> bool {
    err.downcast_ref::<EarlierSubmissionUnknown>().is_none()
        && api_error_of(err).is_some_and(|api| api.status == 404 && api.code == code)
}

/// Whether an error is worth retrying unchanged: 429/502/503/504, or a transport
/// failure that a later attempt can cure (a timeout after the name resolved,
/// a refused, reset or dropped connection). TLS and certificate failures, DNS
/// failures, invalid URLs, redirects and protocol errors fail at once.
pub fn is_transient(err: &anyhow::Error) -> bool {
    if let Some(error) = api_error_of(err) {
        return matches!(error.status, 429 | 502 | 503 | 504);
    }
    err.chain().any(|cause| {
        cause
            .downcast_ref::<ureq::Error>()
            .is_some_and(is_transient_transport)
    })
}

fn is_transient_transport(error: &ureq::Error) -> bool {
    use std::io::ErrorKind;
    match error {
        ureq::Error::Timeout(timeout) => !matches!(timeout, ureq::Timeout::Resolve),
        ureq::Error::ConnectionFailed => true,
        ureq::Error::Io(io) => matches!(
            io.kind(),
            ErrorKind::ConnectionRefused
                | ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::BrokenPipe
                | ErrorKind::UnexpectedEof
                | ErrorKind::TimedOut
                | ErrorKind::Interrupted
        ),
        _ => false,
    }
}

/// A fresh idempotency key (UUID v4 shape).
pub fn idempotency_key() -> Result<String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0_u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("generating an idempotency key"))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

/// `202` receipt of an accepted mutation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MutationReceipt {
    pub operation_id: String,
    pub state: String,
    pub location: String,
}

/// HTTP methods this client sends.
#[derive(Debug, Clone, Copy)]
pub enum Method {
    Get,
    Post,
    Put,
    Delete,
}

impl Method {
    fn http(self) -> ureq::http::Method {
        match self {
            Self::Get => ureq::http::Method::GET,
            Self::Post => ureq::http::Method::POST,
            Self::Put => ureq::http::Method::PUT,
            Self::Delete => ureq::http::Method::DELETE,
        }
    }
}

/// A body to send.
pub enum Body<'a> {
    None,
    /// Encoded JSON (see [`encode_body`]).
    Json(&'a [u8]),
    Chunk {
        bytes: &'a [u8],
        offset: u64,
        total: u64,
    },
}

/// The one encoder of `/v1` request bodies (typed request DTOs, never relay frames).
pub fn encode_body<B: Serialize + ?Sized>(body: &B) -> Result<Vec<u8>> {
    serde_json::to_vec(body).context("encoding the request body")
}

/// Streamed download answer: verified length and SHA-256 (from its ETag).
pub struct Downloaded {
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Clone)]
pub struct Client {
    origin: String,
    secret: String,
    trust: crate::tls::Trust,
    direct: bool,
    status_details: bool,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

impl Client {
    pub fn new(credential: &UserCredential) -> Result<Self> {
        let origin = crate::auth::canonical_control_plane_origin(&credential.origin)?;
        Ok(Self {
            direct: crate::auth::direct_loopback_cleartext(&origin)?,
            trust: credential.trust()?,
            secret: credential.secret.clone(),
            origin,
            status_details: false,
        })
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub(crate) fn with_status_details(mut self) -> Self {
        self.status_details = true;
        self
    }

    fn agent(
        &self,
        timeout: Duration,
        recv_response_timeout: Option<Duration>,
    ) -> Result<ureq::Agent> {
        let mut builder = ureq::Agent::config_builder()
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(timeout))
            .timeout_resolve(Some(timeout.min(Duration::from_secs(10))))
            .timeout_connect(Some(timeout.min(Duration::from_secs(10))));
        if let Some(recv) = recv_response_timeout {
            builder = builder.timeout_recv_response(Some(recv));
        }
        if self.direct {
            builder = builder.proxy(None);
        }
        Ok(self.trust.http_agent(builder.build())?)
    }

    fn url(&self, path: &str, query: &[(&str, String)]) -> Result<url::Url> {
        anyhow::ensure!(path.starts_with("/v1/"), "invalid API path");
        let mut url = crate::auth::control_plane_url(&self.origin)?.join(path)?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (key, value) in query {
                pairs.append_pair(key, value);
            }
        }
        Ok(url)
    }

    /// Send one request; a 2xx answer is returned with its body unread.
    #[allow(clippy::too_many_arguments)]
    fn exchange(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Body<'_>,
        idempotency_key: Option<&str>,
        timeout: Duration,
        recv_response_timeout: Option<Duration>,
        range: Option<(u64, &str)>,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        let url = self.url(path, query)?;
        let mut request = ureq::http::Request::builder()
            .method(method.http())
            .uri(url.as_str())
            .header("Authorization", format!("Bearer {}", self.secret));
        if self.status_details {
            request = request.header("Prefer", "wssp-status-details");
        }
        if let Some(key) = idempotency_key {
            request = request.header("Idempotency-Key", key);
        }
        if recv_response_timeout.is_some() {
            request = request.header("Accept-Encoding", "identity");
        }
        if let Some((offset, etag)) = range {
            request = request
                .header("Range", format!("bytes={offset}-"))
                .header("If-Range", etag);
        }
        let payload: Vec<u8> = match body {
            Body::None => {
                request = request.header("Accept", "application/json");
                Vec::new()
            }
            Body::Json(bytes) => {
                request = request
                    .header("Accept", "application/json")
                    .header("Content-Type", "application/json");
                bytes.to_vec()
            }
            Body::Chunk {
                bytes,
                offset,
                total,
            } => {
                let end = (offset + bytes.len() as u64).saturating_sub(1);
                request = request
                    .header("Accept", "application/json")
                    .header("Content-Type", "application/octet-stream")
                    .header("Content-Range", format!("bytes {offset}-{end}/{total}"));
                bytes.to_vec()
            }
        };
        let request = request.body(payload).context("building the request")?;
        let mut response = self
            .agent(timeout, recv_response_timeout)?
            .run(request)
            .map_err(|error| crate::tls::control_plane_error(&self.origin, error))
            .with_context(|| format!("request to `{}` failed", self.origin))?;
        let status = response.status().as_u16();
        if (200..300).contains(&status) {
            return Ok(response);
        }
        let retry_after = crate::auth::retry_after(response.headers());
        // Long-timeout streaming downloads bound headers via
        // `recv_response_timeout` while keeping a 1 h global timeout for a 200
        // body; do not block up to 1 h reading a potentially stalled 429 body.
        if status == 429 && recv_response_timeout.is_some() {
            return Err(into_error(bare_error(429, retry_after)));
        }
        let text = crate::auth::read_error_body(response.body_mut());
        Err(into_error(parse_error(status, &text, retry_after)))
    }

    /// One JSON request and its JSON answer.
    pub fn request<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Body<'_>,
        idempotency_key: Option<&str>,
        timeout: Duration,
    ) -> Result<T> {
        let mut response = self.exchange(
            method,
            path,
            query,
            body,
            idempotency_key,
            timeout,
            None,
            None,
        )?;
        let result = response
            .body_mut()
            .with_config()
            .limit(JSON_BODY_MAX_BYTES)
            .read_to_string()
            .context("reading the server answer")
            .and_then(|text| serde_json::from_str(&text).context("parsing the server answer"));
        match idempotency_key {
            Some(key) => result.with_context(|| EarlierSubmissionUnknown(key.to_owned())),
            None => result,
        }
    }

    pub fn get<T: DeserializeOwned>(&self, path: &str, query: &[(&str, String)]) -> Result<T> {
        retry_rate_limited(Instant::now() + RATE_LIMIT_RETRY_WINDOW, |left| {
            self.request(
                Method::Get,
                path,
                query,
                Body::None,
                None,
                left.min(REQUEST_TIMEOUT),
            )
        })
    }

    /// A long-poll read held up to `wait_ms` by the server.
    pub fn get_held<T: DeserializeOwned>(
        &self,
        path: &str,
        query: &[(&str, String)],
        wait_ms: u64,
    ) -> Result<T> {
        let wait_ms = wait_ms.min(WAIT_MAX_MS);
        let mut query = query.to_vec();
        if wait_ms > 0 {
            query.push(("waitMs", wait_ms.to_string()));
        }
        self.request(
            Method::Get,
            path,
            &query,
            Body::None,
            None,
            REQUEST_TIMEOUT + Duration::from_millis(wait_ms),
        )
    }

    /// A JSON request without an idempotency key (resource routes). Retries
    /// HTTP 429 only (the server rejected the request before executing it).
    pub fn send<T: DeserializeOwned, B: Serialize + ?Sized>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<T> {
        let bytes = body.map(encode_body).transpose()?;
        retry_rate_limited(Instant::now() + RATE_LIMIT_RETRY_WINDOW, |left| {
            let body = bytes.as_deref().map_or(Body::None, Body::Json);
            self.request(method, path, &[], body, None, left.min(REQUEST_TIMEOUT))
        })
    }

    /// An idempotent mutation: one key, re-sent unchanged while the answer is
    /// transient (429/502/503/504 or none), so a lost answer never doubles the
    /// action.
    pub fn mutate<T: DeserializeOwned, B: Serialize + ?Sized>(
        &self,
        method: Method,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let body = encode_body(body)?;
        let key = idempotency_key()?;
        let mut uncertain = false;
        let result = retry_transient(Instant::now() + Duration::from_secs(120), true, || {
            let result = self.request(
                method,
                path,
                &[],
                Body::Json(&body),
                Some(&key),
                REQUEST_TIMEOUT,
            );
            if let Err(error) = &result {
                uncertain |=
                    is_transient(error) && api_error_of(error).is_none_or(|api| api.status != 429);
            }
            result
        });
        result.map_err(|error| {
            if uncertain && error.downcast_ref::<EarlierSubmissionUnknown>().is_none() {
                error.context(EarlierSubmissionUnknown(key))
            } else {
                error
            }
        })
    }

    /// One upload chunk (`PUT /v1/transfers/{id}`), replay-safe.
    pub fn put_chunk(&self, path: &str, bytes: &[u8], offset: u64, total: u64) -> Result<Value> {
        retry_transient(Instant::now() + Duration::from_secs(120), false, || {
            self.request(
                Method::Put,
                path,
                &[],
                Body::Chunk {
                    bytes,
                    offset,
                    total,
                },
                None,
                REQUEST_TIMEOUT + Duration::from_secs(90),
            )
        })
    }

    /// Stream a completed capture (`GET /v1/operations/{id}/content`) into
    /// `out`, resuming an incomplete body on the same capture and verifying
    /// the SHA-256 of the assembled bytes.
    pub fn download(&self, path: &str, out: &mut dyn std::io::Write) -> Result<Downloaded> {
        let deadline = Instant::now() + Duration::from_secs(3600);
        let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
        let mut buffer = vec![0_u8; 64 * 1024];
        let mut total = 0_u64;
        let mut capture: Option<(String, u64)> = None;
        let mut resumes_left = 2;
        loop {
            let mut response = retry_rate_limited(
                deadline.min(Instant::now() + RATE_LIMIT_RETRY_WINDOW),
                |left| {
                    self.exchange(
                        Method::Get,
                        path,
                        &[],
                        Body::None,
                        None,
                        deadline.saturating_duration_since(Instant::now()),
                        Some(left.min(REQUEST_TIMEOUT)),
                        capture.as_ref().map(|(etag, _)| (total, etag.as_str())),
                    )
                },
            )?;
            let header = |name| response.headers().get(name).and_then(|v| v.to_str().ok());
            let etag = header("etag").context("the download is missing its SHA-256 ETag")?;
            let length = header("content-length")
                .and_then(|value| value.parse::<u64>().ok())
                .filter(|&length| length <= TRANSFER_MAX_BYTES)
                .context("the download is missing a valid content length")?;
            anyhow::ensure!(
                header("content-encoding")
                    .is_none_or(|value| value.eq_ignore_ascii_case("identity")),
                "the download uses an unexpected content encoding"
            );
            let (etag, size) = if let Some((original_etag, size)) = &capture {
                let range = format!("bytes {total}-{}/{size}", size - 1);
                anyhow::ensure!(
                    response.status().as_u16() == 206
                        && etag == original_etag.as_str()
                        && length == size - total
                        && header("content-range") == Some(range.as_str()),
                    "the resumed download does not match the original capture"
                );
                (original_etag.as_str(), *size)
            } else {
                anyhow::ensure!(
                    response.status().as_u16() == 200 && header("content-range").is_none(),
                    "the server did not return the whole capture"
                );
                let sha = etag.strip_prefix('"').and_then(|v| v.strip_suffix('"'));
                anyhow::ensure!(
                    sha.is_some_and(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit())),
                    "the download is missing its SHA-256 ETag"
                );
                let (etag, size) = capture.insert((etag.to_owned(), length));
                (etag.as_str(), *size)
            };
            let mut reader = response.body_mut().with_config().limit(length + 1).reader();
            let error = loop {
                match reader.read(&mut buffer) {
                    Ok(0) if total == size => {
                        let sha256 = hex(digest.finish().as_ref());
                        anyhow::ensure!(
                            etag[1..65].eq_ignore_ascii_case(&sha256),
                            "the downloaded bytes do not match their SHA-256"
                        );
                        return Ok(Downloaded {
                            bytes: total,
                            sha256,
                        });
                    }
                    Ok(0) => {
                        break anyhow::anyhow!("the download ended after {total} of {size} bytes");
                    }
                    Ok(n) => {
                        anyhow::ensure!(
                            total + n as u64 <= size,
                            "the download exceeded its declared length"
                        );
                        out.write_all(&buffer[..n])
                            .context("writing the downloaded bytes")?;
                        digest.update(&buffer[..n]);
                        total += n as u64;
                    }
                    Err(error) => {
                        let error = ureq::Error::from(error);
                        let transient = is_transient_transport(&error);
                        let error = anyhow::Error::new(error).context("reading the download");
                        if !transient {
                            return Err(error);
                        }
                        break error;
                    }
                }
            };
            if total == size || resumes_left == 0 || Instant::now() >= deadline {
                return Err(error);
            }
            resumes_left -= 1;
        }
    }
}

/// Decode standard padded base64 (command output chunks).
pub fn decode_base64(text: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut buffer = 0_u32;
    let mut bits = 0_u32;
    let mut padding = false;
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                padding = true;
                continue;
            }
            _ => anyhow::bail!("invalid base64 in the server answer"),
        };
        anyhow::ensure!(!padding, "invalid base64 in the server answer");
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

/// An operation that ended without success (`GET /v1/operations/{id}`).
#[derive(Debug, Clone)]
pub struct OperationError {
    pub operation_id: String,
    /// `failed`, `cancelled` or `unknown`.
    pub outcome: String,
    pub state: String,
    pub error_code: Option<String>,
    pub reason: Option<&'static str>,
    pub readiness_reason: Option<sandbox_protocol::ReadinessFailureReason>,
    pub readiness_check: Option<sandbox_protocol::ReadinessCheck>,
    pub guest_tooling_hint: bool,
}

impl std::fmt::Display for OperationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let operation_id = crate::output::remote_text(&self.operation_id);
        match (&self.error_code, self.outcome.as_str()) {
            (_, "unknown") => write!(
                f,
                "operation `{operation_id}` has an unknown outcome: the server cannot tell whether it took effect; check the resource before retrying"
            ),
            (Some(code), outcome) => {
                let outcome = crate::output::remote_text(outcome);
                write!(
                    f,
                    "operation `{operation_id}` {outcome}: `{}`",
                    crate::output::remote_text(code)
                )?;
                if let Some(reason) = self.reason {
                    write!(f, " (`{reason}`)")?;
                }
                if let Some(reason) = self.readiness_reason {
                    write!(f, " (readiness: {}", reason.as_str())?;
                    if let Some(check) = self.readiness_check {
                        write!(f, "; check: {}", check.as_str())?;
                    }
                    write!(f, ")")?;
                    if reason == sandbox_protocol::ReadinessFailureReason::GuestTooling {
                        if self.readiness_check
                            == Some(sandbox_protocol::ReadinessCheck::Python3Missing)
                        {
                            write!(
                                f,
                                "; {}",
                                sandbox_runtime::RuntimeError::guest_python3_missing().message
                            )?;
                        } else if self.guest_tooling_hint {
                            write!(
                                f,
                                "; a required guest tool (python3) is missing; install python3 in the image"
                            )?;
                        }
                    }
                }
                if code == "host_capability_missing" {
                    write!(
                        f,
                        "; the host's daemon is too old for this template's image: update it (`wssp host update`) or use an updated host"
                    )?;
                }
                Ok(())
            }
            (None, outcome) => write!(
                f,
                "operation `{operation_id}` {}",
                crate::output::remote_text(outcome)
            ),
        }
    }
}

impl std::error::Error for OperationError {}

impl OperationError {
    /// The JSON error code: the operation's error code, else its outcome.
    pub fn code(&self) -> String {
        self.error_code
            .clone()
            .unwrap_or_else(|| format!("operation.{}", self.outcome))
    }

    pub fn exit_code(&self) -> ExitCode {
        match self.error_code.as_deref() {
            Some("fs_not_found") => ExitCode::NotFound,
            Some("fs_permission_denied") => ExitCode::Forbidden,
            _ => ExitCode::Failure,
        }
    }
}

/// The first [`OperationError`] in an error chain.
pub fn operation_error_of(err: &anyhow::Error) -> Option<&OperationError> {
    err.chain()
        .find_map(|cause| cause.downcast_ref::<OperationError>())
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// First locally generated backoff; it doubles up to [`MAX_BACKOFF`].
pub const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
/// Cap of the locally generated backoff (never of a server-requested delay).
pub const MAX_BACKOFF: Duration = Duration::from_secs(16);
/// Bounded retry window for HTTP 429 on single-shot `/v1` calls.
const RATE_LIMIT_RETRY_WINDOW: Duration = Duration::from_secs(60);

/// The wait before retrying `error`, or `None` when it must be returned: it
/// is not transient, or its wait would end at or after `deadline`. A delay
/// the server requested (`retryAfterSeconds`, `Retry-After`) is honored
/// exactly, never shortened; only the local `backoff` is capped, and it
/// advances only when it was used.
pub fn retry_delay(
    error: &anyhow::Error,
    backoff: &mut Duration,
    now: Instant,
    deadline: Instant,
) -> Option<Duration> {
    if !is_transient(error) {
        return None;
    }
    backoff_delay(error, backoff, now, deadline)
}

/// The next delay of a retry loop: the server's `Retry-After`, else the
/// doubling backoff; `None` when it would outlast `deadline`.
fn backoff_delay(
    error: &anyhow::Error,
    backoff: &mut Duration,
    now: Instant,
    deadline: Instant,
) -> Option<Duration> {
    let requested = api_error_of(error)
        .and_then(|e| e.retry_after_seconds)
        .filter(|&secs| secs > 0)
        .map(Duration::from_secs);
    let delay = requested.unwrap_or(*backoff);
    if requested.is_none() {
        *backoff = (*backoff * 2).min(MAX_BACKOFF);
    }
    match now.checked_add(delay) {
        Some(at) if at < deadline => Some(delay),
        _ => None,
    }
}

/// Sleep `delay` in short slices; `false` as soon as `interrupted` holds.
pub fn sleep_unless(delay: Duration, interrupted: &dyn Fn() -> bool) -> bool {
    let until = Instant::now() + delay;
    loop {
        if interrupted() {
            return false;
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        std::thread::sleep(left.min(Duration::from_millis(50)));
    }
}

/// Retry `attempt` while it fails transiently (see [`retry_delay`]) until
/// `deadline`; a wait that would outlast the deadline returns the error.
/// Keyed submissions and read polls may replay a proxy 502.
pub fn retry_transient<T>(
    deadline: Instant,
    retry_bad_gateway: bool,
    mut attempt: impl FnMut() -> Result<T>,
) -> Result<T> {
    let mut backoff = INITIAL_BACKOFF;
    loop {
        match attempt() {
            Ok(value) => return Ok(value),
            Err(error) => {
                if !retry_bad_gateway && api_error_of(&error).is_some_and(|api| api.status == 502) {
                    return Err(error);
                }
                let Some(delay) = retry_delay(&error, &mut backoff, Instant::now(), deadline)
                else {
                    return Err(error);
                };
                tracing::debug!(?delay, "retrying a transient /v1 answer");
                std::thread::sleep(delay);
            }
        }
    }
}

/// Whether name resolution failed (no answer, a resolver timeout, or the
/// resolver's own error such as `EAI_AGAIN`, "Try again").
pub fn is_name_resolution_failure(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| match cause.downcast_ref::<ureq::Error>() {
            Some(ureq::Error::HostNotFound | ureq::Error::Timeout(ureq::Timeout::Resolve)) => true,
            // std reports every `getaddrinfo` failure with this text.
            Some(ureq::Error::Io(io)) => io
                .to_string()
                .starts_with("failed to lookup address information"),
            _ => false,
        })
}

/// [`retry_transient`] for reads that follow something the server already
/// accepted (an operation, a sandbox): the server's name resolved moments
/// ago, so a failed lookup is a resolver blip and is retried as well. A
/// first request never retries one, so a mistyped server fails at once.
pub fn retry_poll<T>(deadline: Instant, mut attempt: impl FnMut() -> Result<T>) -> Result<T> {
    let mut backoff = INITIAL_BACKOFF;
    loop {
        let error = match attempt() {
            Ok(value) => return Ok(value),
            Err(error) => error,
        };
        let delay = (is_transient(&error) || is_name_resolution_failure(&error))
            .then(|| backoff_delay(&error, &mut backoff, Instant::now(), deadline))
            .flatten();
        let Some(delay) = delay else {
            return Err(error);
        };
        tracing::debug!(?delay, "retrying a poll of an accepted /v1 request");
        std::thread::sleep(delay);
    }
}

/// Retry `attempt` only on HTTP 429 until `deadline`, honoring `Retry-After`
/// (bounded by `deadline`), passing the remaining retry budget to each
/// attempt, and leaving non-429 errors untouched.
pub fn retry_rate_limited<T>(
    deadline: Instant,
    mut attempt: impl FnMut(Duration) -> Result<T>,
) -> Result<T> {
    let mut backoff = INITIAL_BACKOFF;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let error = match attempt(left.max(Duration::from_millis(1))) {
            Ok(value) => return Ok(value),
            Err(error) => error,
        };
        if !api_error_of(&error).is_some_and(|e| e.status == 429) {
            return Err(error);
        }
        let Some(delay) = retry_delay(&error, &mut backoff, Instant::now(), deadline) else {
            return Err(error);
        };
        tracing::debug!(?delay, "retrying a rate-limited /v1 answer");
        std::thread::sleep(delay);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_data_stays_raw_and_all_display_fields_are_one_line() {
        let hostile = "value\u{202e}\x1b\nforged";
        let body = serde_json::json!({"error": {"code": hostile, "message": hostile}});
        let api = parse_error(400, &body.to_string(), None);
        assert_eq!(api.code, hostile);
        assert_eq!(api.message, hostile);
        let operation = OperationError {
            operation_id: hostile.into(),
            outcome: hostile.into(),
            state: hostile.into(),
            error_code: Some(hostile.into()),
            reason: None,
            readiness_reason: None,
            readiness_check: None,
            guest_tooling_hint: false,
        };
        assert_eq!(operation.code(), hostile);
        // Display is raw data (the JSON `message`); the one-line writer
        // makes it one escaped line.
        for text in [api.to_string(), operation.to_string()] {
            assert!(text.contains(hostile));
            let line = crate::output::one_line(&text);
            assert_eq!(line.matches('\n').count(), 1, "{line:?}");
            assert!(
                !line
                    .trim_end()
                    .chars()
                    .any(crate::output::is_terminal_unsafe)
            );
            assert!(line.contains("\\u202e"));
            assert!(line.contains("\\u001b"));
            assert!(line.contains("\\u000a"));
        }
        for (error_code, outcome) in [(None, hostile), (Some(hostile.into()), "unknown")] {
            let error = OperationError {
                error_code,
                outcome: outcome.into(),
                ..operation.clone()
            };
            let line = crate::output::one_line(&error.to_string());
            assert!(
                !line
                    .trim_end()
                    .chars()
                    .any(crate::output::is_terminal_unsafe)
            );
            assert!(line.contains("\\u202e"));
        }
        let data = serde_json::json!({"code": api.code, "message": api.message});
        let decoded: Value =
            serde_json::from_str(&crate::output::json_line(&data).unwrap()).unwrap();
        assert_eq!(decoded["code"], hostile);
        assert_eq!(decoded["message"], hostile);
        let long = format!("{}tail", "x".repeat(512));
        let body = serde_json::json!({"error": {"code": long, "message": long}});
        let api = parse_error(400, &body.to_string(), None);
        assert_eq!(api.message, "x".repeat(512));
        assert_eq!(api.code, "x".repeat(512));
    }

    #[test]
    fn a_host_capability_failure_names_the_update() {
        let error = OperationError {
            operation_id: "op-1".into(),
            outcome: "failed".into(),
            state: "FAILED".into(),
            error_code: Some("host_capability_missing".into()),
            reason: None,
            readiness_reason: None,
            readiness_check: None,
            guest_tooling_hint: false,
        };
        let text = error.to_string();
        assert!(text.starts_with("operation `op-1` failed: `host_capability_missing`"));
        assert!(text.contains("wssp host update"));
    }

    /// A hostile server message or operation outcome reaches the `error:`
    /// line escaped and on one line, and the `--json` error line stays valid
    /// JSON whose `data` keeps the server's raw values.
    #[test]
    fn hostile_server_text_in_a_failure_line_is_escaped_and_json_stays_data() {
        let body = serde_json::json!({"error": {
            "code": "sandbox.not_found",
            "message": "sandbox \u{202E}exe.sh\u{202C} gone\x1b]0;pwned\x07\nerror: forged",
            "data": {"name": "\u{2066}prod\u{2069}\x1b[2J"}
        }})
        .to_string();
        let api = parse_error(404, &body, None);
        let operation = OperationError {
            operation_id: "op-1".into(),
            outcome: "failed\u{202E}\nerror: forged".into(),
            state: "FAILED\x1b[31m".into(),
            error_code: None,
            reason: None,
            readiness_reason: None,
            readiness_check: None,
            guest_tooling_hint: false,
        };
        let api_data = api.data.clone();
        let operation_data = serde_json::json!({ "state": operation.state.clone() });
        for (error, code, data) in [
            (anyhow::Error::new(api), "sandbox.not_found", api_data),
            (
                anyhow::Error::new(operation),
                "operation.failed",
                Some(operation_data),
            ),
        ] {
            // `failure_lines`' two shapes (built here directly: its switch
            // is process-global and other tests flip it).
            let message = crate::exit::message_for(&error);
            let human = crate::output::one_line(&format!("error: {message}"));
            assert_eq!(human.matches('\n').count(), 1, "{human:?}");
            assert!(
                human
                    .chars()
                    .all(|c| c == '\n' || !crate::output::is_terminal_unsafe(c)),
                "{human:?}"
            );
            assert!(human.contains("\\u202e"), "{human:?}");
            let json = crate::output::json_error_line(code, None, &message, data.as_ref()).unwrap();
            // As `diagnostic` prints it: unchanged (the encoder escaped it).
            let printed = crate::output::one_line(&json);
            assert_eq!(printed, format!("{json}\n"));
            let decoded: serde_json::Value = serde_json::from_str(&printed).unwrap();
            assert_eq!(decoded["error"]["data"], data.unwrap(), "{printed}");
            // The message is the raw text, not escape text.
            assert_eq!(decoded["error"]["message"], message.as_str());
            assert!(message.contains('\u{202E}'), "{message:?}");
        }
    }

    #[test]
    fn a_bodyless_refusal_takes_its_code_and_reason_from_the_headers() {
        let error = parse_refusal(
            400,
            "",
            None,
            Some("UNSUPPORTED_CAPABILITY"),
            Some("connect_host_outdated"),
        );
        assert_eq!(error.code, "UNSUPPORTED_CAPABILITY");
        assert_eq!(error.message, "the server answered HTTP 400");
        assert_eq!(
            error.data,
            Some(serde_json::json!({"reason": "connect_host_outdated"}))
        );
        assert_eq!(error.exit_code(), ExitCode::Usage);
        // An envelope, when one came, wins over the headers.
        let body = r#"{"error":{"code":"sandbox.host_unavailable","message":"m"}}"#;
        let error = parse_refusal(409, body, None, Some("sandbox.state_conflict"), None);
        assert_eq!(error.code, "sandbox.host_unavailable");
        // Header values that are no catalog token are ignored.
        for bad in ["", "a b", "x\u{1b}[31m", &"a".repeat(65)] {
            let error = parse_refusal(409, "", None, Some(bad), Some(bad));
            assert_eq!(
                (error.code.as_str(), &error.data),
                ("CONFLICT", &None),
                "{bad:?}"
            );
        }
        let error = parse_refusal(409, "", None, Some("sandbox.state_conflict"), Some("a b"));
        assert_eq!(error.data, None);
    }

    #[test]
    fn maps_statuses_and_codes_to_exit_codes() {
        assert_eq!(exit_code_for(401, "UNAUTHORIZED"), ExitCode::NotLoggedIn);
        assert_eq!(exit_code_for(403, "FORBIDDEN"), ExitCode::Forbidden);
        for code in [
            "sandbox.key_limit_reached",
            "sandbox.capacity_queue_full",
            "sandbox.share_quota",
            "sandbox.tunnel_quota",
            "host_queue.limit",
            "credential.limit_reached",
        ] {
            assert_eq!(exit_code_for(409, code), ExitCode::LimitReached, "{code}");
        }
        // A full queue or store answers 429: retry later, not a fixed limit.
        assert_eq!(exit_code_for(429, "TRANSFER_QUOTA"), ExitCode::Retryable);
        assert_eq!(
            exit_code_for(409, "sandbox.state_conflict"),
            ExitCode::Conflict
        );
        for status in [429, 503, 504] {
            assert_eq!(exit_code_for(status, "X"), ExitCode::Retryable);
        }
        assert_eq!(exit_code_for(404, "sandbox.not_found"), ExitCode::NotFound);
        for status in [400, 413, 415] {
            assert_eq!(exit_code_for(status, "X"), ExitCode::Usage);
        }
        assert_eq!(
            exit_code_for(400, "sandbox.tunnel_ports_limit"),
            ExitCode::Usage
        );
        assert_eq!(exit_code_for(500, "X"), ExitCode::Failure);
    }

    #[test]
    fn parses_the_error_envelope_and_survives_other_bodies() {
        let body = serde_json::json!({"error":{"code":"sandbox.key_limit_reached","message":"This key's live sandbox limit is reached.","requestId":"00000000-0000-4000-8000-000000000000","data":{"maxLiveSandboxes":1,"liveSandboxes":1}}}).to_string();
        let error = parse_error(409, &body, None);
        assert_eq!(
            error.to_string(),
            "`sandbox.key_limit_reached`: This key's live sandbox limit is reached."
        );
        assert_eq!(
            error.data,
            Some(serde_json::json!({"maxLiveSandboxes":1,"liveSandboxes":1}))
        );
        let body = serde_json::json!({"error":{"code":"sandbox.pool_full","message":"m","requestId":"x","retryable":true,"retryAfterSeconds":5,"reason":"members"}}).to_string();
        let error = parse_error(409, &body, None);
        assert_eq!(error.retry_after_seconds, Some(5));
        assert_eq!(error.data.unwrap()["reason"], "members");
        let error = parse_error(503, "<html>bad gateway</html>", Some(3));
        assert_eq!(error.code, "SERVICE_UNAVAILABLE");
        assert_eq!(error.retry_after_seconds, Some(3));
        assert_eq!(error.exit_code(), ExitCode::Retryable);
    }

    #[test]
    fn validation_details_in_nested_data_use_the_shared_display() {
        let body = serde_json::json!({"error": {
            "code": "BAD_REQUEST",
            "data": {"issues": [
                {"path": ["envs", 1, "name"], "message": "invalid\u{1b} name"},
                {"path": [], "message": "choose exactly one target"},
                {"path": [false], "message": "malformed issue"}
            ]}
        }})
        .to_string();
        let error = parse_error(400, &body, None);
        assert_eq!(
            error.to_string(),
            "`BAD_REQUEST`: the server answered HTTP 400 `envs[1].name`: invalid\u{1b} name; choose exactly one target"
        );
        assert_eq!(error.exit_code(), ExitCode::Usage);
    }

    #[test]
    fn display_text_validation_names_the_field_and_code_point() {
        // The /v1 shape of the server's display-text rule
        // (`@wssp/config/display-text`): top-level `issues`, no `data`.
        let message = "Line breaks, control characters and text-direction controls are not allowed (found U+202E).";
        let body = serde_json::json!({"error": {
            "code": "BAD_REQUEST",
            "issues": [{"path": ["newTemplate", "label"], "message": message}]
        }})
        .to_string();
        let error = parse_error(400, &body, None);
        assert_eq!(
            error.to_string(),
            format!("`BAD_REQUEST`: the server answered HTTP 400 `newTemplate.label`: {message}")
        );
        assert_eq!(error.exit_code(), ExitCode::Usage);
    }

    #[test]
    fn authority_changed_preserves_replay_advice_and_uses_transient_retry() {
        let message = "This key's authority changed while the request ran; it may have completed. Retry with the same Idempotency-Key.";
        let body = serde_json::json!({"error": {
            "code": "key.authority_changed", "message": message,
            "retryAfterSeconds": 1
        }})
        .to_string();
        let error = parse_error(503, &body, Some(1));
        assert_eq!(error.code, "key.authority_changed");
        assert!(error.to_string().contains(message));
        assert_eq!(error.exit_code(), ExitCode::Retryable);
        let now = Instant::now();
        let mut backoff = INITIAL_BACKOFF;
        assert_eq!(
            retry_delay(
                &into_error(error),
                &mut backoff,
                now,
                now + Duration::from_secs(10)
            ),
            Some(Duration::from_secs(1))
        );
    }

    #[test]
    fn retries_only_transient_transport_failures() {
        use std::io::{Error as IoError, ErrorKind};
        let wrap = |error: ureq::Error| anyhow::Error::new(error).context("request failed");
        for transient in [
            ureq::Error::Timeout(ureq::Timeout::Global),
            ureq::Error::Timeout(ureq::Timeout::Connect),
            ureq::Error::ConnectionFailed,
            ureq::Error::Io(IoError::from(ErrorKind::ConnectionReset)),
            ureq::Error::Io(IoError::from(ErrorKind::ConnectionRefused)),
        ] {
            assert!(is_transient(&wrap(transient)));
        }
        for permanent in [
            ureq::Error::Timeout(ureq::Timeout::Resolve),
            ureq::Error::HostNotFound,
            ureq::Error::Tls("bad certificate"),
            ureq::Error::BadUri("x".into()),
            ureq::Error::RedirectFailed,
            ureq::Error::TooManyRedirects,
            ureq::Error::Io(IoError::new(ErrorKind::InvalidData, "corrupt tls record")),
        ] {
            assert!(!is_transient(&wrap(permanent)));
        }
        assert!(is_transient(&into_error(parse_error(503, "", None))));
        assert!(!is_transient(&into_error(parse_error(500, "", None))));
    }

    #[test]
    fn polls_of_accepted_requests_also_retry_a_resolver_blip() {
        use std::io::Error as IoError;
        let wrap = |error: ureq::Error| anyhow::Error::new(error).context("request failed");
        let blip = || {
            ureq::Error::Io(IoError::other(
                "failed to lookup address information: Try again",
            ))
        };
        for resolution in [
            blip(),
            ureq::Error::HostNotFound,
            ureq::Error::Timeout(ureq::Timeout::Resolve),
        ] {
            let error = wrap(resolution);
            assert!(is_name_resolution_failure(&error));
            assert!(!is_transient(&error), "a first request fails at once");
        }
        assert!(!is_name_resolution_failure(&wrap(ureq::Error::Tls(
            "bad certificate"
        ))));
        let mut attempts = 0;
        let value = retry_poll(Instant::now() + Duration::from_secs(30), || {
            attempts += 1;
            if attempts < 3 {
                Err(wrap(blip()))
            } else {
                Ok(attempts)
            }
        })
        .unwrap();
        assert_eq!(value, 3);
        let mut attempts = 0;
        let error = retry_poll(Instant::now() + Duration::from_secs(30), || {
            attempts += 1;
            Err::<(), _>(wrap(ureq::Error::Tls("bad certificate")))
        })
        .unwrap_err();
        assert_eq!(attempts, 1, "{error:#}");
        // The deadline still ends the retries.
        let error = retry_poll(Instant::now(), || Err::<(), _>(wrap(blip()))).unwrap_err();
        assert!(is_name_resolution_failure(&error));
    }

    #[test]
    fn honors_server_requested_delays_exactly_and_caps_only_local_backoff() {
        let now = Instant::now();
        let far = now + Duration::from_secs(3600);
        let busy = |retry: Option<u64>| into_error(parse_error(503, "", retry));
        // A server-requested 90 s wait is not shortened to 30 s.
        let mut backoff = INITIAL_BACKOFF;
        assert_eq!(
            retry_delay(&busy(Some(90)), &mut backoff, now, far),
            Some(Duration::from_secs(90))
        );
        assert_eq!(
            backoff, INITIAL_BACKOFF,
            "a server delay leaves the backoff"
        );
        // A wait the deadline cannot fit returns the error instead.
        let soon = now + Duration::from_secs(60);
        assert_eq!(retry_delay(&busy(Some(90)), &mut backoff, now, soon), None);
        assert_eq!(
            retry_delay(&busy(Some(u64::MAX)), &mut backoff, now, far),
            None
        );
        // Local backoff doubles up to its cap.
        let delays: Vec<u64> = (0..7)
            .map(|_| {
                retry_delay(&busy(None), &mut backoff, now, far)
                    .unwrap()
                    .as_secs()
            })
            .collect();
        assert_eq!(delays, [1, 2, 4, 8, 16, 16, 16]);
        // Not transient: never retried.
        let mut backoff = INITIAL_BACKOFF;
        assert_eq!(
            retry_delay(
                &into_error(parse_error(500, "", Some(1))),
                &mut backoff,
                now,
                far
            ),
            None
        );
        // Zero Retry-After does not spin with 0 s; it falls back to local backoff.
        let mut backoff = INITIAL_BACKOFF;
        let zero = into_error(parse_error(
            429,
            r#"{"error":{"code":"TOO_MANY_REQUESTS","message":"busy","retryAfterSeconds":0}}"#,
            Some(0),
        ));
        assert_eq!(
            retry_delay(&zero, &mut backoff, now, far),
            Some(INITIAL_BACKOFF)
        );
        // Conflicting body retryAfterSeconds and Retry-After header take the stricter floor.
        let body =
            r#"{"error":{"code":"TOO_MANY_REQUESTS","message":"busy","retryAfterSeconds":1}}"#;
        assert_eq!(
            parse_error(429, body, Some(60)).retry_after_seconds,
            Some(60)
        );
        let body =
            r#"{"error":{"code":"TOO_MANY_REQUESTS","message":"busy","retryAfterSeconds":60}}"#;
        assert_eq!(
            parse_error(429, body, Some(1)).retry_after_seconds,
            Some(60)
        );
    }

    #[test]
    fn retry_rate_limited_retries_only_429_and_survives_non_envelope_bodies() {
        let mut attempts = 0usize;
        let mut observed_left = Vec::new();
        let out = retry_rate_limited(Instant::now() + Duration::from_secs(10), |left| {
            attempts += 1;
            observed_left.push(left);
            if attempts == 1 {
                Err(into_error(parse_error(
                    429,
                    r#"{"error":"Too many attempts. Please wait a moment and try again."}"#,
                    None,
                )))
            } else {
                Ok("ok")
            }
        })
        .unwrap();
        assert_eq!(out, "ok");
        assert_eq!(attempts, 2);
        assert!(observed_left[1] < observed_left[0]);

        // Non-429 transient errors (503) are not retried by retry_rate_limited.
        let mut attempts = 0usize;
        let err = retry_rate_limited(
            Instant::now() + Duration::from_secs(10),
            |_| -> Result<()> {
                attempts += 1;
                Err(into_error(parse_error(503, "unavailable", Some(1))))
            },
        )
        .unwrap_err();
        assert_eq!(attempts, 1);
        assert_eq!(api_error_of(&err).unwrap().status, 503);
    }

    #[test]
    fn download_skips_stalled_429_body_and_retries_using_retry_after() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let payload = b"captured archive bytes";
        let sha = hex(ring::digest::digest(&ring::digest::SHA256, payload).as_ref());
        let server_sha = sha.clone();
        let done = Arc::new(AtomicBool::new(false));
        let done_flag = done.clone();
        let server = std::thread::spawn(move || {
            let mut stalled_stream = None;
            for attempt in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0_u8; 1024];
                let _ = stream.read(&mut buf);
                if attempt == 0 {
                    // Send 429 headers with a declared body that never arrives.
                    let _ = stream.write_all(
                        b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 100\r\n\r\n",
                    );
                    stalled_stream = Some(stream);
                } else {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nETag: \"{server_sha}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(payload);
                }
            }
            while !done_flag.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
            drop(stalled_stream);
        });
        let credential = crate::user_state::UserCredential {
            origin: format!("http://{addr}"),
            secret: format!("wssp_sdk_{}", "A".repeat(43)),
            source: crate::user_state::CredentialSource::File,
            login: None,
            ca_file: None,
        };
        let client = Client::new(&credential).unwrap();
        let mut out = Vec::new();
        let started = Instant::now();
        let downloaded = client
            .download("/v1/operations/op-1/content", &mut out)
            .unwrap();
        let elapsed = started.elapsed();
        done.store(true, Ordering::SeqCst);
        server.join().unwrap();
        assert_eq!(out, payload);
        assert_eq!(downloaded.bytes, payload.len() as u64);
        assert_eq!(downloaded.sha256, sha);
        assert!(elapsed >= Duration::from_secs(1), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
    }

    #[test]
    fn decodes_base64() {
        assert_eq!(decode_base64("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(decode_base64("aGk=").unwrap(), b"hi");
        assert_eq!(decode_base64("").unwrap(), b"");
        assert!(decode_base64("a=b").is_err());
        assert!(decode_base64("a*").is_err());
    }

    #[test]
    fn idempotency_keys_are_fresh_uuids() {
        let a = idempotency_key().unwrap();
        let b = idempotency_key().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), 36);
        assert_eq!(&a[14..15], "4");
    }
}
