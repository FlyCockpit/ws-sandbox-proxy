//! User side of the CLI (`wssp login|logout|whoami|sandbox|template`) against a
//! loopback stub of the control plane. Real binary, closed stdin.
#![cfg(unix)]

use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

#[path = "../test-support/certificates.rs"]
#[allow(dead_code)] // Only the CA PEM is used here.
mod certificates;

#[path = "../../../crates/sandbox-runtime/tests/support/managed_child.rs"]
mod managed_child;
use managed_child::ManagedChild;

const ISSUE: &str = "/api/auth/device/code";
const EXCHANGE: &str = "/rpc/userLogins/exchangeDeviceCode";

fn sdk_key(fill: char) -> String {
    format!("wssp_sdk_{}", fill.to_string().repeat(43))
}

#[derive(Clone, Debug)]
struct Request {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }
    fn is(&self, method: &str, path: &str) -> bool {
        self.method == method && self.target.split('?').next() == Some(path)
    }
}

struct Reply {
    status: u16,
    body: String,
    headers: Vec<(String, String)>,
}

fn reply(status: u16, body: Value) -> Reply {
    Reply {
        status,
        body: body.to_string(),
        headers: Vec::new(),
    }
}

fn api_error(status: u16, code: &str, message: &str, data: Option<Value>) -> Reply {
    let mut error = json!({"code": code, "message": message, "requestId": "00000000-0000-4000-8000-000000000000"});
    if let Some(data) = data {
        error["data"] = data;
    }
    reply(status, json!({ "error": error }))
}

struct Server {
    url: String,
    requests: Arc<Mutex<Vec<Request>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Server {
    fn new(handler: impl Fn(usize, &Request) -> Reply + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let capture = requests.clone();
        let done = stop.clone();
        let handle = thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                let (mut stream, _) = match listener.accept() {
                    Ok(value) => value,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("accept: {e}"),
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let Some(request) = read_request(&mut stream) else {
                    continue;
                };
                let index = {
                    let mut guard = capture.lock().unwrap();
                    guard.push(request.clone());
                    guard.len() - 1
                };
                let response = handler(index, &request);
                if response.status == 0 {
                    // Drop the connection before sending HTTP response headers.
                    continue;
                }
                let extra: String = response
                    .headers
                    .iter()
                    .map(|(k, v)| format!("{k}: {v}\r\n"))
                    .collect();
                let length = if response
                    .headers
                    .iter()
                    .any(|(name, _)| name == "Content-Length")
                {
                    String::new()
                } else {
                    format!("Content-Length: {}\r\n", response.body.len())
                };
                let header = format!(
                    "HTTP/1.1 {} Fixture\r\nContent-Type: application/json\r\n{length}{extra}Connection: close\r\n\r\n",
                    response.status,
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(response.body.as_bytes());
            }
        });
        Self {
            url,
            requests,
            stop,
            handle: Some(handle),
        }
    }

    fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let joined = self.handle.take().unwrap().join();
        if !thread::panicking() {
            joined.unwrap();
        }
    }
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut bytes = Vec::new();
    let end = loop {
        let mut buffer = [0; 4096];
        let n = stream.read(&mut buffer).unwrap_or(0);
        if n == 0 {
            return None;
        }
        bytes.extend_from_slice(&buffer[..n]);
        if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break end;
        }
    };
    let head = String::from_utf8_lossy(&bytes[..end]).into_owned();
    let mut lines = head.lines();
    let mut start = lines.next()?.split_whitespace();
    let method = start.next()?.to_owned();
    let target = start.next()?.to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_owned(), v.trim().to_owned()))
        })
        .collect();
    let length = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, v)| v.parse::<usize>().unwrap());
    while bytes.len() < end + 4 + length {
        let mut buffer = [0; 4096];
        let n = stream.read(&mut buffer).unwrap_or(0);
        if n == 0 {
            break;
        }
        bytes.extend_from_slice(&buffer[..n]);
    }
    Some(Request {
        method,
        target,
        headers,
        body: String::from_utf8_lossy(&bytes[end + 4..]).into_owned(),
    })
}

fn command(root: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wssp"));
    cmd.args(args)
        .env("WSSP_CONFIG_DIR", root.join("config"))
        .env("WSSP_DATA_DIR", root.join("data"))
        .env("WSSP_TEST_GUARD_ROOT", root.join("guard-root"))
        .env("WSSP_TEST_RECORD_SLEEP", root.join("sleeps"))
        .env_remove("WSSP_USER_DIR")
        .env_remove("WSSP_API_KEY")
        .env_remove("WSSP_SERVER")
        .env_remove("WSSP_CA_FILE")
        .env_remove("WSSP_LOG")
        .env_remove("RUST_LOG")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for proxy in [
        "ALL_PROXY",
        "all_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "NO_PROXY",
        "no_proxy",
    ] {
        cmd.env_remove(proxy);
    }
    cmd
}

fn run(cmd: Command) -> Output {
    run_with(cmd, false)
}

/// Run to the end; with `close_stdout` the reader of stdout is gone before
/// the CLI writes (`wssp … | head` after `head` exited).
fn run_with(mut cmd: Command, close_stdout: bool) -> Output {
    let mut child: ManagedChild = ManagedChild::spawn(&mut cmd).unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let stdout = (!close_stdout).then_some(stdout);
    let stdout = thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut stdout) = stdout {
            stdout.read_to_end(&mut bytes).unwrap();
        }
        bytes
    });
    let stderr = thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr.read_to_end(&mut bytes).unwrap();
        bytes
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut expired = false;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().unwrap();
            expired = true;
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let output = Output {
        status: child.wait().unwrap(),
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
    };
    assert!(
        !expired,
        "CLI exceeded test deadline: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn wssp(root: &Path, args: &[&str]) -> Output {
    run(command(root, args))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn issued(expiry: u64, interval: u64) -> Value {
    json!({"device_code":"user-code-1","user_code":"USER-CODE","verification_uri":"https://web.example.test/en-US/device","verification_uri_complete":"https://web.example.test/en-US/device?user_code=USER-CODE","expires_in":expiry,"interval":interval})
}

fn minted(secret: &str) -> Value {
    json!({"json":{"keyId":"key-1","secret":secret,"name":"laptop","userId":"user-1","email":"person@example.test","scopes":["sandboxes:read","sandboxes:create"],"poolMode":"SELECTED","poolIds":["pool-1"],"ownSandboxesOnly":true,"expiresAt":"2026-12-18T00:00:00.000Z","maxLiveSandboxes":3}})
}

fn flow_error(status: u16, code: &str, tag: &str) -> Reply {
    reply(
        status,
        json!({"json":{"code":code,"message":"fixture","data":{"deviceFlowError":tag}}}),
    )
}

/// Write a saved login for `server` directly (the file `wssp login` writes).
fn save_login(root: &Path, server: &str, secret: &str) {
    let dir = root.join("data/user");
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    write_login(&dir, server, secret, "key-1");
}

fn write_login(dir: &Path, server: &str, secret: &str, key_id: &str) {
    let origin = format!("{server}/");
    let login = json!({"origin":origin,"keyId":key_id,"name":"laptop","secret":secret,"scopes":["sandboxes:read"],"poolMode":"ALL_USABLE","poolIds":[],"ownSandboxesOnly":false,"expiresAt":null,"maxLiveSandboxes":null,"userEmail":"person@example.test","createdAt":"2026-11-18T00:00:00Z"});
    let staged = dir.join("login.json.fixture");
    fs::write(&staged, login.to_string()).unwrap();
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(&staged, dir.join("login.json")).unwrap();
}

fn login_file(root: &Path) -> std::path::PathBuf {
    root.join("data/user/login.json")
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn sleeps(root: &Path) -> Vec<u64> {
    fs::read_to_string(root.join("sleeps"))
        .unwrap_or_default()
        .lines()
        .map(|l| l.parse().unwrap())
        .collect()
}

fn assert_no_secret(out: &Output, secret: &str) {
    for bytes in [&out.stdout, &out.stderr] {
        assert!(!text(bytes).contains(secret), "credential leaked");
    }
}

#[test]
fn login_pending_then_success_saves_a_private_login_beside_an_untouched_host_enrollment() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    // An enrolled host in the same config and data directories.
    fs::create_dir_all(root.join("data")).unwrap();
    fs::create_dir_all(root.join("config")).unwrap();
    let device = root.join("data/device-auth.json");
    fs::write(&device, b"{\"fixture\":\"host credential\"}").unwrap();
    let config = root.join("config/config.toml");
    fs::write(&config, "server_url = \"https://other.example.test\"\n").unwrap();
    let secret = sdk_key('C');
    let minted_secret = secret.clone();
    let server = Server::new(move |i, request| match i {
        0 => {
            assert!(request.is("POST", ISSUE), "{request:?}");
            let body = request.json();
            assert_eq!(body["client_id"], "wssp");
            assert_eq!(body["scope"], "user-login");
            reply(200, issued(600, 2))
        }
        1 => {
            assert!(request.is("POST", EXCHANGE), "{request:?}");
            assert_eq!(request.json(), json!({"json":{"deviceCode":"user-code-1"}}));
            flow_error(400, "BAD_REQUEST", "authorization_pending")
        }
        2 => reply(200, minted(&minted_secret)),
        3 => {
            // One lookup with the key just minted, for the pool slugs.
            assert!(request.is("GET", "/v1/key"), "{request:?}");
            assert_eq!(
                request.header("authorization"),
                Some(format!("Bearer {minted_secret}").as_str())
            );
            reply(200, selected_key_info())
        }
        _ => panic!("unexpected request {request:?}"),
    });
    let out = wssp(root, &["login", "--server", &server.url]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    for expected in [
        "user code: USER-CODE",
        "https://web.example.test/en-US/device?user_code=USER-CODE",
        "user: person@example.test",
        "login: laptop (key-1)",
        "access: write",
        "pools: team-pool",
        "sandboxes: only those this login creates",
        "live sandbox limit: 3",
        "expires: 2026-12-18T00:00:00.000Z",
    ] {
        assert!(stdout.contains(expected), "{expected}: {stdout}");
    }
    assert!(
        text(&out.stderr).contains("this machine is an enrolled wssp host"),
        "{}",
        text(&out.stderr)
    );
    assert_no_secret(&out, &secret);
    assert_eq!(sleeps(root), [2, 2]);
    let saved: Value = serde_json::from_slice(&fs::read(login_file(root)).unwrap()).unwrap();
    assert_eq!(saved["secret"], secret);
    assert_eq!(saved["origin"], format!("{}/", server.url));
    assert_eq!(saved["userEmail"], "person@example.test");
    assert_eq!(saved["maxLiveSandboxes"], 3);
    assert_eq!(mode(&login_file(root)), 0o600);
    assert_eq!(mode(&root.join("data/user")), 0o700);
    // The host enrollment is untouched.
    assert_eq!(
        fs::read(&device).unwrap(),
        b"{\"fixture\":\"host credential\"}"
    );
    assert_eq!(
        fs::read_to_string(&config).unwrap(),
        "server_url = \"https://other.example.test\"\n"
    );
    assert!(!root.join("data/auth-intent.json").exists());
}

#[test]
fn login_json_reports_start_and_grant_and_slow_down_adds_five_seconds() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let secret = sdk_key('D');
    let minted_secret = secret.clone();
    let server = Server::new(move |i, _| match i {
        0 => reply(200, issued(600, 1)),
        1 => flow_error(400, "BAD_REQUEST", "slow_down"),
        _ => reply(200, minted(&minted_secret)),
    });
    let out = wssp(root, &["login", "--server", &server.url, "--json"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let lines: Vec<Value> = text(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["userCode"], "USER-CODE");
    assert_eq!(lines[1]["keyId"], "key-1");
    assert_eq!(lines[1]["access"], "write");
    assert!(lines[1].get("secret").is_none());
    assert_eq!(sleeps(root), [1, 6]);
    assert!(!text(&out.stderr).contains("enrolled wssp host"));
    // JSON mode makes no key lookup: start, slow_down, grant.
    assert_eq!(server.requests().len(), 3);
}

#[test]
fn login_shows_saved_pool_ids_when_the_key_lookup_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let secret = sdk_key('L');
    let minted_secret = secret.clone();
    let server = Server::new(move |i, request| match i {
        0 => reply(200, issued(600, 1)),
        1 => reply(200, minted(&minted_secret)),
        2 => {
            assert!(request.is("GET", "/v1/key"), "{request:?}");
            api_error(500, "internal", "fixture", None)
        }
        _ => panic!("unexpected request {request:?}"),
    });
    let out = wssp(root, &["login", "--server", &server.url]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("logged in"), "{stdout}");
    assert!(stdout.contains("pools: pool-1"), "{stdout}");
    assert_no_secret(&out, &secret);
    // A single attempt: no retry of the lookup.
    assert_eq!(server.requests().len(), 3);
    assert!(login_file(root).exists());
}

#[test]
fn login_denied_expired_and_wrong_prefix_save_nothing() {
    for (case, last) in [
        ("denied", flow_error(403, "FORBIDDEN", "access_denied")),
        ("expired", flow_error(400, "BAD_REQUEST", "expired_token")),
        (
            "device secret",
            reply(200, minted(&format!("wssp_device_{}", "E".repeat(43)))),
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let last = Mutex::new(Some(last));
        let server = Server::new(move |i, _| match i {
            0 => reply(200, issued(600, 1)),
            _ => last.lock().unwrap().take().unwrap(),
        });
        let out = wssp(root, &["login", "--server", &server.url]);
        assert_eq!(out.status.code(), Some(1), "{case}: {}", text(&out.stderr));
        let stderr = text(&out.stderr);
        match case {
            "denied" => assert!(stderr.contains("device authorization denied"), "{stderr}"),
            "expired" => assert!(stderr.contains("device authorization expired"), "{stderr}"),
            _ => assert!(stderr.contains("not a `wssp_sdk_` key"), "{stderr}"),
        }
        assert!(!login_file(root).exists(), "{case}");
    }
}

#[test]
fn login_without_server_is_a_usage_error_before_any_request() {
    let tmp = tempfile::tempdir().unwrap();
    let out = wssp(tmp.path(), &["login"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("--server"));
}

#[test]
fn logout_revokes_then_removes_and_local_skips_the_server() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let secret = sdk_key('F');
    let server = Server::new(|_, request| {
        assert!(request.is("DELETE", "/v1/key"), "{request:?}");
        reply(200, json!({"id":"key-1","revoked":true}))
    });
    save_login(root, &server.url, &secret);
    // Without a terminal, `--yes` is required: nothing is revoked or removed,
    // and the refusal names the login, its server and where it is saved.
    let out = wssp(root, &["logout"]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    let refusal = text(&out.stderr);
    assert!(
        refusal.contains(&format!(
            "`wssp logout` would revoke login `laptop` (key `key-1`) on {}/ (saved in `",
            server.url
        )) && refusal.contains("pass `--yes` to confirm"),
        "{refusal}"
    );
    assert!(server.requests().is_empty());
    assert!(login_file(root).exists());
    let out = wssp(root, &["logout", "--json"]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    let line: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(line["error"]["code"], "usage");
    assert!(
        line["error"]["message"]
            .as_str()
            .unwrap()
            .ends_with("`--json` never asks, so pass `--yes` to confirm"),
        "{line}"
    );
    assert!(server.requests().is_empty());
    let out = wssp(root, &["logout", "--yes", "--json"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        requests[0].header("authorization"),
        Some(format!("Bearer {secret}").as_str())
    );
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["serverRevocation"], "revoked");
    assert!(!login_file(root).exists());
    // Logged out: a no-op that says so, with or without `--yes`; no request.
    for args in [vec!["logout"], vec!["logout", "--yes"]] {
        let out = wssp(root, &args);
        assert!(out.status.success(), "{}", text(&out.stderr));
        assert!(
            text(&out.stdout).starts_with("not logged in (no saved login in `")
                && text(&out.stdout).contains("nothing to do"),
            "{}",
            text(&out.stdout)
        );
    }
    let out = wssp(root, &["logout", "--json"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap(),
        json!({"keyId":null,"server":null,"serverRevocation":"not_logged_in","removed":false})
    );
    // --local: no request at all; the text names what it removes.
    save_login(root, &server.url, &secret);
    let out = wssp(root, &["logout", "--local"]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert!(login_file(root).exists());
    let out = wssp(root, &["logout", "--local", "-y"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).starts_with("logout: remove the saved login `laptop` (key `key-1`) on "),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(server.requests().len(), 1);
    assert!(!login_file(root).exists());
}

#[test]
fn logout_treats_401_as_already_revoked_but_keeps_the_login_on_other_failures() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let server = Server::new(|i, _| match i {
        0 => api_error(503, "SERVICE_UNAVAILABLE", "busy", None),
        _ => api_error(
            401,
            "UNAUTHORIZED",
            "A valid SDK bearer key is required.",
            None,
        ),
    });
    save_login(root, &server.url, &sdk_key('G'));
    let out = wssp(root, &["logout", "--yes"]);
    assert_eq!(out.status.code(), Some(11), "{}", text(&out.stderr));
    assert!(login_file(root).exists());
    let out = wssp(root, &["logout", "--yes"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("no longer accepted"));
    assert!(!login_file(root).exists());
}

fn selected_key_info() -> Value {
    json!({"id":"key-1","name":"laptop","origin":"cliLogin","scopes":["sandboxes:read","sandboxes:create"],"resourceMode":"allOwned","poolMode":"selected","pools":[{"id":"pool-1","slug":"team-pool","label":"Team pool"}],"ownSandboxesOnly":true,"expiresAt":"2026-12-18T00:00:00.000Z","maxLiveSandboxes":3,"liveSandboxes":0})
}

fn key_info() -> Value {
    json!({"id":"key-1","name":"laptop","origin":"cliLogin","scopes":["sandboxes:read"],"resourceMode":"allOwned","poolMode":"allUsable","pools":[],"ownSandboxesOnly":false,"expiresAt":"2026-12-18T00:00:00.000Z","maxLiveSandboxes":2,"liveSandboxes":1})
}

#[test]
fn whoami_reads_the_key_and_offline_makes_no_request() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let server = Server::new(|_, request| {
        assert!(request.is("GET", "/v1/key"), "{request:?}");
        reply(200, key_info())
    });
    let secret = sdk_key('H');
    save_login(root, &server.url, &secret);
    let out = wssp(root, &["whoami"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("live sandboxes: 1 (limit 2)"), "{stdout}");
    assert!(
        stdout.contains("key expires: 2026-12-18T00:00:00.000Z"),
        "{stdout}"
    );
    let out = wssp(root, &["whoami", "--offline", "--json"]);
    assert!(out.status.success());
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["source"], "file");
    assert_eq!(body["login"]["keyId"], "key-1");
    assert!(body.get("key").is_none());
    assert_eq!(server.requests().len(), 1);
    assert_no_secret(&out, &secret);
}

/// The login directory: `WSSP_USER_DIR`, else `WSSP_DATA_DIR/user`, else
/// (Linux) `$XDG_DATA_HOME/wssp/user`. `XDG_CONFIG_HOME` never moves it, and
/// a login in another place is never moved or read.
#[cfg(target_os = "linux")]
#[test]
fn the_login_directory_follows_its_documented_order() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let xdg = root.join("xdg-data/wssp/user");
    let data = root.join("data/user");
    let given = root.join("given");
    for (dir, key) in [
        (&xdg, "key-xdg"),
        (&data, "key-data"),
        (&given, "key-given"),
    ] {
        fs::create_dir_all(dir).unwrap();
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        write_login(dir, "http://127.0.0.1:9", &sdk_key('X'), key);
    }
    let whoami = |user_dir: bool, data_dir: bool| {
        let mut cmd = command(root, &["whoami", "--offline", "--json"]);
        cmd.env("HOME", root.join("home"))
            .env("XDG_DATA_HOME", root.join("xdg-data"))
            .env("XDG_CONFIG_HOME", root.join("xdg-config"));
        if !data_dir {
            cmd.env_remove("WSSP_DATA_DIR")
                .env_remove("WSSP_CONFIG_DIR");
        }
        if user_dir {
            cmd.env("WSSP_USER_DIR", &given);
        }
        let out = run(cmd);
        assert!(out.status.success(), "{}", text(&out.stderr));
        let body: Value = serde_json::from_slice(&out.stdout).unwrap();
        body["login"]["keyId"].as_str().unwrap().to_owned()
    };
    assert_eq!(whoami(true, true), "key-given");
    assert_eq!(whoami(true, false), "key-given");
    assert_eq!(whoami(false, true), "key-data");
    assert_eq!(whoami(false, false), "key-xdg");
    assert!(!root.join("xdg-config/wssp/user").exists());
    assert!(!root.join("home/.local/share/wssp").exists());
}

#[test]
fn json_errors_keep_stderr_to_one_line_with_a_saved_ca_file() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let server = Server::new(|_, _| {
        api_error(
            401,
            "UNAUTHORIZED",
            "A valid SDK bearer key is required.",
            None,
        )
    });
    save_login(root, &server.url, &sdk_key('C'));
    let ca_dir = root.join("ca");
    fs::create_dir(&ca_dir).unwrap();
    fs::set_permissions(&ca_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let ca = ca_dir.join("ca.pem");
    fs::write(&ca, certificates::generate().ca_pem).unwrap();
    fs::set_permissions(&ca, fs::Permissions::from_mode(0o600)).unwrap();
    let mut login: Value = serde_json::from_slice(&fs::read(login_file(root)).unwrap()).unwrap();
    login["caFile"] = json!(ca);
    let staged = root.join("data/user/login.json.fixture");
    fs::write(&staged, login.to_string()).unwrap();
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(&staged, login_file(root)).unwrap();
    // The saved CA file is loaded (`-v` says so; user commands log only
    // errors by default) …
    let out = wssp(root, &["whoami"]);
    assert_eq!(out.status.code(), Some(7), "{}", text(&out.stderr));
    assert!(
        !text(&out.stderr).contains("loaded extra CA certificates"),
        "{}",
        text(&out.stderr)
    );
    let out = wssp(root, &["-v", "whoami"]);
    assert_eq!(out.status.code(), Some(7), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("loaded extra CA certificates"),
        "{}",
        text(&out.stderr)
    );
    // … but `--json` keeps stderr to the single error line.
    for args in [vec!["whoami", "--json"], vec!["sandbox", "list", "--json"]] {
        let out = wssp(root, &args);
        assert_eq!(out.status.code(), Some(7), "{}", text(&out.stderr));
        assert!(out.stdout.is_empty());
        let stderr = text(&out.stderr);
        assert_eq!(stderr.lines().count(), 1, "{stderr}");
        let line: Value = serde_json::from_str(stderr.trim()).unwrap();
        assert_eq!(line["error"]["code"], "UNAUTHORIZED");
    }
}

#[test]
fn env_credential_wins_over_the_saved_login_and_needs_both_variables() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let file_server = Server::new(|_, request| panic!("file login used: {request:?}"));
    save_login(root, &file_server.url, &sdk_key('I'));
    let env_secret = sdk_key('J');
    let env_server = Server::new(|_, _| reply(200, key_info()));
    let mut cmd = command(root, &["whoami", "--json"]);
    cmd.env("WSSP_API_KEY", &env_secret)
        .env("WSSP_SERVER", &env_server.url);
    let out = run(cmd);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["source"], "env");
    let requests = env_server.requests();
    assert_eq!(
        requests[0].header("authorization"),
        Some(format!("Bearer {env_secret}").as_str())
    );
    for (name, value) in [
        ("WSSP_API_KEY", env_secret.as_str()),
        ("WSSP_SERVER", "http://127.0.0.1:1"),
    ] {
        let mut cmd = command(root, &["sandbox", "list"]);
        cmd.env(name, value);
        let out = run(cmd);
        assert_eq!(out.status.code(), Some(2), "{name}");
        assert!(text(&out.stderr).contains("must be set together"));
    }
    let mut cmd = command(root, &["sandbox", "list"]);
    cmd.env("WSSP_API_KEY", "wssp_sdk_short")
        .env("WSSP_SERVER", &env_server.url);
    let out = run(cmd);
    assert_eq!(out.status.code(), Some(2));
    assert!(!text(&out.stderr).contains("wssp_sdk_short"));
}

#[test]
fn user_commands_without_a_login_exit_7_before_any_network_or_state() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    for args in [
        vec!["sandbox", "list"],
        vec!["sandbox", "get", "sbx-1"],
        vec!["sandbox", "exec", "sbx-1", "--", "true"],
        vec!["sandbox", "files", "read", "sbx-1", "/etc/hostname"],
        vec!["sandbox", "ports", "get", "sbx-1"],
        vec!["template", "list"],
        vec!["pool", "list"],
        vec!["pool", "get", "pool-1"],
        vec!["host", "list"],
        vec!["host", "get", "host-1"],
        vec!["template", "builds"],
        vec!["template", "builds", "get", "build-1"],
        vec!["whoami"],
    ] {
        let out = wssp(root, &args);
        assert_eq!(out.status.code(), Some(7), "{args:?}");
        assert!(
            text(&out.stderr).contains("not logged in; run `wssp login --server <url>`"),
            "{args:?}"
        );
        assert!(out.stdout.is_empty());
    }
    assert!(!root.join("data").exists());
    assert!(!root.join("config").exists());
}

/// One logged-in request answered by `answer`; returns the output.
fn against(answer: Reply, args: &[&str]) -> Output {
    let tmp = tempfile::tempdir().unwrap();
    let answer = Mutex::new(Some(answer));
    let server = Server::new(move |_, _| {
        answer
            .lock()
            .unwrap()
            .take()
            .unwrap_or_else(|| api_error(500, "INTERNAL_SERVER_ERROR", "repeat", None))
    });
    save_login(tmp.path(), &server.url, &sdk_key('K'));
    wssp(tmp.path(), args)
}

#[test]
fn api_errors_map_to_exit_codes_with_the_server_code_in_the_message() {
    for (answer, args, code, needle) in [
        (
            api_error(
                401,
                "UNAUTHORIZED",
                "A valid SDK bearer key is required.",
                None,
            ),
            vec!["sandbox", "get", "sbx-1"],
            7,
            "`UNAUTHORIZED`: A valid SDK bearer key is required.",
        ),
        (
            api_error(
                403,
                "FORBIDDEN",
                "This key cannot perform this action.",
                None,
            ),
            vec!["sandbox", "list"],
            8,
            "`FORBIDDEN`",
        ),
        (
            api_error(
                409,
                "sandbox.key_limit_reached",
                "This key's live sandbox limit is reached.",
                Some(json!({"maxLiveSandboxes":1,"liveSandboxes":1})),
            ),
            vec![
                "sandbox",
                "create",
                "--template",
                "ubuntu",
                "--pool",
                "pool-1",
            ],
            9,
            "`sandbox.key_limit_reached`: This key's live sandbox limit is reached.",
        ),
        (
            api_error(
                409,
                "sandbox.state_conflict",
                "Sandbox state conflicts with this action.",
                None,
            ),
            vec!["sandbox", "stop", "sbx-1"],
            10,
            "`sandbox.state_conflict`",
        ),
        (
            api_error(
                503,
                "SERVICE_UNAVAILABLE",
                "Service temporarily unavailable.",
                None,
            ),
            vec!["template", "list"],
            11,
            "`SERVICE_UNAVAILABLE`",
        ),
        (
            api_error(400, "BAD_REQUEST", "Invalid request.", None),
            vec!["sandbox", "list", "--state", "NOPE"],
            2,
            "`BAD_REQUEST`",
        ),
    ] {
        let out = against(answer, &args);
        assert_eq!(
            out.status.code(),
            Some(code),
            "{args:?}: {}",
            text(&out.stderr)
        );
        assert!(text(&out.stderr).contains(needle), "{}", text(&out.stderr));
        assert!(out.stdout.is_empty());
    }
}

#[test]
fn sandbox_get_keeps_the_typed_not_found_when_no_name_matches() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|i, request| {
        if i == 0 {
            assert!(request.is("GET", "/v1/sandboxes/absent-name"));
            api_error(404, "sandbox.not_found", "Sandbox not found.", None)
        } else {
            assert!(request.is("GET", "/v1/sandboxes"));
            reply(200, json!({"items": [], "nextCursor": null}))
        }
    });
    save_login(tmp.path(), &server.url, &sdk_key('K'));
    let out = wssp(tmp.path(), &["sandbox", "get", "absent-name", "--json"]);
    assert_eq!(out.status.code(), Some(3));
    let body: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(body["error"]["code"], "sandbox.not_found");
    assert!(out.stdout.is_empty());
    assert_eq!(server.requests().len(), 2);
}

#[test]
fn json_errors_are_one_line_on_stderr_with_stdout_empty() {
    let out = against(
        api_error(
            409,
            "sandbox.key_limit_reached",
            "This key's live sandbox limit is reached.",
            Some(json!({"maxLiveSandboxes":1,"liveSandboxes":1})),
        ),
        &[
            "sandbox",
            "create",
            "--template",
            "ubuntu",
            "--host",
            "host-1",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(9));
    assert!(out.stdout.is_empty());
    let stderr = text(&out.stderr);
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    let line: Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(line["error"]["code"], "sandbox.key_limit_reached");
    assert_eq!(line["error"]["status"], 409);
    assert_eq!(line["error"]["data"]["maxLiveSandboxes"], 1);
    assert!(
        line["error"]["message"]
            .as_str()
            .unwrap()
            .contains("This key's live sandbox limit is reached.")
    );
    // A local failure has a stable code and no status.
    let tmp = tempfile::tempdir().unwrap();
    let out = wssp(tmp.path(), &["sandbox", "list", "--json"]);
    assert_eq!(out.status.code(), Some(7));
    let line: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(line["error"]["code"], "not_logged_in");
    assert_eq!(line["error"]["status"], Value::Null);
}

fn b64(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(TABLE[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn output_page(chunks: &[(&str, &[u8])], exit_code: Option<i64>, complete: bool) -> Value {
    output_page_at(0, chunks, exit_code, complete)
}

/// A page whose first chunk starts at aggregate offset `start`.
fn output_page_at(
    start: usize,
    chunks: &[(&str, &[u8])],
    exit_code: Option<i64>,
    complete: bool,
) -> Value {
    let mut offset = start;
    let chunks: Vec<Value> = chunks
        .iter()
        .map(|(stream, bytes)| {
            let chunk = json!({"stream": stream, "offset": offset, "data": b64(bytes)});
            offset += bytes.len();
            chunk
        })
        .collect();
    json!({"operationId":"op-1","state": if complete { "SUCCEEDED" } else { "RUNNING" },"exitCode":exit_code,"attempt":1,"reset":false,"offset":start,"chunks":chunks,"gaps":[],"nextCursor":"c1","hasMore":false,"receivedBytes":offset,"totalBytes":offset,"retainedBytes":offset,"truncated":false,"complete":complete,"expiresAt":null})
}

fn exec_server(final_page: Value, operation: Option<Value>) -> (Server, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(move |_, request| {
        if request.is("POST", "/v1/sandboxes/sbx-1/commands") {
            assert!(request.header("idempotency-key").is_some());
            assert_eq!(request.json()["argv"], json!(["sh", "-c", "echo hello"]));
            return reply(
                202,
                json!({"operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"}),
            );
        }
        if request.is("GET", "/v1/operations/op-1/output") {
            if request.target.contains("cursor=c1") {
                return reply(200, final_page.clone());
            }
            assert!(request.target.contains("waitMs="), "{}", request.target);
            return reply(200, output_page(&[("stdout", b"hello\n")], None, false));
        }
        if request.is("GET", "/v1/operations/op-1") {
            return reply(200, operation.clone().unwrap());
        }
        panic!("unexpected request {request:?}");
    });
    save_login(tmp.path(), &server.url, &sdk_key('L'));
    (server, tmp)
}

#[test]
fn exec_streams_output_and_exits_with_the_guest_exit_code() {
    let last = output_page_at(6, &[("stderr", b"oops\n")], Some(3), true);
    let (server, tmp) = exec_server(last, None);
    let out = wssp(
        tmp.path(),
        &["sandbox", "exec", "sbx-1", "--", "sh", "-c", "echo hello"],
    );
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "hello\n");
    assert!(text(&out.stderr).contains("oops"));
    assert!(!text(&out.stderr).contains("error:"));
    let body = server.requests()[0].json();
    assert!(body.get("detached").is_none());
    assert!(body.get("timeoutMs").is_none());
}

#[test]
fn exec_json_collects_and_still_exits_with_the_guest_code() {
    let (_server, tmp) = exec_server(
        output_page_at(6, &[("stdout", b"bye\n")], Some(0), true),
        None,
    );
    let out = wssp(
        tmp.path(),
        &[
            "sandbox",
            "exec",
            "sbx-1",
            "--json",
            "--",
            "sh",
            "-c",
            "echo hello",
        ],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["operationId"], "op-1");
    assert_eq!(body["exitCode"], 0);
    assert_eq!(body["stdout"], "hello\nbye\n");
    assert_eq!(body["truncated"], false);
}

#[test]
fn exec_without_an_exit_code_or_with_a_refusal_exits_125() {
    let failed = json!({"id":"op-1","sandboxId":"sbx-1","kind":"RUN_COMMAND","state":"FAILED","outcome":"failed","generation":1,"leaseIntent":null,"failure":null,"errorCode":"command_timeout","createdAt":"2026-11-18T00:00:00.000Z","updatedAt":"2026-11-18T00:00:00.000Z","dispatchedAt":null,"completedAt":null});
    let mut last = output_page(&[], None, true);
    last["state"] = json!("FAILED");
    let (_server, tmp) = exec_server(last, Some(failed));
    let out = wssp(
        tmp.path(),
        &["sandbox", "exec", "sbx-1", "--", "sh", "-c", "echo hello"],
    );
    assert_eq!(out.status.code(), Some(125), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("`command_timeout`"),
        "{}",
        text(&out.stderr)
    );
    // A refused start is wssp-side too: 125, with the server's code.
    let out = against(
        api_error(
            403,
            "FORBIDDEN",
            "This key cannot perform this action.",
            None,
        ),
        &["sandbox", "exec", "sbx-1", "--json", "--", "true"],
    );
    assert_eq!(out.status.code(), Some(125));
    let line: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(line["error"]["code"], "FORBIDDEN");
    assert_eq!(line["error"]["status"], 403);
}

#[test]
fn exec_missing_python3_names_the_tool_without_claiming_unknown_outcome() {
    let failed = json!({"id":"op-1","sandboxId":"sbx-1","kind":"RUN_COMMAND","state":"FAILED","outcome":"failed","generation":1,"leaseIntent":null,"failure":{"resource":"command","effect":"none"},"errorCode":"guest_unavailable","readinessReason":"guest_tooling","readinessCheck":"python3_missing","createdAt":"2026-11-18T00:00:00.000Z","updatedAt":"2026-11-18T00:00:00.000Z","dispatchedAt":null,"completedAt":null});
    let mut last = output_page(&[], None, true);
    last["state"] = json!("FAILED");
    let (_server, tmp) = exec_server(last, Some(failed));
    let out = wssp(
        tmp.path(),
        &["sandbox", "exec", "sbx-1", "--", "sh", "-c", "echo hello"],
    );
    assert_eq!(out.status.code(), Some(125), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("guest_python3_missing: the guest has no python3 on PATH"));
    assert!(!text(&out.stderr).contains("unknown outcome"));
    assert!(!text(&out.stderr).contains("WSSP_PYTHON3_MISSING"));
}

#[test]
fn exec_reports_server_validation_paths_and_reasons_in_text_and_json() {
    let issues = json!([
        {"path": ["argv", 2], "message": "must contain at most 512 characters"},
        {"path": ["envs", "DEMO"], "message": "control character is not allowed"}
    ]);
    for json in [false, true] {
        let flags: &[&str] = if json { &["--json"] } else { &[] };
        let args = [
            &["sandbox", "exec", "sbx-1"][..],
            flags,
            &["--", "bash", "-c", "echo demo"],
        ]
        .concat();
        let out = against(
            reply(
                400,
                json!({"error": {
                    "code": "BAD_REQUEST",
                    "message": "Invalid request.",
                    "requestId": "request-1",
                    "issues": issues,
                }}),
            ),
            &args,
        );
        assert_eq!(out.status.code(), Some(125));
        assert!(out.stdout.is_empty());
        let stderr = text(&out.stderr);
        let message = if json {
            let parsed: Value = serde_json::from_str(&stderr).unwrap();
            assert_eq!(parsed["error"]["code"], "BAD_REQUEST");
            assert_eq!(parsed["error"]["status"], 400);
            assert_eq!(parsed["error"]["data"]["issues"], issues);
            parsed["error"]["message"].as_str().unwrap().to_owned()
        } else {
            stderr
        };
        assert!(
            message.contains("`argv[2]`: must contain at most 512 characters"),
            "{message}"
        );
        assert!(
            message.contains("`envs.DEMO`: control character is not allowed"),
            "{message}"
        );
    }
}

#[test]
fn exec_prechecks_the_shared_utf16_argument_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|index, request| {
        assert!(request.is("POST", "/v1/sandboxes/sbx-1/commands"));
        let body = request.json();
        let arg = body["argv"][2].as_str().unwrap();
        assert_eq!(arg.encode_utf16().count(), [502, 512, 512][index]);
        reply(
            202,
            json!({"operationId": "op-1", "state": "QUEUED", "location": "/v1/operations/op-1"}),
        )
    });
    save_login(tmp.path(), &server.url, &sdk_key('S'));
    let run_exec = |script: &str| {
        wssp(
            tmp.path(),
            &[
                "sandbox", "exec", "sbx-1", "--detach", "--", "sh", "-c", script,
            ],
        )
    };

    for script in [
        format!(": {}", "a".repeat(500)),
        "a".repeat(512),
        "😀".repeat(256),
    ] {
        let out = run_exec(&script);
        assert!(out.status.success(), "{}", text(&out.stderr));
    }
    for script in ["a".repeat(513), "😀".repeat(257)] {
        let out = run_exec(&script);
        assert_eq!(out.status.code(), Some(125));
        let stderr = text(&out.stderr);
        assert!(
            stderr.contains("`argv[2]`") && stderr.contains("512-unit limit"),
            "{stderr}"
        );
        assert!(!stderr.contains(&script));
    }
    assert_eq!(server.requests().len(), 3);
}

#[test]
fn sandbox_commands_lookup_exact_names_and_keep_the_resolved_id_for_waits() {
    for (command, method, suffix, options) in [
        ("get", "GET", "", vec!["--json"]),
        ("stop", "POST", "/stop", vec!["--json"]),
        ("start", "POST", "/reconnect", vec!["--wait", "--json"]),
        ("destroy", "DELETE", "", vec!["--yes", "--json"]),
        (
            "capture",
            "POST",
            "/capture",
            vec!["--new-template", "captured", "--json"],
        ),
        ("ps", "POST", "/processes/list", vec!["--json"]),
        ("ports", "GET", "/tunnel", vec!["--json"]),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(move |index, request| match index {
            0 => {
                assert!(request.is(method, &format!("/v1/sandboxes/quiet-otter{suffix}")));
                api_error(404, "sandbox.not_found", "Sandbox not found.", None)
            }
            1 => {
                assert!(request.is("GET", "/v1/sandboxes"));
                reply(
                    200,
                    json!({
                        "items":[{"id":"sbx-1","name":"quiet-otter"}],
                        "nextCursor": null
                    }),
                )
            }
            2 => {
                assert!(request.is(method, &format!("/v1/sandboxes/sbx-1{suffix}")));
                if method == "GET" {
                    reply(200, json!({"id":"sbx-1","state":"READY"}))
                } else {
                    reply(
                        202,
                        json!({"operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"}),
                    )
                }
            }
            3 => {
                assert!(request.is("GET", "/v1/operations/op-1"));
                reply(200, json!({"state":"SUCCEEDED","outcome":"succeeded"}))
            }
            4 if command == "ps" => {
                assert!(request.is("GET", "/v1/operations/op-1/result"));
                reply(200, json!({"result":{"items":[]}}))
            }
            4 if command == "start" => {
                assert!(request.is("GET", "/v1/sandboxes/sbx-1"));
                reply(200, json!({"id":"sbx-1","state":"READY"}))
            }
            _ => panic!("unexpected request for {command}"),
        });
        save_login(tmp.path(), &server.url, &sdk_key('S'));
        let mut args = vec!["sandbox", command];
        if command == "ports" {
            args.push("get");
        }
        args.push("quiet-otter");
        args.extend(options);
        let out = wssp(tmp.path(), &args);
        assert!(out.status.success(), "{command}: {}", text(&out.stderr));
        let count = if command == "start" || command == "ps" {
            5
        } else {
            3
        };
        assert_eq!(server.requests().len(), count, "{command}");
    }
}

#[test]
fn destructive_commands_need_yes_without_a_terminal_and_send_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|_, request| panic!("must not send {request:?}"));
    save_login(tmp.path(), &server.url, &sdk_key('S'));
    // Every verb that asks refuses before ANY request (discovery and
    // capability checks included) when it cannot ask; since 1.6 that
    // includes `sandbox destroy` (1.5 still destroyed there and warned).
    for (args, needle) in [
        (
            vec!["template", "archive", "base"],
            "archive template `base`",
        ),
        (
            vec!["template", "retire", "base", "2"],
            "retire revision `2` of template `base`",
        ),
        (vec!["template", "delete", "base"], "delete template `base`"),
        (
            vec!["credentials", "definitions", "archive", "def-1"],
            "archive login definition `def-1`",
        ),
        (
            vec!["sandbox", "destroy", "sbx-1"],
            "destroy sandbox `sbx-1`",
        ),
    ] {
        let out = wssp(tmp.path(), &args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?}: {}",
            text(&out.stderr)
        );
        assert!(out.stdout.is_empty());
        assert_eq!(
            text(&out.stderr).lines().count(),
            1,
            "{args:?}: {}",
            text(&out.stderr)
        );
        assert!(
            text(&out.stderr).contains(&format!("pass `--yes` to {needle}")),
            "{}",
            text(&out.stderr)
        );
        // `--json` refuses the same way, as one JSON error line.
        let mut json_args = args.clone();
        json_args.push("--json");
        let out = wssp(tmp.path(), &json_args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{json_args:?}: {}",
            text(&out.stderr)
        );
        assert!(out.stdout.is_empty());
        assert_eq!(
            text(&out.stderr).lines().count(),
            1,
            "{json_args:?}: {}",
            text(&out.stderr)
        );
        let line: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(line["error"]["code"], "usage", "{line}");
        assert!(
            line["error"]["message"]
                .as_str()
                .unwrap()
                .contains(&format!("pass `--yes` to {needle}")),
            "{line}"
        );
    }
    assert!(server.requests().is_empty());
}

/// A stub that accepts `DELETE /v1/sandboxes/sbx-1` (no `--wait`).
fn destroy_server() -> Server {
    Server::new(|index, request| match index {
        0 => {
            assert!(request.is("DELETE", "/v1/sandboxes/sbx-1"));
            reply(
                202,
                json!({"operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"}),
            )
        }
        _ => panic!("unexpected request {request:?}"),
    })
}

#[test]
fn destroy_with_yes_proceeds_silently_and_a_json_failure_stays_one_error_line() {
    for options in [vec!["--yes"], vec!["-y", "--json"]] {
        let tmp = tempfile::tempdir().unwrap();
        let server = destroy_server();
        save_login(tmp.path(), &server.url, &sdk_key('S'));
        let mut args = vec!["sandbox", "destroy", "sbx-1"];
        args.extend(options.iter().copied());
        let out = wssp(tmp.path(), &args);
        assert!(out.status.success(), "{options:?}: {}", text(&out.stderr));
        assert!(out.stderr.is_empty(), "{options:?}: {}", text(&out.stderr));
        assert_eq!(server.requests().len(), 1);
    }
    // A failed destroy keeps its exit code and the one-line `--json` error
    // contract.
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|index, request| match index {
        0 => {
            assert!(request.is("DELETE", "/v1/sandboxes/sbx-404"));
            api_error(404, "sandbox.not_found", "Sandbox not found.", None)
        }
        1 => {
            assert!(request.is("GET", "/v1/sandboxes"));
            reply(200, json!({"items":[],"nextCursor":null}))
        }
        _ => panic!("unexpected request {request:?}"),
    });
    save_login(tmp.path(), &server.url, &sdk_key('S'));
    let out = wssp(
        tmp.path(),
        &["sandbox", "destroy", "sbx-404", "--yes", "--json"],
    );
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    assert!(out.stdout.is_empty());
    assert_eq!(
        text(&out.stderr).lines().count(),
        1,
        "{}",
        text(&out.stderr)
    );
    let line: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(line["error"]["code"], "sandbox.not_found", "{line}");
}

/// What `wssp_at_terminal` attaches to the pty.
#[derive(Clone, Copy)]
struct Tty {
    stdin: bool,
    stderr: bool,
}

const BOTH: Tty = Tty {
    stdin: true,
    stderr: true,
};

/// What a run at a (partial) terminal left: exit code, stdout, what the pty
/// showed and the piped stderr (when stderr is not the pty).
struct AtTerminal {
    code: Option<i32>,
    stdout: String,
    screen: String,
    stderr: String,
}

/// Run `wssp` with stdin and/or stderr on a pty that has `answer` typed
/// ahead; stdout is always a pipe.
fn wssp_at_terminal(root: &Path, args: &[&str], answer: &str, tty: Tty) -> AtTerminal {
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let slave = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(name.to_str().unwrap())
        .unwrap();
    let mut master = fs::File::from(master);
    master.write_all(answer.as_bytes()).unwrap();
    let mut cmd = command(root, args);
    if tty.stdin {
        cmd.stdin(slave.try_clone().unwrap());
    }
    if tty.stderr {
        cmd.stderr(slave.try_clone().unwrap());
    }
    // The CLI holds the only slave handles from here: the master reads
    // EOF (macOS) or EIO (Linux) once it exits.
    drop(slave);
    let mut child = ManagedChild::spawn(&mut cmd).unwrap();
    drop(cmd);
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take();
    let screen = thread::spawn(move || {
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 1024];
        while let Ok(read) = master.read(&mut buffer) {
            if read == 0 {
                break;
            }
            bytes.extend_from_slice(&buffer[..read]);
        }
        String::from_utf8_lossy(&bytes).into_owned()
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        // On panic, dropping `child` kills and reaps its process group.
        assert!(Instant::now() < deadline, "CLI exceeded test deadline");
        thread::sleep(Duration::from_millis(10));
    }
    let mut out = AtTerminal {
        code: child.wait().unwrap().code(),
        stdout: String::new(),
        screen: String::new(),
        stderr: String::new(),
    };
    stdout.read_to_string(&mut out.stdout).unwrap();
    if let Some(stderr) = stderr.as_mut() {
        stderr.read_to_string(&mut out.stderr).unwrap();
    }
    out.screen = screen.join().unwrap();
    out
}

#[test]
fn destroy_at_a_terminal_asks_first() {
    // Yes: destroyed, nothing else on the terminal.
    let tmp = tempfile::tempdir().unwrap();
    let server = destroy_server();
    save_login(tmp.path(), &server.url, &sdk_key('S'));
    let out = wssp_at_terminal(tmp.path(), &["sandbox", "destroy", "sbx-1"], "y\n", BOTH);
    assert_eq!(out.code, Some(0), "{}", out.screen);
    assert!(
        out.screen
            .contains("destroy sandbox `sbx-1` and its disk? [y/N]"),
        "{}",
        out.screen
    );
    assert!(!out.screen.contains("warning"), "{}", out.screen);
    assert_eq!(out.stdout, "destroy accepted (operation op-1, QUEUED)\n");
    assert_eq!(server.requests().len(), 1);

    // No, just Enter, or a line too long to judge (`y`, spaces, then
    // `no`): nothing is sent, exit 2.
    let long = format!("y{}no\n", " ".repeat(63));
    let cut = format!("n{}é\n", " ".repeat(62));
    for answer in ["n\n", "\n", long.as_str(), cut.as_str()] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(|_, request| panic!("must not send {request:?}"));
        save_login(tmp.path(), &server.url, &sdk_key('S'));
        let out = wssp_at_terminal(tmp.path(), &["sandbox", "destroy", "sbx-1"], answer, BOTH);
        assert_eq!(out.code, Some(2), "{answer:?}: {}", out.screen);
        assert!(out.stdout.is_empty(), "{}", out.stdout);
        assert!(
            out.screen.contains("[y/N]") && out.screen.contains("cancelled; nothing was changed"),
            "{}",
            out.screen
        );
        assert!(server.requests().is_empty());
    }

    // `--yes` at a terminal: no question, no warning.
    let tmp = tempfile::tempdir().unwrap();
    let server = destroy_server();
    save_login(tmp.path(), &server.url, &sdk_key('S'));
    let out = wssp_at_terminal(
        tmp.path(),
        &["sandbox", "destroy", "sbx-1", "--yes"],
        "",
        BOTH,
    );
    assert_eq!(out.code, Some(0), "{}", out.screen);
    assert!(
        !out.screen.contains("[y/N]") && !out.screen.contains("warning"),
        "{}",
        out.screen
    );
}

#[test]
fn destroy_asks_only_when_stdin_and_stderr_are_terminals_without_json() {
    // `--json` at a terminal never asks, and a terminal on only one of
    // stdin/stderr cannot ask: each refuses with exit 2 and sends nothing.
    for (args, tty) in [
        (vec!["sandbox", "destroy", "sbx-1", "--json"], BOTH),
        (
            vec!["sandbox", "destroy", "sbx-1"],
            Tty {
                stdin: true,
                stderr: false,
            },
        ),
        (
            vec!["sandbox", "destroy", "sbx-1"],
            Tty {
                stdin: false,
                stderr: true,
            },
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(|_, request| panic!("must not send {request:?}"));
        save_login(tmp.path(), &server.url, &sdk_key('S'));
        // A typed-ahead `y` that must never be read.
        let out = wssp_at_terminal(tmp.path(), &args, "y\n", tty);
        let shown = format!("{}{}", out.screen, out.stderr);
        assert_eq!(out.code, Some(2), "{args:?}: {shown}");
        assert!(out.stdout.is_empty(), "{args:?}: {}", out.stdout);
        assert!(!shown.contains("[y/N]"), "{args:?}: {shown}");
        assert!(
            shown.contains("pass `--yes` to destroy sandbox `sbx-1`"),
            "{args:?}: {shown}"
        );
        assert!(server.requests().is_empty(), "{args:?}");
    }
}

#[test]
fn mutating_a_sandbox_name_refuses_ambiguous_matches() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|index, request| match index {
        0 => {
            assert!(request.is("DELETE", "/v1/sandboxes/quiet-otter"));
            api_error(404, "sandbox.not_found", "Sandbox not found.", None)
        }
        1 => {
            assert!(request.is("GET", "/v1/sandboxes"));
            reply(
                200,
                json!({
                    "items":[{"id":"sbx-1","name":"quiet-otter"},{"id":"sbx-2","name":"quiet-otter"}],
                    "nextCursor": null
                }),
            )
        }
        _ => panic!("must not submit the destroy against an ambiguous name"),
    });
    save_login(tmp.path(), &server.url, &sdk_key('S'));
    let out = wssp(tmp.path(), &["sandbox", "destroy", "quiet-otter", "--yes"]);
    assert_eq!(out.status.code(), Some(10));
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("ambiguous") && stderr.contains("sbx-1") && stderr.contains("sbx-2"),
        "{stderr}"
    );
    assert_eq!(server.requests().len(), 2);
}

#[test]
fn exec_and_files_resolve_sandbox_names_after_a_typed_refusal() {
    for command in ["exec", "files"] {
        let temp = tempfile::tempdir().unwrap();
        let action = if command == "exec" {
            "commands"
        } else {
            "files/stat"
        };
        let server = Server::new(move |_, request| {
            if request.is("POST", &format!("/v1/sandboxes/quiet-otter/{action}")) {
                return api_error(404, "sandbox.not_found", "Sandbox not found.", None);
            }
            if request.is("GET", "/v1/sandboxes") {
                return reply(
                    200,
                    json!({"items":[{"id":"sbx-1","name":"quiet-otter"}],"nextCursor":null}),
                );
            }
            if request.is("POST", &format!("/v1/sandboxes/sbx-1/{action}")) {
                return reply(
                    202,
                    json!({"operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"}),
                );
            }
            if request.is("GET", "/v1/operations/op-1") {
                return reply(200, json!({"outcome":"succeeded","state":"SUCCEEDED"}));
            }
            assert!(
                request.is("GET", "/v1/operations/op-1/result"),
                "{}",
                request.target
            );
            reply(200, json!({"result":{"entry":{"path":"/etc/os-release"}}}))
        });
        save_login(temp.path(), &server.url, &sdk_key('B'));
        let args = if command == "exec" {
            vec!["sandbox", "exec", "quiet-otter", "--detach", "--", "true"]
        } else {
            vec![
                "sandbox",
                "files",
                "stat",
                "quiet-otter",
                "/etc/os-release",
                "--json",
            ]
        };
        let out = wssp(temp.path(), &args);
        assert!(out.status.success(), "{}", text(&out.stderr));
        assert_eq!(
            server.requests().len(),
            if command == "exec" { 3 } else { 5 }
        );
    }
}

#[test]
fn exec_detach_prints_the_operation_id() {
    let (server, tmp) = exec_server(json!({}), None);
    for timeout in [
        None,
        Some(("0", 0)),
        Some(("1d", 86_400_000)),
        Some(("9007199254740991ms", 9_007_199_254_740_991_i64)),
    ] {
        let mut args = exec_args();
        args.insert(3, "--detach");
        if let Some((value, _)) = timeout {
            args.splice(4..4, ["--timeout", value]);
        }
        let out = wssp(tmp.path(), &args);
        assert!(out.status.success(), "{}", text(&out.stderr));
        assert_eq!(text(&out.stdout), "op-1\n");
        let request = server.requests().pop().unwrap();
        let body = request.json();
        assert_eq!(body["detached"], true);
        if let Some((_, ms)) = timeout {
            assert_eq!(body["timeoutMs"], ms);
        } else {
            assert!(body.get("timeoutMs").is_none());
        }
    }
    let mut args = exec_args();
    args.splice(3..3, ["--detach", "--timeout", "9007199254740992ms"]);
    let out = wssp(tmp.path(), &args);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("command timeout exceeds 9007199254740991 ms"));
    assert_eq!(server.requests().len(), 4);
}

#[test]
fn stop_command_checks_kind_and_accepts_running_or_finished_commands() {
    for (kind, initial, cancelled) in [
        ("RUN_COMMAND", "RUNNING", Some("CANCEL_REQUESTED")),
        ("RUN_COMMAND", "SUCCEEDED", Some("SUCCEEDED")),
        ("RUN_COMMAND", "FAILED", Some("FAILED")),
        ("DESTROY_SANDBOX", "RUNNING", None),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(move |index, request| {
            if index == 0 {
                assert!(request.is("GET", "/v1/operations/op-1"));
                return reply(200, json!({"id":"op-1","kind":kind,"state":initial}));
            }
            let state = cancelled.expect("a non-command must never be cancelled");
            assert_eq!(index, 1);
            assert!(request.is("POST", "/v1/operations/op-1/cancel"));
            assert!(request.header("idempotency-key").is_some());
            assert_eq!(request.json(), json!({}));
            reply(
                202,
                json!({"operationId":"receipt-1","state":state,"location":"/v1/operations/receipt-1"}),
            )
        });
        save_login(tmp.path(), &server.url, &sdk_key('L'));
        let mut args = vec!["sandbox", "stop-command", "op-1"];
        if initial == "FAILED" {
            args.push("--json");
        }
        let out = wssp(tmp.path(), &args);
        let Some(state) = cancelled else {
            assert!(!out.status.success());
            assert!(text(&out.stderr).contains("is not a sandbox command"));
            assert_eq!(server.requests().len(), 1);
            continue;
        };
        assert!(out.status.success(), "{}", text(&out.stderr));
        if initial == "FAILED" {
            let receipt: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(
                receipt,
                json!({"operationId":"receipt-1","state":state,"location":"/v1/operations/receipt-1"})
            );
        } else {
            let stdout = text(&out.stdout);
            assert!(stdout.contains(&format!("op-1: {state}")), "{stdout}");
            assert!(
                stdout.contains("wssp sandbox logs --follow -- op-1"),
                "{stdout}"
            );
        }
        assert_eq!(server.requests().len(), 2);
    }
}

#[test]
fn stop_command_cancels_after_forbidden_preflight_and_stops_on_not_found() {
    for status in [403, 404] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(move |index, request| {
            if index == 0 {
                assert!(request.is("GET", "/v1/operations/op-1"));
                return if status == 403 {
                    api_error(
                        403,
                        "FORBIDDEN",
                        "missing operation read scope",
                        Some(json!({"missingScopes":["operations:read"]})),
                    )
                } else {
                    api_error(
                        404,
                        "sandbox.operation_not_found",
                        "operation not found",
                        None,
                    )
                };
            }
            assert_eq!((status, index), (403, 1));
            assert!(request.is("POST", "/v1/operations/op-1/cancel"));
            assert!(request.header("idempotency-key").is_some());
            reply(
                202,
                json!({"operationId":"receipt-1","state":"CANCEL_REQUESTED","location":"/v1/operations/receipt-1"}),
            )
        });
        save_login(tmp.path(), &server.url, &sdk_key('L'));
        let out = wssp(tmp.path(), &["sandbox", "stop-command", "op-1"]);
        if status == 403 {
            assert!(out.status.success(), "{}", text(&out.stderr));
            assert!(text(&out.stdout).contains("CANCEL_REQUESTED"));
            assert_eq!(server.requests().len(), 2);
        } else {
            assert_eq!(out.status.code(), Some(3));
            assert!(text(&out.stderr).contains("operation not found"));
            assert_eq!(server.requests().len(), 1);
        }
    }
}

#[test]
fn ps_all_pages_history_by_exact_name_and_preserves_json() {
    let tmp = tempfile::tempdir().unwrap();
    let first = json!({"items":[
        {"operationId":"op-1","state":"SUCCEEDED","argv":["echo","a\n\u{202e}b"],"argsTruncated":true,
         "runningSince":"2026-11-18T00:00:00.000Z","endedAt":"2026-11-18T00:00:01.000Z","exitCode":3,"detached":true}
    ],"nextCursor":"next-page"});
    let second = json!({"items":[
        {"operationId":"op-2","state":"QUEUED","argv":[],"argsTruncated":false,
         "runningSince":null,"endedAt":null,"exitCode":null,"detached":null}
    ],"nextCursor":null});
    let expected = second.clone();
    let server = Server::new(move |_, request| {
        if request.is("GET", "/v1/sandboxes/my-sandbox/commands") {
            return api_error(404, "sandbox.not_found", "unknown sandbox", None);
        }
        if request.is("GET", "/v1/sandboxes") {
            return reply(
                200,
                json!({"items":[{"id":"sbx-1","name":"my-sandbox"}],"nextCursor":null}),
            );
        }
        assert!(
            request.is("GET", "/v1/sandboxes/sbx-1/commands"),
            "{request:?}"
        );
        assert!(request.target.contains("limit=1"), "{request:?}");
        if request.target.contains("cursor=next-page") {
            reply(200, second.clone())
        } else {
            assert!(!request.target.contains("cursor="));
            reply(200, first.clone())
        }
    });
    save_login(tmp.path(), &server.url, &sdk_key('L'));
    let out = wssp(
        tmp.path(),
        &["sandbox", "ps", "--all", "my-sandbox", "--limit", "1"],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    let mut lines = stdout.lines();
    assert_eq!(
        lines.next().unwrap().split_whitespace().collect::<Vec<_>>(),
        [
            "OPERATION",
            "STARTED",
            "ENDED",
            "STATE",
            "EXIT",
            "DETACHED",
            "COMMAND"
        ]
    );
    assert_eq!(
        lines.next().unwrap().split_whitespace().collect::<Vec<_>>(),
        [
            "op-1",
            "2026-11-18T00:00:00.000Z",
            "2026-11-18T00:00:01.000Z",
            "SUCCEEDED",
            "3",
            "yes",
            "echo",
            "a\\u000a\\u202eb",
            "…"
        ]
    );
    assert_eq!(
        lines.next(),
        Some("next page: wssp sandbox ps my-sandbox --all --limit 1 --cursor next-page")
    );
    let out = wssp(
        tmp.path(),
        &[
            "sandbox",
            "ps",
            "my-sandbox",
            "--all",
            "--limit",
            "1",
            "--cursor",
            "next-page",
            "--json",
        ],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap(),
        expected
    );
    assert_eq!(server.requests().len(), 6);
}

#[test]
fn expired_output_keeps_exec_exit_status_and_fails_logs() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|_, request| {
        if request.is("POST", "/v1/sandboxes/sbx-1/commands") {
            return reply(
                202,
                json!({"operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"}),
            );
        }
        if request.is("GET", "/v1/operations/op-1/output") {
            if !request.target.contains("cursor=c1") {
                let mut page = output_page(&[("stdout", b"before eviction\n")], None, false);
                page["hasMore"] = true.into();
                return reply(200, page);
            }
            return api_error(410, "OUTPUT_EXPIRED", "command output has expired", None);
        }
        assert!(!request.target.contains("waitMs="));
        if request.is("GET", "/v1/operations/op-1") {
            return reply(
                200,
                json!({"id":"op-1","kind":"RUN_COMMAND","state":"SUCCEEDED","outcome":"succeeded"}),
            );
        }
        assert!(
            request.is("GET", "/v1/operations/op-1/result"),
            "{request:?}"
        );
        reply(
            200,
            json!({"operationId":"op-1","kind":"RUN_COMMAND","outcome":"succeeded","result":{"type":"command","exitCode":3}}),
        )
    });
    save_login(tmp.path(), &server.url, &sdk_key('L'));
    let out = wssp(tmp.path(), &exec_args());
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    assert_eq!(out.stdout, b"before eviction\n");
    assert!(text(&out.stderr).contains("exited with code 3 (output no longer available)"));
    let out = wssp(tmp.path(), &exec_json_args());
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    let result: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(result["exitCode"], 3);
    assert_eq!(result["outputAvailable"], false);
    assert_eq!(result["truncated"], true);
    assert!(out.stderr.is_empty());
    let out = wssp(
        tmp.path(),
        &["sandbox", "logs", "--follow", "--json", "op-1"],
    );
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let error: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(error["error"]["code"], "OUTPUT_EXPIRED");
    assert_eq!(error["error"]["status"], 410);
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("output no longer available")
    );
    assert_eq!(server.requests().len(), 12);
}

#[test]
fn expired_output_without_versioned_result_reports_unknown_exit() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|index, request| match index {
        0 => {
            assert!(request.is("POST", "/v1/sandboxes/sbx-1/commands"));
            reply(
                202,
                json!({"operationId":"op-1","state":"SUCCEEDED","location":"/v1/operations/op-1"}),
            )
        }
        1 => {
            assert!(request.is("GET", "/v1/operations/op-1/output"));
            api_error(410, "OUTPUT_EXPIRED", "command output has expired", None)
        }
        2 => {
            assert!(request.is("GET", "/v1/operations/op-1"));
            reply(
                200,
                json!({"id":"op-1","kind":"RUN_COMMAND","state":"SUCCEEDED","outcome":"succeeded"}),
            )
        }
        3 => {
            assert!(request.is("GET", "/v1/operations/op-1/result"));
            api_error(
                400,
                "OPERATION_RESULT_UNSUPPORTED",
                "result unavailable",
                None,
            )
        }
        _ => panic!("unexpected request {request:?}"),
    });
    save_login(tmp.path(), &server.url, &sdk_key('L'));
    let out = wssp(tmp.path(), &exec_args());
    assert_eq!(out.status.code(), Some(125));
    assert!(text(&out.stderr).contains("output expired and the command exit status is unknown"));
    assert_eq!(server.requests().len(), 4);
}

fn exec_args() -> Vec<&'static str> {
    vec!["sandbox", "exec", "sbx-1", "--", "sh", "-c", "echo hello"]
}

fn exec_json_args() -> Vec<&'static str> {
    vec![
        "sandbox",
        "exec",
        "sbx-1",
        "--json",
        "--",
        "sh",
        "-c",
        "echo hello",
    ]
}

#[test]
fn exec_and_logs_into_a_closed_stdout_exit_141_and_exec_cancels() {
    let tmp = tempfile::tempdir().unwrap();
    let pages = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let server = Server::new(move |_, request| {
        if request.is("POST", "/v1/sandboxes/sbx-1/commands") {
            return reply(
                202,
                json!({"operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"}),
            );
        }
        if request.is("GET", "/v1/operations/op-1/output") {
            // A command that keeps printing and never completes.
            let n = pages.fetch_add(1, Ordering::SeqCst);
            return reply(
                200,
                output_page_at(n * 6, &[("stdout", b"chunk\n")], None, false),
            );
        }
        if request.is("POST", "/v1/operations/op-1/cancel") {
            assert!(request.header("idempotency-key").is_some());
            return reply(
                202,
                json!({"operationId":"op-2","state":"QUEUED","location":"/v1/operations/op-2"}),
            );
        }
        panic!("unexpected request {request:?}");
    });
    save_login(tmp.path(), &server.url, &sdk_key('M'));
    let out = run_with(command(tmp.path(), &exec_args()), true);
    assert_eq!(out.status.code(), Some(141), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("cancellation of operation `op-1` was requested"),
        "{}",
        text(&out.stderr)
    );
    let cancels = |server: &Server| {
        server
            .requests()
            .iter()
            .filter(|r| r.is("POST", "/v1/operations/op-1/cancel"))
            .count()
    };
    assert_eq!(cancels(&server), 1);
    // `logs --follow` stops following (it never cancels).
    let out = run_with(
        command(tmp.path(), &["sandbox", "logs", "op-1", "--follow"]),
        true,
    );
    assert_eq!(out.status.code(), Some(141), "{}", text(&out.stderr));
    assert_eq!(cancels(&server), 1);
}

#[test]
fn exec_json_capture_is_bounded_and_marked_truncated() {
    let big: Vec<u8> = (0..1_200_000_u32).map(|i| b'a' + (i % 26) as u8).collect();
    let last = output_page_at(6, &[("stdout", &big)], Some(0), true);
    let (_server, tmp) = exec_server(last, None);
    let out = wssp(tmp.path(), &exec_json_args());
    assert!(out.status.success(), "{}", text(&out.stderr));
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["truncated"], true);
    let stdout = body["stdout"].as_str().unwrap();
    // The first 256 KiB and the last 768 KiB.
    assert_eq!(stdout.len(), 1024 * 1024);
    assert!(stdout.starts_with("hello\nabc"));
    assert!(stdout.ends_with(std::str::from_utf8(&big[big.len() - 64..]).unwrap()));
}

#[test]
fn exec_passes_the_exit_code_through_only_for_a_succeeded_command() {
    // FAILED with an exit code: wssp-side, 125.
    let failed = json!({"id":"op-1","sandboxId":"sbx-1","kind":"RUN_COMMAND","state":"FAILED","outcome":"failed","generation":1,"leaseIntent":null,"failure":null,"errorCode":"command_failed","createdAt":"2026-11-18T00:00:00.000Z","updatedAt":"2026-11-18T00:00:00.000Z","dispatchedAt":null,"completedAt":null});
    let mut last = output_page_at(6, &[], Some(3), true);
    last["state"] = json!("FAILED");
    let (_server, tmp) = exec_server(last, Some(failed));
    let out = wssp(tmp.path(), &exec_args());
    assert_eq!(out.status.code(), Some(125), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("`command_failed`"));
    // An exit code outside 0–255 is never wrapped (256 would become 0).
    let (_server, tmp) = exec_server(output_page_at(6, &[], Some(256), true), None);
    let out = wssp(tmp.path(), &exec_args());
    assert_eq!(out.status.code(), Some(125), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("outside 0–255"));
}

#[test]
fn exec_reads_final_status_once_and_prints_the_reattach_hint_when_pending() {
    let mut last = output_page_at(6, &[], None, true);
    last["state"] = json!("FAILED");
    let (server, tmp) = exec_server(
        last,
        Some(json!({"id":"op-1","kind":"RUN_COMMAND","state":"RUNNING","outcome":"pending"})),
    );
    let out = wssp(tmp.path(), &exec_args());
    assert_eq!(out.status.code(), Some(125));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("op-1"), "{stderr}");
    assert!(
        stderr.contains("wssp sandbox logs --follow -- op-1"),
        "{stderr}"
    );
    let requests = server.requests();
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[3].target, "/v1/operations/op-1");
}

#[test]
fn exec_json_restarts_on_a_new_attempt_and_never_repeats_delivered_bytes() {
    let mut last = output_page(&[("stdout", b"new\n")], Some(0), true);
    last["attempt"] = json!(2);
    last["reset"] = json!(true);
    let (_server, tmp) = exec_server(last, None);
    let out = wssp(tmp.path(), &exec_json_args());
    assert!(out.status.success(), "{}", text(&out.stderr));
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["stdout"], "new\n");
    // `--json` keeps stderr free of notes: the restart is a field.
    assert_eq!(body["restarts"], 1);
    assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
    // A page reaching back over delivered bytes adds only the new suffix.
    let last = output_page(&[("stdout", b"hello\nbye\n")], Some(0), true);
    let (_server, tmp) = exec_server(last, None);
    let out = wssp(tmp.path(), &exec_json_args());
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["stdout"], "hello\nbye\n");
}

#[test]
fn exec_json_records_gaps_in_the_result_and_writes_nothing_to_stderr() {
    let mut last = output_page_at(16, &[("stdout", b"tail\n")], Some(0), true);
    last["gaps"] = json!([{"start": 6, "end": 16}]);
    let (_server, tmp) = exec_server(last.clone(), None);
    let out = wssp(tmp.path(), &exec_json_args());
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["stdout"], "hello\ntail\n");
    assert_eq!(body["gaps"], json!([{"start": 6, "end": 16}]));
    assert_eq!(body["gapsOmitted"], 0);
    assert_eq!(body["restarts"], 0);
    // Streaming notes the same gap on stderr.
    let (_server, tmp) = exec_server(last, None);
    let out = wssp(tmp.path(), &exec_args());
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("10 bytes of output were not retained (bytes 6–16)"),
        "{}",
        text(&out.stderr)
    );
}

/// Run `cmd`, send it SIGINT once `ready` holds, and collect its output.
fn run_interrupted(mut cmd: Command, ready: impl Fn() -> bool) -> (Output, Duration) {
    let child = ManagedChild::spawn(&mut cmd).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ready() {
        assert!(Instant::now() < deadline, "the CLI never got ready");
        thread::sleep(Duration::from_millis(10));
    }
    // Let the CLI reach its retry wait.
    thread::sleep(Duration::from_millis(200));
    let interrupted = Instant::now();
    child.signal(sandbox_runtime::ChildSignal::SIGINT).unwrap();
    let out = child.wait_with_output().unwrap();
    (out, interrupted.elapsed())
}

#[test]
fn exec_interrupted_while_starting_sends_no_new_start_and_exits_130() {
    for (status, ambiguous) in [(503, true), (429, false)] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(move |_, request| {
            assert!(
                request.is("POST", "/v1/sandboxes/sbx-1/commands"),
                "{request:?}"
            );
            let mut answer = api_error(status, "BUSY", "busy", None);
            answer.headers.push(("Retry-After".into(), "5".into()));
            answer
        });
        save_login(tmp.path(), &server.url, &sdk_key('S'));
        let (out, elapsed) = run_interrupted(command(tmp.path(), &exec_args()), || {
            !server.requests().is_empty()
        });
        let stderr = text(&out.stderr);
        assert_eq!(out.status.code(), Some(130), "{stderr}");
        assert!(elapsed < Duration::from_secs(4), "{elapsed:?}");
        let requests = server.requests();
        assert_eq!(requests.len(), 1, "a start was sent after the interrupt");
        let key = requests[0].header("idempotency-key").unwrap();
        if ambiguous {
            assert!(stderr.contains(key), "{stderr}");
            assert!(stderr.contains("may have been accepted"), "{stderr}");
            assert!(stderr.contains("wssp sandbox ps sbx-1"), "{stderr}");
        } else {
            assert!(!stderr.contains(key), "{stderr}");
            assert!(
                stderr.contains("before the command was started"),
                "{stderr}"
            );
        }
    }
}

#[test]
fn exec_client_setup_failures_exit_125_and_input_errors_keep_their_codes() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|_, request| panic!("unexpected request {request:?}"));
    save_login(tmp.path(), &server.url, &sdk_key('T'));
    let mut cmd = command(tmp.path(), &exec_json_args());
    cmd.env("WSSP_CA_FILE", tmp.path().join("missing-ca.pem"));
    let out = run(cmd);
    assert_eq!(out.status.code(), Some(125), "{}", text(&out.stderr));
    let line: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(line["error"]["code"], "exec_failed");
    // An invalid sandbox id stays a usage error.
    let out = wssp(tmp.path(), &["sandbox", "exec", "bad/id", "--", "true"]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert!(server.requests().is_empty());
}

#[test]
fn exec_credential_loading_failures_exit_125_but_no_login_stays_7() {
    let tmp = tempfile::tempdir().unwrap();
    // No login at all: 7.
    let out = wssp(tmp.path(), &exec_json_args());
    assert_eq!(out.status.code(), Some(7), "{}", text(&out.stderr));
    // A malformed login file: wssp-side, 125.
    let dir = tmp.path().join("data/user");
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(dir.join("login.json"), "{not json").unwrap();
    fs::set_permissions(dir.join("login.json"), fs::Permissions::from_mode(0o600)).unwrap();
    let out = wssp(tmp.path(), &exec_json_args());
    assert_eq!(out.status.code(), Some(125), "{}", text(&out.stderr));
    let line: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(line["error"]["code"], "exec_failed");
    // An unreadable login file: 125.
    fs::set_permissions(dir.join("login.json"), fs::Permissions::from_mode(0o000)).unwrap();
    if fs::read(dir.join("login.json")).is_err() {
        let out = wssp(tmp.path(), &exec_args());
        assert_eq!(out.status.code(), Some(125), "{}", text(&out.stderr));
    }
    // An invalid env credential: 125 (other user commands keep 2).
    let other = tempfile::tempdir().unwrap();
    let mut cmd = command(other.path(), &exec_args());
    cmd.env("WSSP_API_KEY", "not-a-key")
        .env("WSSP_SERVER", "https://wssp.example.test");
    let out = run(cmd);
    assert_eq!(out.status.code(), Some(125), "{}", text(&out.stderr));
    let mut cmd = command(other.path(), &["sandbox", "list"]);
    cmd.env("WSSP_API_KEY", "not-a-key")
        .env("WSSP_SERVER", "https://wssp.example.test");
    assert_eq!(run(cmd).status.code(), Some(2));
}

#[test]
fn server_requested_retry_delays_are_never_shortened() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|_, _| {
        let mut answer = api_error(503, "SERVICE_UNAVAILABLE", "busy", None);
        answer.headers.push(("Retry-After".into(), "300".into()));
        answer
    });
    save_login(tmp.path(), &server.url, &sdk_key('U'));
    let started = Instant::now();
    let out = wssp(tmp.path(), &["sandbox", "stop", "sbx-1"]);
    // 300 s does not fit the retry deadline: the answer is returned at once.
    assert_eq!(out.status.code(), Some(11), "{}", text(&out.stderr));
    assert_eq!(server.requests().len(), 1);
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn bad_gateway_replays_a_keyed_write_and_held_read() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|i, request| match i {
        0 | 1 => {
            assert!(request.is("POST", "/v1/sandboxes/sbx-1/stop"));
            if i == 0 {
                reply(502, json!("bad gateway"))
            } else {
                reply(
                    202,
                    json!({"operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"}),
                )
            }
        }
        _ => {
            assert!(request.is("GET", "/v1/operations/op-1"));
            assert!(request.target.contains("waitMs="));
            if i == 2 {
                reply(502, json!("bad gateway"))
            } else {
                reply(200, json!({"state":"SUCCEEDED","outcome":"succeeded"}))
            }
        }
    });
    save_login(tmp.path(), &server.url, &sdk_key('U'));
    let out = wssp(tmp.path(), &["sandbox", "stop", "sbx-1", "--wait"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let requests = server.requests();
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[0].body, requests[1].body);
    let key = requests[0].header("Idempotency-Key");
    assert!(key.is_some());
    assert_eq!(key, requests[1].header("Idempotency-Key"));
    assert_eq!(requests[2].target, requests[3].target);
}

#[test]
fn an_unreadable_accepted_receipt_keeps_the_original_submission_key() {
    for args in [
        &["sandbox", "stop", "sbx-1"][..],
        &["sandbox", "exec", "sbx-1", "--detach", "--", "true"][..],
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(|_, _| reply(202, json!("incomplete receipt")));
        save_login(tmp.path(), &server.url, &sdk_key('U'));
        let out = wssp(tmp.path(), args);
        assert!(!out.status.success());
        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        let key = requests[0].header("Idempotency-Key").unwrap();
        let stderr = text(&out.stderr);
        assert!(stderr.contains(key), "{stderr}");
        assert!(
            stderr.contains("replay only the same API request"),
            "{stderr}"
        );
    }
}

#[test]
fn bad_gateway_does_not_replay_chunks_downloads_or_unkeyed_writes() {
    use wssp::api::{Client, Method, api_error_of};
    use wssp::user_state::{CredentialSource, UserCredential};

    let server = Server::new(|i, _| {
        if i < 3 {
            reply(502, json!("bad gateway"))
        } else {
            reply(200, json!({}))
        }
    });
    let client = Client::new(&UserCredential {
        origin: server.url.clone(),
        secret: sdk_key('U'),
        source: CredentialSource::File,
        login: None,
        ca_file: None,
    })
    .unwrap();
    let write = client.send::<Value, _>(Method::Post, "/v1/unkeyed", Some(&json!({})));
    let chunk = client.put_chunk("/v1/transfers/t-1", b"test", 0, 4);
    let mut bytes = Vec::new();
    let download = client.download("/v1/operations/op-1/content", &mut bytes);
    for error in [
        write.err().unwrap(),
        chunk.err().unwrap(),
        download.err().unwrap(),
    ] {
        assert_eq!(api_error_of(&error).unwrap().status, 502);
    }
    let requests = server.requests();
    assert_eq!(requests.len(), 3);
    assert!(requests[0].is("POST", "/v1/unkeyed"));
    assert!(requests[1].is("PUT", "/v1/transfers/t-1"));
    assert!(requests[2].is("GET", "/v1/operations/op-1/content"));
    assert!(bytes.is_empty());
}

#[test]
fn failed_exec_wait_prints_inspect_and_reattach_commands() {
    for state in [None, Some("UNKNOWN_OUTCOME"), Some("FAILED")] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(move |i, request| {
            let bad_gateway = || {
                let mut error = reply(502, json!("bad gateway"));
                error.headers.push(("Retry-After".into(), "3600".into()));
                error
            };
            if request.is("POST", "/v1/sandboxes/sbx-1/commands") {
                return reply(
                    202,
                    json!({
                        "operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"
                    }),
                );
            }
            if request.is("GET", "/v1/operations/op-1") {
                if i == 2 && state.is_some() {
                    return bad_gateway();
                }
                return reply(
                    200,
                    json!({
                        "id":"op-1","kind":"RUN_COMMAND","state":"ACCEPTED","outcome":"pending",
                        "runningSince":"2026-11-18T00:00:00.000Z"
                    }),
                );
            }
            assert!(request.is("GET", "/v1/operations/op-1/output"));
            if i == 1 {
                let Some(state) = state else {
                    return bad_gateway();
                };
                let mut page = output_page(&[], None, state == "FAILED");
                page["state"] = json!(state);
                return reply(200, page);
            }
            reply(200, output_page(&[("stdout", b"recovered")], Some(0), true))
        });
        save_login(tmp.path(), &server.url, &sdk_key('U'));
        let out = wssp(tmp.path(), &["sandbox", "exec", "sbx-1", "--", "true"]);
        assert_eq!(out.status.code(), Some(125));
        let stderr = text(&out.stderr);
        assert!(
            stderr.contains("wssp sandbox operation -- op-1"),
            "{stderr}"
        );
        assert!(
            stderr.contains("wssp sandbox logs --follow -- op-1"),
            "{stderr}"
        );
        assert_eq!(server.requests().len(), if state.is_some() { 3 } else { 2 });
        let inspect = wssp(tmp.path(), &["sandbox", "operation", "--", "op-1"]);
        assert!(inspect.status.success(), "{}", text(&inspect.stderr));
        assert!(text(&inspect.stdout).contains("state: RUNNING"));
        assert!(text(&inspect.stdout).contains("runningSince: 2026-11-18T00:00:00.000Z"));
        let inspect = wssp(
            tmp.path(),
            &["sandbox", "operation", "--json", "--", "op-1"],
        );
        assert!(inspect.status.success(), "{}", text(&inspect.stderr));
        let operation: serde_json::Value = serde_json::from_slice(&inspect.stdout).unwrap();
        assert_eq!(operation["state"], "ACCEPTED");
        assert_eq!(operation["runningSince"], "2026-11-18T00:00:00.000Z");
        let attach = wssp(tmp.path(), &["sandbox", "logs", "--follow", "--", "op-1"]);
        assert!(attach.status.success(), "{}", text(&attach.stderr));
        assert_eq!(attach.stdout, b"recovered");
        assert_eq!(
            server
                .requests()
                .iter()
                .filter(|request| request.method == "POST")
                .count(),
            1
        );
    }
}

#[test]
fn failed_content_read_preserves_the_accepted_capture_id() {
    for output in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(|_, request| {
            if request.is("POST", "/v1/sandboxes/sbx-1/files/download") {
                return reply(
                    202,
                    json!({
                        "operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"
                    }),
                );
            }
            if request.is("GET", "/v1/operations/op-1") {
                return reply(200, json!({"state":"SUCCEEDED","outcome":"succeeded"}));
            }
            assert!(request.is("GET", "/v1/operations/op-1/content"));
            reply(502, json!("bad gateway"))
        });
        save_login(tmp.path(), &server.url, &sdk_key('U'));
        let target = tmp.path().join("out");
        let mut args = vec!["sandbox", "files", "read", "sbx-1", "/tmp/file"];
        if output {
            args.extend(["--output", target.to_str().unwrap()]);
        }
        let result = wssp(tmp.path(), &args);
        assert_eq!(result.status.code(), Some(11));
        assert!(text(&result.stderr).contains("wssp sandbox operation -- op-1"));
        assert_eq!(server.requests().len(), 3);
        assert!(!target.exists());
        assert!(result.stdout.is_empty());
    }
}

#[test]
fn files_read_reopens_the_same_capture_after_a_broken_body() {
    const PATH: &str = "/v1/operations/op-1/content";
    const PAYLOAD: &str = "captured contents";
    let digest =
        wssp::api::hex(ring::digest::digest(&ring::digest::SHA256, PAYLOAD.as_bytes()).as_ref());
    for fault in [
        "",
        "changed ETag",
        "changed size",
        "wrong span",
        "replacement",
        "denied",
        "corrupt tail",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let etag = format!("\"{digest}\"");
        let server = Server::new(move |i, request| match i {
            0 => {
                assert!(request.is("POST", "/v1/sandboxes/sbx-1/files/download"));
                reply(
                    202,
                    json!({"operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"}),
                )
            }
            1 => {
                assert!(request.is("GET", "/v1/operations/op-1"));
                reply(200, json!({"state":"SUCCEEDED","outcome":"succeeded"}))
            }
            2 => {
                assert!(request.is("GET", PATH));
                assert!(request.header("range").is_none());
                Reply {
                    status: 200,
                    body: PAYLOAD[..8].into(),
                    headers: vec![
                        ("Content-Length".into(), PAYLOAD.len().to_string()),
                        ("ETag".into(), etag.clone()),
                    ],
                }
            }
            3 => {
                assert!(request.is("GET", PATH));
                assert_eq!(request.header("range"), Some("bytes=8-"));
                assert_eq!(request.header("if-range"), Some(etag.as_str()));
                if fault == "denied" {
                    return api_error(403, "FORBIDDEN", "Forbidden.", None);
                }
                let total = PAYLOAD.len() + usize::from(fault == "changed size");
                let tag = if fault == "changed ETag" {
                    format!("\"{}\"", "a".repeat(64))
                } else {
                    etag.clone()
                };
                let mut body = PAYLOAD[8..].to_owned();
                if fault == "changed size" {
                    body.push('!');
                } else if fault == "corrupt tail" {
                    body.replace_range(..1, "X");
                }
                let start = if fault == "wrong span" { 7 } else { 8 };
                Reply {
                    status: if fault == "replacement" { 200 } else { 206 },
                    body,
                    headers: vec![
                        (
                            "Content-Range".into(),
                            format!("bytes {start}-{}/{total}", total - 1),
                        ),
                        ("ETag".into(), tag),
                    ],
                }
            }
            _ => panic!("unexpected request {request:?}"),
        });
        save_login(tmp.path(), &server.url, &sdk_key('U'));
        let target = tmp.path().join("out");
        fs::write(&target, "original").unwrap();
        let out = wssp(
            tmp.path(),
            &[
                "sandbox",
                "files",
                "read",
                "sbx-1",
                "/tmp/file",
                "--output",
                target.to_str().unwrap(),
            ],
        );
        assert_eq!(
            out.status.success(),
            fault.is_empty(),
            "{fault}: {}",
            text(&out.stderr)
        );
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            if fault.is_empty() {
                PAYLOAD
            } else {
                "original"
            }
        );
        assert_eq!(server.requests().len(), 4);
        if !fault.is_empty() {
            assert!(text(&out.stderr).contains("wssp sandbox operation -- op-1"));
        }
    }
}

#[test]
fn sandbox_get_prints_relay_and_installed_lease_with_pending_renewal() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|_, request| {
        assert!(request.is("GET", "/v1/sandboxes/sbx-1"));
        assert_eq!(request.header("Prefer"), Some("wssp-status-details"));
        reply(
            200,
            json!({
                "id": "sbx-1", "state": "READY", "relayStatus": "reconciling",
                "lease": {
                    "effective": {"expiresAt":"2026-12-18T00:00:00.000Z","onExpire":"stop"},
                    "requested": {"expiresAt":"2026-12-19T00:00:00.000Z","onExpire":"destroy"},
                    "remainingMs": 59999, "renewalPending": true
                }
            }),
        )
    });
    save_login(tmp.path(), &server.url, &sdk_key('U'));
    let out = wssp(tmp.path(), &["sandbox", "get", "sbx-1"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("state: READY\nrelayStatus: reconciling"));
    assert!(stdout.contains("2026-12-18T00:00:00.000Z (60s remaining); on expiry: stop"));
    assert!(stdout.contains("renewal pending — host has not confirmed"));
    assert!(!stdout.contains("2026-12-19"));
}

#[test]
fn start_sends_the_lease_only_when_timeout_is_given() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|_, request| {
        assert!(
            request.is("POST", "/v1/sandboxes/sbx-1/reconnect"),
            "{}",
            request.target
        );
        reply(
            202,
            json!({"operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"}),
        )
    });
    save_login(tmp.path(), &server.url, &sdk_key('T'));
    let out = wssp(
        tmp.path(),
        &["sandbox", "start", "sbx-1", "--timeout", "2h"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("start accepted (operation op-1, QUEUED)"));
    let out = wssp(tmp.path(), &["sandbox", "start", "sbx-1"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let out = wssp(tmp.path(), &["sandbox", "start", "sbx-1", "--timeout", "0"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let bodies: Vec<Value> = server.requests().iter().map(Request::json).collect();
    assert_eq!(
        bodies,
        vec![
            json!({"mode": "cold", "timeoutMs": 7_200_000}),
            json!({"mode": "cold"}),
            json!({"mode": "cold", "timeoutMs": 0}),
        ]
    );
    let out = wssp(
        tmp.path(),
        &["sandbox", "start", "sbx-1", "--timeout", "5x"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(server.requests().len(), 3);
}

fn template_row(id: &str) -> Value {
    json!({"id": id, "slug": id, "label": id, "archivedAt": null, "createdAt": "2026-11-18T00:00:00.000Z"})
}

#[test]
fn template_get_pages_until_found_and_stops_with_its_own_error_at_the_cap() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|_, request| {
        if request.is("GET", "/v1/templates/tpl-far/revisions")
            || request.is("GET", "/v1/templates/tpl-never/revisions")
        {
            return reply(200, json!({"items": [], "nextCursor": null}));
        }
        assert!(request.is("GET", "/v1/templates"), "{request:?}");
        let page: usize = request
            .target
            .split("cursor=p")
            .nth(1)
            .map_or(0, |n| n.parse().unwrap());
        let mut items = vec![template_row(&format!("tpl-{page}"))];
        if page == 14 {
            items.push(template_row("tpl-far"));
        }
        reply(
            200,
            json!({"items": items, "nextCursor": format!("p{}", page + 1)}),
        )
    });
    save_login(tmp.path(), &server.url, &sdk_key('V'));
    let out = wssp(tmp.path(), &["template", "get", "tpl-far", "--json"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["template"]["id"], "tpl-far");
    // Never found in an endless list: a distinct error, not a not-found.
    let out = wssp(tmp.path(), &["template", "get", "tpl-never"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("searched 101 templates without finding template `tpl-never`"),
        "{}",
        text(&out.stderr)
    );
    // The list ending without it is a plain not-found.
    let end = Server::new(|_, request| {
        if request.is("GET", "/v1/templates/tpl-gone/revisions") {
            return reply(200, json!({"items": [], "nextCursor": null}));
        }
        reply(
            200,
            json!({"items": [template_row("tpl-a")], "nextCursor": null}),
        )
    });
    let tmp = tempfile::tempdir().unwrap();
    save_login(tmp.path(), &end.url, &sdk_key('W'));
    let out = wssp(tmp.path(), &["template", "get", "tpl-gone"]);
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
}

#[test]
fn files_write_refuses_a_reservation_with_another_chunk_size() {
    let tmp = tempfile::tempdir().unwrap();
    const TRANSFER: &str = "00000000-0000-4000-8000-000000000002";
    let server = Server::new(|_, request| {
        if request.is("POST", "/v1/transfers") {
            return reply(
                201,
                json!({"id":TRANSFER,"chunkBytes":4096,"receivedBytes":0}),
            );
        }
        if request.is("DELETE", &format!("/v1/transfers/{TRANSFER}")) {
            return reply(200, json!({}));
        }
        panic!("unexpected request {request:?}");
    });
    save_login(tmp.path(), &server.url, &sdk_key('X'));
    let source = tmp.path().join("in.txt");
    fs::write(&source, b"some bytes").unwrap();
    let out = wssp(
        tmp.path(),
        &[
            "sandbox",
            "files",
            "write",
            "sbx-1",
            "/home/user/in.txt",
            "--from",
            source.to_str().unwrap(),
        ],
    );
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("chunk size 4096"),
        "{}",
        text(&out.stderr)
    );
    let requests = server.requests();
    assert!(!requests.iter().any(|r| r.method == "PUT"));
    assert!(requests.iter().any(|r| r.method == "DELETE"));
}

#[test]
fn user_dir_override_never_overlaps_host_dirs_and_is_never_chmodded() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let server = Server::new(|_, request| panic!("unexpected request {request:?}"));
    for dir in [
        root.join("data"),
        root.join("config/nested"),
        root.to_path_buf(),
        root.join("data/user/../other"),
    ] {
        let mut cmd = command(root, &["login", "--server", &server.url]);
        cmd.env("WSSP_USER_DIR", &dir);
        let out = run(cmd);
        assert_eq!(out.status.code(), Some(2), "{dir:?}: {}", text(&out.stderr));
        assert!(text(&out.stderr).contains("overlaps the host"), "{dir:?}");
    }
    assert!(server.requests().is_empty());
    // An existing override is used as it is: refused while group or other
    // writable, never chmodded.
    let other = tempfile::tempdir().unwrap();
    let shared = other.path().join("shared");
    fs::create_dir(&shared).unwrap();
    write_login(&shared, &server.url, &sdk_key('N'), "key-1");
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    let whoami = |dir: &Path| {
        let mut cmd = command(root, &["whoami", "--offline"]);
        cmd.env("WSSP_USER_DIR", dir);
        run(cmd)
    };
    let out = whoami(&shared);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("writable by group or others"));
    assert_eq!(mode(&shared), 0o777);
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o750)).unwrap();
    let out = whoami(&shared);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(mode(&shared), 0o750);
    // Publishing a new login into the existing 0750 override keeps its mode.
    let secret = sdk_key('Y');
    let minted_secret = secret.clone();
    let issuer = Server::new(move |i, _| match i {
        0 => reply(200, issued(600, 1)),
        _ => reply(200, minted(&minted_secret)),
    });
    let mut cmd = command(root, &["login", "--server", &issuer.url]);
    cmd.env("WSSP_USER_DIR", &shared);
    let out = run(cmd);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(mode(&shared), 0o750);
    assert_eq!(mode(&shared.join("login.json")), 0o600);
    let saved: Value =
        serde_json::from_slice(&fs::read(shared.join("login.json")).unwrap()).unwrap();
    assert_eq!(saved["secret"], secret);
    // The default location given explicitly is not an overlap.
    save_login(root, &server.url, &sdk_key('N'));
    let out = whoami(&root.join("data/user"));
    assert!(out.status.success(), "{}", text(&out.stderr));
}

#[test]
fn user_dir_override_resolves_symlinks_before_parent_components() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let child = root.join("data/child");
    fs::create_dir_all(&child).unwrap();
    let safe = tempfile::tempdir().unwrap();
    let link = safe.path().join("link");
    std::os::unix::fs::symlink(&child, &link).unwrap();
    // `link/..` is `<data>`, not the directory holding the link.
    let dir = link.join("..");
    for args in [vec!["whoami", "--offline"], vec!["logout"]] {
        let mut cmd = command(root, &args);
        cmd.env("WSSP_USER_DIR", &dir);
        let out = run(cmd);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?}: {}",
            text(&out.stderr)
        );
        assert!(
            text(&out.stderr).contains("overlaps the host data"),
            "{}",
            text(&out.stderr)
        );
    }
    assert!(!root.join("data/login.lock").exists());
    assert!(!safe.path().join("login.lock").exists());
}

#[test]
fn a_symlinked_default_user_dir_is_refused_and_never_sweeps_host_staging_files() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let server = Server::new(|_, request| panic!("unexpected request {request:?}"));
    let data = root.join("data");
    fs::create_dir_all(&data).unwrap();
    // An abandoned host staging file the host store's own sweep owns.
    let staging = data.join(format!(".wssp-staging-{}.tmp", "ab".repeat(16)));
    fs::write(&staging, b"host staging").unwrap();
    std::os::unix::fs::symlink(".", data.join("user")).unwrap();
    for given in [None, Some(data.clone()), Some(data.join("user"))] {
        for args in [
            vec!["whoami", "--offline"],
            vec!["logout", "--local"],
            vec!["login", "--server", server.url.as_str()],
        ] {
            let mut cmd = command(root, &args);
            if let Some(dir) = &given {
                cmd.env("WSSP_USER_DIR", dir);
            }
            let out = run(cmd);
            assert_eq!(
                out.status.code(),
                Some(2),
                "{given:?} {args:?}: {}",
                text(&out.stderr)
            );
            assert!(
                text(&out.stderr).contains("overlaps the host data"),
                "{}",
                text(&out.stderr)
            );
        }
    }
    assert!(server.requests().is_empty());
    assert_eq!(fs::read(&staging).unwrap(), b"host staging");
    assert!(!data.join("login.lock").exists());
    // A plain default directory works and the user sweep still leaves host
    // staging names alone.
    fs::remove_file(data.join("user")).unwrap();
    save_login(root, &server.url, &sdk_key('P'));
    let foreign = data
        .join("user")
        .join(format!(".wssp-staging-{}.tmp", "cd".repeat(16)));
    fs::write(&foreign, b"not the user store's").unwrap();
    let out = wssp(root, &["whoami", "--offline"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).contains("laptop"),
        "{}",
        text(&out.stdout)
    );
    assert!(foreign.exists());
    assert_eq!(fs::read(&staging).unwrap(), b"host staging");
}

#[test]
fn exec_interrupted_while_its_output_is_blocked_cancels_and_exits_130() {
    let tmp = tempfile::tempdir().unwrap();
    let pages = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let served = pages.clone();
    let chunk = vec![b'x'; 64 * 1024];
    let server = Server::new(move |_, request| {
        if request.is("POST", "/v1/sandboxes/sbx-1/commands") {
            return reply(
                202,
                json!({"operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"}),
            );
        }
        if request.is("GET", "/v1/operations/op-1/output") {
            // A command that keeps printing a lot and never completes.
            let n = served.fetch_add(1, Ordering::SeqCst);
            return reply(
                200,
                output_page_at(n * chunk.len(), &[("stdout", &chunk)], None, false),
            );
        }
        if request.is("POST", "/v1/operations/op-1/cancel") {
            return reply(
                202,
                json!({"operationId":"op-2","state":"QUEUED","location":"/v1/operations/op-2"}),
            );
        }
        panic!("unexpected request {request:?}");
    });
    save_login(tmp.path(), &server.url, &sdk_key('B'));
    let mut cmd = command(tmp.path(), &exec_args());
    let mut child = ManagedChild::spawn(&mut cmd).unwrap();
    // stdout is a pipe nobody reads: the writer blocks once it is full.
    let unread = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let stderr = thread::spawn(move || {
        let mut bytes = Vec::new();
        stderr.read_to_end(&mut bytes).unwrap();
        bytes
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    // More pages than the pipe buffer and the event queue hold.
    while pages.load(Ordering::SeqCst) < 4 {
        assert!(Instant::now() < deadline, "the CLI never streamed");
        thread::sleep(Duration::from_millis(10));
    }
    thread::sleep(Duration::from_millis(300));
    assert!(child.try_wait().unwrap().is_none(), "the CLI exited early");
    let interrupted = Instant::now();
    child.signal(sandbox_runtime::ChildSignal::SIGINT).unwrap();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            interrupted.elapsed() < Duration::from_secs(8),
            "Ctrl-C did not end a CLI blocked on its output"
        );
        thread::sleep(Duration::from_millis(10));
    };
    drop(unread);
    let stderr = text(&stderr.join().unwrap());
    assert_eq!(status.code(), Some(130), "{stderr}");
    assert!(
        stderr.contains("cancellation of operation `op-1` was requested"),
        "{stderr}"
    );
    let cancels = server
        .requests()
        .iter()
        .filter(|r| r.is("POST", "/v1/operations/op-1/cancel"))
        .count();
    assert_eq!(cancels, 1);
}

#[test]
fn login_json_on_an_enrolled_host_keeps_a_failure_to_one_json_line() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("data")).unwrap();
    fs::write(root.join("data/device-auth.json"), b"{}").unwrap();
    let server = Server::new(|_, request| panic!("unexpected request {request:?}"));
    let missing = root.join("missing-ca.pem");
    let out = wssp(
        root,
        &[
            "login",
            "--server",
            &server.url,
            "--ca-file",
            missing.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(!out.status.success());
    assert!(out.stdout.is_empty(), "{}", text(&out.stdout));
    let stderr = text(&out.stderr);
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    let line: Value = serde_json::from_str(stderr.trim_end()).unwrap();
    assert!(line["error"]["code"].is_string(), "{line}");
    assert!(!stderr.contains("enrolled wssp host"), "{stderr}");
    assert!(server.requests().is_empty());
    // A success carries the warning in the JSON object, not on stderr.
    let secret = sdk_key('W');
    let minted_secret = secret.clone();
    let issuer = Server::new(move |i, _| match i {
        0 => reply(200, issued(600, 1)),
        _ => reply(200, minted(&minted_secret)),
    });
    let out = wssp(root, &["login", "--server", &issuer.url, "--json"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
    let last: Value = serde_json::from_str(text(&out.stdout).lines().last().unwrap()).unwrap();
    let warnings = last["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1, "{last}");
    assert!(
        warnings[0]
            .as_str()
            .unwrap()
            .contains("this machine is an enrolled wssp host"),
        "{last}"
    );
    assert_no_secret(&out, &secret);
}

#[test]
fn logout_does_not_hold_the_login_lock_across_revocation() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let release = Arc::new(AtomicBool::new(false));
    let released = release.clone();
    let server = Server::new(move |_, request| {
        assert!(request.is("DELETE", "/v1/key"), "{request:?}");
        let deadline = Instant::now() + Duration::from_secs(25);
        while !released.load(Ordering::SeqCst) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        reply(200, json!({"id":"key-1","revoked":true}))
    });
    save_login(&root, &server.url, &sdk_key('O'));
    let logout_root = root.clone();
    let logout = thread::spawn(move || wssp(&logout_root, &["logout", "--yes", "--json"]));
    let deadline = Instant::now() + Duration::from_secs(20);
    while server.requests().is_empty() {
        assert!(Instant::now() < deadline, "logout never revoked");
        thread::sleep(Duration::from_millis(10));
    }
    // The revocation is in flight: another user command still reads the login.
    let out = wssp(&root, &["whoami", "--offline", "--json"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(!logout.is_finished(), "the revocation was not held");
    // A login saved meanwhile is a different key: logout keeps it.
    write_login(&root.join("data/user"), &server.url, &sdk_key('P'), "key-2");
    release.store(true, Ordering::SeqCst);
    let out = logout.join().unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["serverRevocation"], "revoked");
    assert_eq!(body["removed"], false);
    let saved: Value = serde_json::from_slice(&fs::read(login_file(&root)).unwrap()).unwrap();
    assert_eq!(saved["keyId"], "key-2");
}

#[test]
fn a_tls_failure_is_not_retried() {
    let tmp = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let (count, done) = (accepted.clone(), stop.clone());
    // Answers the TLS client hello with plain HTTP: a TLS failure, not a
    // dropped connection.
    let handle = thread::spawn(move || {
        while !done.load(Ordering::SeqCst) {
            let mut stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(_) => {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
            };
            count.fetch_add(1, Ordering::SeqCst);
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buffer = [0; 4096];
            let _ = stream.read(&mut buffer);
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
            while matches!(stream.read(&mut buffer), Ok(n) if n > 0) {}
        }
    });
    save_login(
        tmp.path(),
        &format!("https://127.0.0.1:{port}"),
        &sdk_key('Q'),
    );
    let started = Instant::now();
    let out = wssp(tmp.path(), &["sandbox", "stop", "sbx-1"]);
    let elapsed = started.elapsed();
    stop.store(true, Ordering::SeqCst);
    handle.join().unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert_eq!(accepted.load(Ordering::SeqCst), 1, "retried");
    assert!(elapsed < Duration::from_secs(15), "{elapsed:?}");
}

/// `cmd` run under `sh` with `umask` set first.
fn under_umask(cmd: &Command, mask: &str) -> Command {
    let mut wrapped = Command::new("sh");
    wrapped
        .arg("-c")
        .arg(format!("umask {mask} && exec \"$0\" \"$@\""))
        .arg(cmd.get_program())
        .args(cmd.get_args());
    for (name, value) in cmd.get_envs() {
        match value {
            Some(value) => wrapped.env(name, value),
            None => wrapped.env_remove(name),
        };
    }
    wrapped
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    wrapped
}

#[test]
fn files_read_output_never_widens_an_existing_file_and_new_files_follow_the_umask() {
    const CONTENT: &str = "downloaded\n";
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let server = Server::new(|_, request| {
        if request.is("POST", "/v1/sandboxes/sbx-1/files/download") {
            reply(
                202,
                json!({"operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"}),
            )
        } else if request.is("GET", "/v1/operations/op-1") {
            reply(
                200,
                json!({"id":"op-1","state":"SUCCEEDED","outcome":"succeeded"}),
            )
        } else if request.is("GET", "/v1/operations/op-1/content") {
            let sha = ring::digest::digest(&ring::digest::SHA256, CONTENT.as_bytes());
            let etag = sha
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            Reply {
                status: 200,
                body: CONTENT.to_owned(),
                headers: vec![("ETag".into(), format!("\"{etag}\""))],
            }
        } else {
            panic!("unexpected request {request:?}")
        }
    });
    save_login(root, &server.url, &sdk_key('R'));
    let read = |target: &Path, mask: &str| {
        let target = target.to_str().unwrap();
        let cmd = command(
            root,
            &[
                "sandbox", "files", "read", "sbx-1", "/etc/x", "--output", target,
            ],
        );
        run(under_umask(&cmd, mask))
    };
    // Overwriting an existing 0600 file keeps 0600, even under umask 022.
    let secret = root.join("secret");
    fs::write(&secret, "old").unwrap();
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
    let out = read(&secret, "022");
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(fs::read_to_string(&secret).unwrap(), CONTENT);
    assert_eq!(mode(&secret), 0o600);
    // A new file is 0666 less the umask.
    for (mask, expected) in [("022", 0o644), ("077", 0o600), ("027", 0o640)] {
        let fresh = root.join(format!("fresh-{mask}"));
        let out = read(&fresh, mask);
        assert!(out.status.success(), "{}", text(&out.stderr));
        assert_eq!(fs::read_to_string(&fresh).unwrap(), CONTENT);
        assert_eq!(mode(&fresh), expected, "umask {mask}");
    }
}

#[test]
fn files_write_resolves_a_sandbox_name_and_spools_a_fifo_like_stdin() {
    let tmp = tempfile::tempdir().unwrap();
    let fifo = tmp.path().join("pipe");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    const TRANSFER: &str = "00000000-0000-4000-8000-000000000001";
    let server = Server::new(|_, request| {
        if request.is("POST", "/v1/transfers") {
            if request.json()["sandboxId"] == "quiet-otter" {
                return api_error(404, "NOT_FOUND", "Sandbox not found.", None);
            }
            assert_eq!(request.json()["sandboxId"], "sbx-1", "{request:?}");
            assert_eq!(request.json()["totalBytes"], 10, "{request:?}");
            return reply(
                201,
                json!({"id":TRANSFER,"chunkBytes":1_048_576,"receivedBytes":0}),
            );
        }
        if request.is("GET", "/v1/sandboxes") {
            return reply(
                200,
                json!({"items":[{"id":"sbx-1","name":"quiet-otter"}],"nextCursor":null}),
            );
        }
        if request.is("PUT", &format!("/v1/transfers/{TRANSFER}")) {
            assert_eq!(request.body, "fifo bytes");
            return reply(200, json!({"receivedBytes":10}));
        }
        if request.is("POST", &format!("/v1/transfers/{TRANSFER}/commit")) {
            return reply(
                202,
                json!({"operationId":"op-9","state":"QUEUED","location":"/v1/operations/op-9"}),
            );
        }
        if request.is("GET", "/v1/operations/op-9") {
            return reply(
                200,
                json!({"id":"op-9","state":"SUCCEEDED","outcome":"succeeded"}),
            );
        }
        panic!("unexpected request {request:?}");
    });
    save_login(tmp.path(), &server.url, &sdk_key('R'));
    let writer_fifo = fifo.clone();
    let writer = thread::spawn(move || {
        fs::OpenOptions::new()
            .write(true)
            .open(writer_fifo)
            .unwrap()
            .write_all(b"fifo bytes")
            .unwrap();
    });
    let out = wssp(
        tmp.path(),
        &[
            "sandbox",
            "files",
            "write",
            "quiet-otter",
            "/home/user/in.txt",
            "--from",
            fifo.to_str().unwrap(),
            "--json",
        ],
    );
    writer.join().unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["bytes"], 10);
}

#[test]
fn files_write_replays_a_lost_chunk_ack_and_accepts_a_complete_cursor() {
    const TRANSFER: &str = "00000000-0000-4000-8000-000000000001";
    const CONTENT: &str = "upload";
    for received in [0, CONTENT.len()] {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("input");
        fs::write(&source, CONTENT).unwrap();
        let server = Server::new(move |i, request| {
            if request.is("POST", "/v1/transfers") {
                return reply(
                    201,
                    json!({"id":TRANSFER,"chunkBytes":1_048_576,"receivedBytes":received}),
                );
            }
            if request.is("PUT", &format!("/v1/transfers/{TRANSFER}")) {
                assert_eq!(request.header("content-range"), Some("bytes 0-5/6"));
                assert_eq!(request.body, CONTENT);
                if i == 1 {
                    return Reply {
                        status: 200,
                        body: "{".into(),
                        headers: vec![("Content-Length".into(), "20".into())],
                    };
                }
                return reply(200, json!({"receivedBytes":CONTENT.len()}));
            }
            if request.is("POST", &format!("/v1/transfers/{TRANSFER}/commit")) {
                let sha = ring::digest::digest(&ring::digest::SHA256, CONTENT.as_bytes());
                assert_eq!(request.json()["sha256"], wssp::api::hex(sha.as_ref()));
                return reply(
                    202,
                    json!({"operationId":"op-9","state":"QUEUED","location":"/v1/operations/op-9"}),
                );
            }
            assert!(request.is("GET", "/v1/operations/op-9"));
            reply(200, json!({"state":"SUCCEEDED","outcome":"succeeded"}))
        });
        save_login(tmp.path(), &server.url, &sdk_key('U'));
        let out = wssp(
            tmp.path(),
            &[
                "sandbox",
                "files",
                "write",
                "sbx-1",
                "/tmp/file",
                "--from",
                source.to_str().unwrap(),
            ],
        );
        assert!(out.status.success(), "{}", text(&out.stderr));
        let chunks = server
            .requests()
            .into_iter()
            .filter(|req| req.method == "PUT")
            .count();
        assert_eq!(chunks, if received == 0 { 2 } else { 0 });
    }
}

#[test]
fn files_write_keeps_the_original_target_after_an_uncertain_reservation() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("input");
    fs::write(&source, b"upload").unwrap();
    let server = Server::new(|attempt, request| {
        assert!(request.is("POST", "/v1/transfers"), "{request:?}");
        assert_eq!(request.json()["sandboxId"], "quiet-otter");
        if attempt == 0 {
            return api_error(503, "SERVICE_UNAVAILABLE", "Try again.", None);
        }
        api_error(404, "NOT_FOUND", "Sandbox not found.", None)
    });
    save_login(tmp.path(), &server.url, &sdk_key('R'));
    let out = wssp(
        tmp.path(),
        &[
            "sandbox",
            "files",
            "write",
            "quiet-otter",
            "/home/user/input",
            "--from",
            source.to_str().unwrap(),
        ],
    );
    assert!(!out.status.success());
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    let key = requests[0].header("idempotency-key").unwrap();
    assert_eq!(requests[1].header("idempotency-key"), Some(key));
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("an earlier submission may have been accepted"),
        "{stderr}"
    );
    assert!(stderr.contains(key), "{stderr}");
}

fn help(root: &Path, args: &[&str]) -> String {
    let out = wssp(root, args);
    assert!(out.status.success());
    text(&out.stdout)
}

fn top_level_commands(help: &str) -> Vec<String> {
    help.split("Commands:\n")
        .nth(1)
        .unwrap_or("")
        .lines()
        .take_while(|line| !line.trim().is_empty())
        .filter(|line| line.starts_with("  ") && !line.starts_with("   "))
        .filter_map(|line| line.split_whitespace().next().map(str::to_owned))
        .collect()
}

#[test]
fn help_lists_user_commands_first_whether_or_not_this_is_a_host() {
    let plain = tempfile::tempdir().unwrap();
    let host = tempfile::tempdir().unwrap();
    fs::create_dir_all(host.path().join("data")).unwrap();
    fs::write(host.path().join("data/device-auth.json"), "{}").unwrap();
    let mut order = vec![
        "login",
        "logout",
        "whoami",
        "sandbox",
        "template",
        "pool",
        "credentials",
    ];
    if cfg!(feature = "ssh") {
        order.extend(["ssh", "ssh-config"]);
    }
    order.extend(["host", "completions", "help"]);
    for root in [plain.path(), host.path()] {
        let top = help(root, &["--help"]);
        assert_eq!(top_level_commands(&top), order, "{top}");
        let sandbox = help(root, &["sandbox", "--help"]);
        for sub in [
            "create", "capture", "list", "get", "exec", "ps", "logs", "stop", "start", "destroy",
            "files", "ports",
        ] {
            assert!(
                top_level_commands(&sandbox).contains(&sub.to_owned()),
                "{sub}"
            );
        }
        let template = help(root, &["template", "--help"]);
        assert_eq!(
            top_level_commands(&template),
            [
                "list", "get", "create", "builds", "archive", "retire", "tag", "delete", "help"
            ]
        );
    }
    let not_enrolled = help(plain.path(), &["--help"]);
    let enrolled = help(host.path(), &["--help"]);
    if cfg!(target_os = "linux") {
        assert!(not_enrolled.contains("not enrolled here"));
        assert!(!enrolled.contains("not enrolled here"));
    } else {
        // Hosts are Linux-only: `host` says so, enrolled or not.
        for top in [&not_enrolled, &enrolled] {
            // clap wraps the `about` at the terminal width.
            let flat = top.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(flat.contains("Linux only in this version"), "{top}");
            assert!(!top.contains("not enrolled here"), "{top}");
        }
    }
}

#[test]
fn completions_include_the_user_commands() {
    let tmp = tempfile::tempdir().unwrap();
    let bash = help(tmp.path(), &["completions", "bash"]);
    for path in [
        "wssp__subcmd__login",
        "wssp__subcmd__logout",
        "wssp__subcmd__whoami",
        "wssp__subcmd__sandbox__subcmd__exec",
        "wssp__subcmd__sandbox__subcmd__files__subcmd__write",
        "wssp__subcmd__sandbox__subcmd__ports__subcmd__link",
        "wssp__subcmd__template__subcmd__get",
    ] {
        assert!(bash.contains(path), "{path}");
    }
    let zsh = help(tmp.path(), &["completions", "zsh"]);
    assert!(zsh.contains("whoami") && zsh.contains("sandbox"));
}

#[test]
fn a_symlinked_user_lock_or_login_file_is_refused_and_the_host_lock_is_untouched() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let server = Server::new(|_, request| panic!("unexpected request {request:?}"));
    save_login(root, &server.url, &sdk_key('L'));
    let host_lock = root.join("data/auth.lock");
    fs::write(&host_lock, b"host lock").unwrap();
    fs::set_permissions(&host_lock, fs::Permissions::from_mode(0o640)).unwrap();
    let lock = root.join("data/user/login.lock");
    std::os::unix::fs::symlink("../auth.lock", &lock).unwrap();
    for args in [vec!["whoami", "--offline"], vec!["logout", "--local"]] {
        let out = wssp(root, &args);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{args:?}: {}",
            text(&out.stderr)
        );
        assert!(
            text(&out.stderr).contains("symlink"),
            "{}",
            text(&out.stderr)
        );
        // While another process holds the host lock it must stay lockable.
        let held = fs::File::open(&host_lock).unwrap();
        held.try_lock().unwrap();
        drop(held);
    }
    assert_eq!(fs::read(&host_lock).unwrap(), b"host lock");
    assert_eq!(mode(&host_lock), 0o640);
    assert!(login_file(root).exists());
    // A symlinked login file is never followed either.
    fs::remove_file(&lock).unwrap();
    let elsewhere = root.join("elsewhere.json");
    fs::rename(login_file(root), &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, login_file(root)).unwrap();
    let out = wssp(root, &["whoami", "--offline"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("symlink"),
        "{}",
        text(&out.stderr)
    );
    assert!(server.requests().is_empty());
}

#[test]
fn a_hard_linked_user_lock_is_refused_and_the_host_lock_is_untouched() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let server = Server::new(|_, request| panic!("unexpected request {request:?}"));
    save_login(root, &server.url, &sdk_key('H'));
    let host_lock = root.join("data/auth.lock");
    fs::write(&host_lock, b"host lock").unwrap();
    let lock = root.join("data/user/login.lock");
    let _ = fs::remove_file(&lock);
    fs::hard_link(&host_lock, &lock).unwrap();
    let out = wssp(root, &["whoami", "--offline"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("hard links"),
        "{}",
        text(&out.stderr)
    );
    let held = fs::File::open(&host_lock).unwrap();
    held.try_lock().unwrap();
    drop(held);
    assert_eq!(fs::read(&host_lock).unwrap(), b"host lock");
    assert!(server.requests().is_empty());
}

#[test]
fn a_default_user_dir_symlinked_outside_the_data_dir_is_refused_and_never_chmodded() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let server = Server::new(|_, request| panic!("unexpected request {request:?}"));
    let outside = root.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o755)).unwrap();
    write_login(&outside, &server.url, &sdk_key('O'), "key-1");
    fs::create_dir_all(root.join("data")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("data/user")).unwrap();
    for args in [
        vec!["whoami", "--offline"],
        vec!["logout", "--local"],
        vec!["login", "--server", server.url.as_str()],
    ] {
        let out = wssp(root, &args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?}: {}",
            text(&out.stderr)
        );
        assert!(
            text(&out.stderr).contains("must be a real directory"),
            "{}",
            text(&out.stderr)
        );
    }
    assert_eq!(mode(&outside), 0o755);
    assert!(!outside.join("login.lock").exists());
    assert!(outside.join("login.json").exists());
    assert!(server.requests().is_empty());
}

#[test]
fn list_next_page_hints_repeat_every_bound_option() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|_, request| {
        assert!(request.is("GET", "/v1/sandboxes"), "{request:?}");
        reply(200, json!({"items":[],"nextCursor":"c 1'x"}))
    });
    save_login(tmp.path(), &server.url, &sdk_key('N'));
    let out = wssp(
        tmp.path(),
        &["sandbox", "list", "--state", "stopped", "--limit", "5"],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).contains(
            "next page: wssp sandbox list --state STOPPED --limit 5 --cursor 'c 1'\\''x'"
        ),
        "{}",
        text(&out.stdout)
    );
}

#[test]
fn json_usage_errors_of_user_commands_are_one_json_line_and_exit_2() {
    let tmp = tempfile::tempdir().unwrap();
    let out = wssp(tmp.path(), &["sandbox", "list", "--json", "--limit", "0"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = text(&out.stderr);
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    let line: Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(line["error"]["code"], "usage");
    assert_eq!(line["error"]["status"], Value::Null);
    assert!(
        line["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--limit"),
        "{stderr}"
    );
    // Without `--json`, clap's own text; `--help` stays help on stdout.
    let out = wssp(tmp.path(), &["sandbox", "list", "--limit", "0"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        text(&out.stderr).starts_with("error: "),
        "{}",
        text(&out.stderr)
    );
    let out = wssp(tmp.path(), &["sandbox", "list", "--json", "--help"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(text(&out.stdout).contains("Usage"), "{}", text(&out.stdout));
    assert!(out.stderr.is_empty());
}

/// A missing required argument (here the `--pool`/`--host` choice) is named
/// in full in both modes: clap lists it on the lines below its message, and
/// the one JSON line must keep them.
#[test]
fn a_missing_placement_is_named_in_text_and_json() {
    let tmp = tempfile::tempdir().unwrap();
    let out = wssp(
        tmp.path(),
        &["sandbox", "create", "--template", "tpl", "--json"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = text(&out.stderr);
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    let line: Value = serde_json::from_str(stderr.trim()).unwrap();
    assert_eq!(line["error"]["code"], "usage");
    let message = line["error"]["message"].as_str().unwrap();
    assert!(
        message.starts_with("the following required arguments were not provided: --pool <ID>"),
        "{message}"
    );
    assert!(
        message.contains("; usage: wssp sandbox create"),
        "{message}"
    );
    // A long echoed value never pushes the usage out of the one JSON line.
    let long = "9".repeat(3000);
    let out = wssp(
        tmp.path(),
        &[
            "sandbox",
            "create",
            "--template",
            "tpl",
            "--pool",
            "p",
            "--timeout",
            &long,
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(2));
    let line: Value = serde_json::from_slice(&out.stderr).unwrap();
    let message = line["error"]["message"].as_str().unwrap();
    assert!(message.len() < 1024, "{}", message.len());
    assert_eq!(
        message,
        format!(
            "invalid value '{}…' for '--timeout <DUR>': needs a unit: ms, s, m, h or d",
            "9".repeat(64)
        )
    );
    let out = wssp(tmp.path(), &["sandbox", "create", "--template", "tpl"]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = text(&out.stderr);
    assert!(stderr.contains("not provided:\n  --pool <ID>"), "{stderr}");
}

#[test]
fn login_survives_non_envelope_retries_and_keeps_json_output_clean() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let secret = sdk_key('R');
    let minted_secret = secret.clone();
    let server = Server::new(move |i, _| match i {
        0 => Reply {
            status: 429,
            body: r#"{"error":"Too many attempts. Please wait a moment and try again."}"#.into(),
            headers: vec![("Retry-After".into(), "2".into())],
        },
        1 => reply(200, issued(120, 1)),
        2 => Reply {
            status: 429,
            body: r#"{"error":"Too many attempts. Please wait a moment and try again."}"#.into(),
            headers: vec![("Retry-After".into(), "5".into())],
        },
        3 => Reply {
            status: 429,
            body: "<html>rate limited</html>".into(),
            headers: Vec::new(),
        },
        4 => Reply {
            status: 503,
            body: "<html>gateway unavailable</html>".into(),
            headers: vec![("Retry-After".into(), "6".into())],
        },
        5 => Reply {
            status: 503,
            body: "x".repeat(65 * 1024),
            headers: Vec::new(),
        },
        _ => reply(200, minted(&minted_secret)),
    });
    let out = wssp(root, &["login", "--server", &server.url, "--json"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
    assert_eq!(server.requests().len(), 7);
    assert_eq!(sleeps(root), [2, 1, 5, 2, 6, 4]);
    assert!(login_file(root).exists());
}

#[test]
fn login_reports_a_retry_and_does_not_poll_past_expiry() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|i, _| match i {
        0 => reply(200, issued(120, 1)),
        1 => Reply {
            status: 429,
            body: String::new(),
            headers: vec![("Retry-After".into(), "3".into())],
        },
        2 => Reply {
            status: 503,
            body: "<html>gateway unavailable</html>".into(),
            headers: vec![("Retry-After".into(), "180".into())],
        },
        _ => panic!("must stop polling at the device code deadline"),
    });
    let out = wssp(tmp.path(), &["login", "--server", &server.url]);
    let stderr = text(&out.stderr);
    assert!(!out.status.success());
    assert!(
        stderr.contains("rate limiting requests (HTTP 429); retrying in 3 s"),
        "{stderr}"
    );
    assert!(
        stderr.contains("temporarily unavailable (HTTP 503)"),
        "{stderr}"
    );
    assert!(
        stderr.contains("start a new device authorization"),
        "{stderr}"
    );
    assert!(!stderr.contains("<html>"), "{stderr}");
    assert_eq!(sleeps(tmp.path()), [1, 3]);
    assert_eq!(server.requests().len(), 3);
    assert!(!login_file(tmp.path()).exists());
}

#[test]
fn login_reports_non_json_terminal_errors_by_status() {
    for during_exchange in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(move |i, _| {
            if during_exchange && i == 0 {
                return reply(200, issued(120, 1));
            }
            Reply {
                status: 502,
                body: "<html>unexpected reverse proxy page</html>".into(),
                headers: Vec::new(),
            }
        });
        let out = wssp(tmp.path(), &["login", "--server", &server.url, "--json"]);
        let stderr = text(&out.stderr);
        let parsed: Value = serde_json::from_str(&stderr).unwrap();
        let message = parsed["error"]["message"].as_str().unwrap();
        assert!(!out.status.success());
        assert!(message.contains("HTTP 502"), "{message}");
        assert!(
            message.contains("again") || message.contains("new device authorization"),
            "{message}"
        );
        assert!(!message.contains("<html>"), "{message}");
        assert_eq!(server.requests().len(), if during_exchange { 2 } else { 1 });
        assert!(!login_file(tmp.path()).exists());
    }
}

#[test]
fn native_get_retries_non_envelope_429_and_bounds_oversized_retry_after() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|i, request| {
        assert!(request.is("GET", "/v1/sandboxes"), "{request:?}");
        if i == 0 {
            Reply {
                status: 429,
                body: r#"{"error":"Too many attempts. Please wait a moment and try again."}"#
                    .into(),
                headers: vec![("Retry-After".into(), "1".into())],
            }
        } else {
            reply(200, json!({"items": [], "nextCursor": null}))
        }
    });
    save_login(tmp.path(), &server.url, &sdk_key('Q'));
    let out = wssp(tmp.path(), &["sandbox", "list", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(server.requests().len(), 2);

    // An oversized Retry-After exceeds the retry window and fails promptly with exit 11.
    let tmp2 = tempfile::tempdir().unwrap();
    let server2 = Server::new(|_, _| Reply {
        status: 429,
        body: "<html>429 Too Many Requests</html>".into(),
        headers: vec![("Retry-After".into(), "300".into())],
    });
    save_login(tmp2.path(), &server2.url, &sdk_key('Q'));
    let started = Instant::now();
    let out = wssp(tmp2.path(), &["sandbox", "list"]);
    assert_eq!(out.status.code(), Some(11), "{}", text(&out.stderr));
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("rate limiting requests (HTTP 429)"),
        "{stderr}"
    );
    assert!(stderr.contains("server retry delay: 300 s"), "{stderr}");
    assert!(!stderr.contains("<html>"), "{stderr}");
    assert_eq!(server2.requests().len(), 1);
    assert!(started.elapsed() < Duration::from_secs(10));
}

fn pool_row() -> Value {
    json!({"id":"pool-1","slug":"shared","label":"Shared pool","owner":{"id":"owner-1","name":"Alice"},"memberCount":2,"share":{"maxVcpu":4,"maxMemoryMiB":8192,"maxDiskGiB":40},"disconnectGraceSeconds":60,"lease":{"maxTimeoutMs":300000,"timeoutZero":false}})
}

fn host_row() -> Value {
    json!({"id":"host-1","slug":"builder","label":"My builder","status":"ONLINE","draining":false,"egressGuard":{"ok":false,"reason":"guard_unavailable","leaseActive":false},"capacity":{"cpuCount":8,"memoryMiB":16384},"egressOpen":true,"openEgressForOthers":false,"guestSudoForOthers":true,"lastHeartbeatAt":"2026-12-01T00:00:00Z","agentAccess":{"owned":true,"hostCommands":false,"hostFiles":false}})
}

#[test]
fn pools_and_remote_hosts_list_get_human_json_without_host_state() {
    for (group, row) in [("pool", pool_row()), ("host", host_row())] {
        let tmp = tempfile::tempdir().unwrap();
        let result = row.clone();
        let list_path = format!("/v1/{group}s");
        let detail_path = format!("{list_path}/{}", row["id"].as_str().unwrap());
        let server = Server::new(move |_, request| {
            if request.is("GET", &list_path) {
                assert!(request.target.contains("limit="), "{request:?}");
                return reply(200, json!({"items":[result],"nextCursor":null}));
            }
            assert!(request.is("GET", &detail_path), "{request:?}");
            reply(200, result.clone())
        });
        save_login(tmp.path(), &server.url, &sdk_key('P'));
        for json in [false, true] {
            let mut args = vec![group, "list", "--limit", "5", "--cursor", "before"];
            if json {
                args.push("--json");
            }
            let out = wssp(tmp.path(), &args);
            assert!(out.status.success(), "{}", text(&out.stderr));
            assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
            if json {
                assert_eq!(
                    serde_json::from_slice::<Value>(&out.stdout).unwrap()["items"][0],
                    row
                );
            } else {
                let human = text(&out.stdout);
                for key in ["ID", "SLUG", "LABEL", row["label"].as_str().unwrap()] {
                    assert!(human.contains(key), "{human}");
                }
                let columns: &[&str] = if group == "pool" {
                    &["OWNER", "Alice"]
                } else {
                    &["STATUS", "DRAINING", "GUARD", "guard_unavailable"]
                };
                for column in columns {
                    assert!(human.contains(column), "{human}");
                }
            }
            let mut args = vec![group, "get", row["slug"].as_str().unwrap()];
            if json {
                args.push("--json");
            }
            let out = wssp(tmp.path(), &args);
            assert!(out.status.success(), "{}", text(&out.stderr));
            assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
            if json {
                assert_eq!(serde_json::from_slice::<Value>(&out.stdout).unwrap(), row);
            } else {
                let human = text(&out.stdout);
                let fields: &[&str] = if group == "pool" {
                    &[
                        "memberCount: 2",
                        "share:",
                        "disconnectGraceSeconds: 60",
                        "lease:",
                        "owner: Alice",
                    ]
                } else {
                    &[
                        "capacity:",
                        "egressOpen: true",
                        "openEgressForOthers: false",
                        "guestSudoForOthers: true",
                        "lastHeartbeatAt:",
                        "agentAccess:",
                        "GUARD: guard_unavailable, lease expired",
                    ]
                };
                for field in fields {
                    assert!(human.contains(field), "{human}");
                }
            }
        }
        assert!(!tmp.path().join("config").exists());
        assert!(!tmp.path().join("data/auth.lock").exists());
        assert!(!tmp.path().join("data/device-auth.json").exists());
        for request in server.requests() {
            assert_eq!(
                request.header("authorization"),
                Some(format!("Bearer {}", sdk_key('P')).as_str())
            );
        }
    }
}

#[test]
fn remote_host_guard_requires_an_active_lease_in_list_and_get() {
    for (ok, lease_active, reason, expected) in [
        (true, true, Value::Null, "ok"),
        (true, false, Value::Null, "lease expired"),
        (false, true, Value::Null, "not ok"),
        (false, false, Value::Null, "not ok, lease expired"),
        (false, true, json!("guard_unavailable"), "guard_unavailable"),
        (
            false,
            false,
            json!("guard_unavailable"),
            "guard_unavailable, lease expired",
        ),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let mut row = host_row();
        row["egressGuard"] = json!({"ok":ok,"leaseActive":lease_active,"reason":reason});
        let server = Server::new(move |_, request| {
            if request.is("GET", "/v1/hosts") {
                return reply(200, json!({"items":[row],"nextCursor":null}));
            }
            assert!(request.is("GET", "/v1/hosts/host-1"), "{request:?}");
            reply(200, row.clone())
        });
        save_login(tmp.path(), &server.url, &sdk_key('G'));
        for args in [vec!["host", "list"], vec!["host", "get", "host-1"]] {
            let out = wssp(tmp.path(), &args);
            assert!(out.status.success(), "{}", text(&out.stderr));
            assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
            let human = text(&out.stdout);
            if args[1] == "list" {
                assert!(
                    human
                        .lines()
                        .nth(1)
                        .unwrap()
                        .ends_with(&format!(" {expected}")),
                    "{human}"
                );
            } else {
                assert!(
                    human
                        .lines()
                        .any(|line| line == format!("GUARD: {expected}")),
                    "{human}"
                );
            }
        }
    }
}

#[test]
fn forbidden_discovery_preserves_literal_create_placement_and_template() {
    for placement in ["--pool", "--host"] {
        for selector in ["tpl-1", "ubuntu"] {
            let tmp = tempfile::tempdir().unwrap();
            let server = Server::new(move |_, request| {
                if request.is("GET", "/v1/pools")
                    || request.is("GET", "/v1/hosts")
                    || request.is("GET", "/v1/templates")
                {
                    return api_error(403, "FORBIDDEN", "missing discovery scope", None);
                }
                if request.is("GET", "/v1/operations/op-1") {
                    return reply(
                        200,
                        json!({"id":"op-1","sandboxId":"sbx-1","state":"QUEUED"}),
                    );
                }
                assert!(request.is("POST", "/v1/sandboxes"), "{request:?}");
                let body = request.json();
                assert_eq!(body["template"], selector);
                if placement == "--pool" {
                    assert_eq!(body["poolId"], "literal-id");
                    assert!(body.get("sandboxHostId").is_none());
                } else {
                    assert_eq!(body["sandboxHostId"], "literal-id");
                    assert!(body.get("poolId").is_none());
                }
                reply(
                    202,
                    json!({"operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"}),
                )
            });
            save_login(tmp.path(), &server.url, &sdk_key('F'));
            let out = wssp(
                tmp.path(),
                &[
                    "sandbox",
                    "create",
                    placement,
                    "literal-id",
                    "--template",
                    selector,
                    "--json",
                ],
            );
            assert!(out.status.success(), "{}", text(&out.stderr));
            assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
            assert_eq!(server.requests().len(), 4);
        }
    }
}

#[test]
fn forbidden_discovery_preserves_literal_get_routes() {
    for (group, row, detail_path) in [
        ("pool", pool_row(), "/v1/pools/pool-1"),
        ("host", host_row(), "/v1/hosts/host-1"),
        (
            "template",
            template_row("tpl-1"),
            "/v1/templates/tpl-1/revisions",
        ),
    ] {
        for json in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let id = row["id"].as_str().unwrap().to_owned();
            let list_path = format!("/v1/{group}s");
            let result = row.clone();
            let server = Server::new(move |_, request| {
                if request.is("GET", &list_path) {
                    // Bare HTTP errors must also retain their status for fallback.
                    return reply(403, Value::Null);
                }
                assert!(request.is("GET", detail_path), "{request:?}");
                reply(
                    200,
                    if group == "template" {
                        json!({"items":[{"id":"rev-1"}],"nextCursor":null})
                    } else {
                        result.clone()
                    },
                )
            });
            save_login(tmp.path(), &server.url, &sdk_key('F'));
            let mut args = vec![group, "get", &id];
            if json {
                args.push("--json");
            }
            let out = wssp(tmp.path(), &args);
            assert!(out.status.success(), "{}", text(&out.stderr));
            assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
            if json {
                let detail: Value = serde_json::from_slice(&out.stdout).unwrap();
                if group == "template" {
                    assert_eq!(detail["template"], json!({"id":id}));
                    assert_eq!(detail["revisions"][0]["id"], "rev-1");
                } else {
                    assert_eq!(detail, row);
                }
            } else {
                assert!(text(&out.stdout).contains(&format!("id: {id}")));
            }
            assert_eq!(server.requests().len(), 2);
        }
    }
}

#[test]
fn forbidden_discovery_preserves_literal_build_filter() {
    for json in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(|_, request| {
            if request.is("GET", "/v1/templates") {
                return api_error(403, "insufficient_scope", "missing templates:read", None);
            }
            assert!(request.is("GET", "/v1/template-builds"), "{request:?}");
            assert!(request.target.contains("templateId=tpl-1"), "{request:?}");
            reply(
                200,
                json!({"items":[build_row("FAILED", Value::Null)],"nextCursor":null}),
            )
        });
        save_login(tmp.path(), &server.url, &sdk_key('F'));
        let mut args = vec!["template", "builds", "--template", "tpl-1"];
        if json {
            args.push("--json");
        }
        let out = wssp(tmp.path(), &args);
        assert!(out.status.success(), "{}", text(&out.stderr));
        assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
        assert!(text(&out.stdout).contains("tpl-1"));
        assert_eq!(server.requests().len(), 2);
    }
}

#[test]
fn discovery_failures_other_than_forbidden_never_fall_back() {
    for args in [
        vec!["pool", "get", "same"],
        vec!["host", "get", "same"],
        vec!["template", "get", "same"],
        vec!["template", "builds", "--template", "same"],
        vec![
            "sandbox",
            "create",
            "--pool",
            "same",
            "--template",
            "revision/rev-1",
        ],
        vec![
            "sandbox",
            "create",
            "--host",
            "same",
            "--template",
            "revision/rev-1",
        ],
        vec![
            "sandbox",
            "create",
            "--template",
            "same",
            "--host",
            "host-1",
        ],
    ] {
        for failure in ["ambiguous", "missing", "no progress", "401", "404", "500"] {
            let tmp = tempfile::tempdir().unwrap();
            let template_create = args[0] == "sandbox" && args[2] == "--template";
            let server = Server::new(move |_, request| {
                if request.is("GET", "/v1/hosts")
                    && request.target.contains("limit=100")
                    && template_create
                {
                    return reply(200, json!({"items":[host_row()],"nextCursor":null}));
                }
                assert!(
                    request.is("GET", "/v1/pools")
                        || request.is("GET", "/v1/hosts")
                        || request.is("GET", "/v1/templates"),
                    "unexpected fallback: {request:?}"
                );
                match failure {
                    "ambiguous" => reply(
                        200,
                        json!({"items":[{"id":"a","slug":"same"},{"id":"b","slug":"same"}],"nextCursor":null}),
                    ),
                    "missing" => reply(200, json!({"items":[],"nextCursor":null})),
                    "no progress" => reply(200, json!({"items":[],"nextCursor":"again"})),
                    status => api_error(
                        status.parse().unwrap(),
                        "LOOKUP_ERROR",
                        "lookup failed",
                        None,
                    ),
                }
            });
            save_login(tmp.path(), &server.url, &sdk_key('F'));
            let out = wssp(tmp.path(), &args);
            let expected = match failure {
                "ambiguous" => 10,
                "missing" | "404" => 3,
                "401" => 7,
                _ => 1,
            };
            assert_eq!(
                out.status.code(),
                Some(expected),
                "{args:?} / {failure}: {}",
                text(&out.stderr)
            );
            if failure == "ambiguous" {
                assert!(text(&out.stderr).contains("is ambiguous"));
            }
        }
    }
}

#[test]
fn remote_hosts_ignore_broken_host_config_auth_and_lock() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|_, request| {
        if request.is("GET", "/v1/hosts") {
            reply(200, json!({"items":[host_row()],"nextCursor":null}))
        } else {
            assert!(request.is("GET", "/v1/hosts/host-1"));
            reply(200, host_row())
        }
    });
    save_login(tmp.path(), &server.url, &sdk_key('H'));
    fs::create_dir_all(tmp.path().join("config")).unwrap();
    fs::write(tmp.path().join("config/config.toml"), "invalid = [").unwrap();
    fs::write(tmp.path().join("data/device-auth.json"), "invalid").unwrap();
    fs::create_dir(tmp.path().join("data/auth.lock")).unwrap();
    for args in [
        vec!["host", "list", "--json"],
        vec!["host", "get", "host-1", "--json"],
    ] {
        let out = wssp(tmp.path(), &args);
        assert!(out.status.success(), "{}", text(&out.stderr));
        assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
    }
    assert_eq!(
        fs::read_to_string(tmp.path().join("data/device-auth.json")).unwrap(),
        "invalid"
    );
}

#[test]
fn sandbox_create_resolves_names_once_before_idempotent_retries_and_preserves_selectors() {
    for (placement, value, selector, expected) in [
        ("--pool", "shared", "Ubuntu", "template/tpl-1"),
        ("--host", " MY BUILDER ", "ubuntu:stable", "ubuntu:stable"),
        ("--host", "builder", "template/tpl-1", "template/tpl-1"),
        ("--pool", "shared", "revision/rev-1", "revision/rev-1"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let mutations = Arc::new(Mutex::new(Vec::<Request>::new()));
        let recorded = mutations.clone();
        let server = Server::new(move |_, request| {
            for (path, row) in [
                ("/v1/pools", pool_row()),
                ("/v1/hosts", host_row()),
                (
                    "/v1/templates",
                    json!({"id":"tpl-1","slug":"ubuntu","label":"Ubuntu"}),
                ),
            ] {
                if request.is("GET", path) {
                    assert!(
                        recorded.lock().unwrap().is_empty(),
                        "resolved again after POST"
                    );
                    assert!(request.target.contains("limit=100"));
                    return reply(200, json!({"items":[row],"nextCursor":null}));
                }
            }
            if request.is("POST", "/v1/sandboxes") {
                let mut mutations = recorded.lock().unwrap();
                mutations.push(request.clone());
                if mutations.len() == 1 {
                    let mut error = api_error(503, "SERVICE_UNAVAILABLE", "busy", None);
                    error.headers.push(("Retry-After".into(), "0".into()));
                    return error;
                }
                return reply(
                    202,
                    json!({"operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"}),
                );
            }
            assert!(request.is("GET", "/v1/operations/op-1"), "{request:?}");
            reply(
                200,
                json!({"id":"op-1","sandboxId":"sbx-1","state":"QUEUED"}),
            )
        });
        save_login(tmp.path(), &server.url, &sdk_key('C'));
        let mut args = vec![
            "sandbox",
            "create",
            placement,
            value,
            "--template",
            selector,
            "--json",
        ];
        if selector == "Ubuntu" {
            args.extend(["--port", "5173", "--port", "3000"]);
        }
        let out = wssp(tmp.path(), &args);
        assert!(out.status.success(), "{}", text(&out.stderr));
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap(),
            json!({"id":"sbx-1","sandboxId":"sbx-1","operationId":"op-1","state":"QUEUED"})
        );
        let mutations = mutations.lock().unwrap();
        assert_eq!(mutations.len(), 2);
        assert_eq!(mutations[0].body, mutations[1].body);
        assert_eq!(
            mutations[0].header("idempotency-key"),
            mutations[1].header("idempotency-key")
        );
        assert!(mutations[0].header("idempotency-key").is_some());
        let body = mutations[0].json();
        assert_eq!(body["template"], expected);
        if selector == "Ubuntu" {
            assert_eq!(body["network"], json!({"tunnelPorts":[3000,5173]}));
        } else {
            assert!(body.get("network").is_none());
        }
        if placement == "--pool" {
            assert_eq!(body["poolId"], "pool-1");
            assert!(body.get("sandboxHostId").is_none());
        } else {
            assert_eq!(body["sandboxHostId"], "host-1");
            assert!(body.get("poolId").is_none());
        }
        let template_reads = server
            .requests()
            .iter()
            .filter(|request| request.is("GET", "/v1/templates"))
            .count();
        assert_eq!(template_reads, usize::from(selector == "Ubuntu"));
    }
}

#[test]
fn sandbox_create_rejects_invalid_preview_ports_before_authentication() {
    let tmp = tempfile::tempdir().unwrap();
    for ports in [
        vec!["--port", "0"],
        vec!["--port", "65536"],
        vec!["--port", "3000", "--port", "3000"],
    ] {
        let mut args = vec![
            "sandbox",
            "create",
            "--host",
            "host-1",
            "--template",
            "revision/rev-1",
        ];
        args.extend(ports);
        let out = wssp(tmp.path(), &args);
        assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
        assert!(
            text(&out.stderr).contains("--port"),
            "{}",
            text(&out.stderr)
        );
    }
}

#[test]
fn sandbox_create_wait_json_returns_the_ready_record_with_id() {
    let tmp = tempfile::tempdir().unwrap();
    let sandbox = json!({"id":"sbx-1","name":"quiet-otter","state":"READY","generation":1,"relayStatus":"ready"});
    let expected = sandbox.clone();
    let server = Server::new(move |_, request| {
        if request.is("GET", "/v1/hosts") {
            return reply(200, json!({"items":[host_row()],"nextCursor":null}));
        }
        if request.is("POST", "/v1/sandboxes") {
            return reply(
                202,
                json!({"operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"}),
            );
        }
        if request.is("GET", "/v1/operations/op-1") {
            return reply(
                200,
                json!({"id":"op-1","sandboxId":"sbx-1","state":"SUCCEEDED","outcome":"succeeded"}),
            );
        }
        assert!(request.is("GET", "/v1/sandboxes/sbx-1"), "{request:?}");
        assert_eq!(request.header("Prefer"), Some("wssp-status-details"));
        reply(200, sandbox.clone())
    });
    save_login(tmp.path(), &server.url, &sdk_key('C'));
    let out = wssp(
        tmp.path(),
        &[
            "sandbox",
            "create",
            "--template",
            "revision/rev-1",
            "--host",
            "builder",
            "--wait",
            "--json",
        ],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap(),
        expected
    );
}

/// F5: once the create is accepted, a failed wait still names the sandbox:
/// stdout carries the same answer as without `--wait` and the error says
/// how to inspect, resume or remove it.
#[test]
fn a_failed_create_wait_still_names_the_accepted_sandbox() {
    for json_mode in [true, false] {
        for failure in ["operation failed", "read failed"] {
            let tmp = tempfile::tempdir().unwrap();
            let server = Server::new(move |_, request| {
                if request.is("GET", "/v1/hosts") {
                    return reply(200, json!({"items":[host_row()],"nextCursor":null}));
                }
                if request.is("POST", "/v1/sandboxes") {
                    return reply(
                        202,
                        json!({"operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"}),
                    );
                }
                if request.is("GET", "/v1/operations/op-1") {
                    let held = request.target.contains("waitMs");
                    return if held && failure == "operation failed" {
                        reply(
                            200,
                            json!({"id":"op-1","sandboxId":"sbx-1","state":"FAILED","outcome":"failed","errorCode":"capacity_exhausted"}),
                        )
                    } else {
                        reply(
                            200,
                            json!({"id":"op-1","sandboxId":"sbx-1","state":if held {"SUCCEEDED"} else {"QUEUED"},"outcome":if held {"succeeded"} else {"pending"}}),
                        )
                    };
                }
                assert!(request.is("GET", "/v1/sandboxes/sbx-1"), "{request:?}");
                api_error(500, "INTERNAL_SERVER_ERROR", "Internal error.", None)
            });
            save_login(tmp.path(), &server.url, &sdk_key('C'));
            let mut args = vec![
                "sandbox",
                "create",
                "--template",
                "revision/rev-1",
                "--host",
                "builder",
                "--wait",
            ];
            if json_mode {
                args.push("--json");
            }
            let out = wssp(tmp.path(), &args);
            let stderr = text(&out.stderr);
            assert!(!out.status.success(), "{failure}: {stderr}");
            let hint = "inspect it with `wssp sandbox get sbx-1`, wait again with `wssp sandbox get sbx-1 --wait`, or remove it with `wssp sandbox destroy sbx-1 --yes`";
            if json_mode {
                let accepted: Value = serde_json::from_slice(&out.stdout).unwrap();
                assert_eq!(
                    accepted,
                    json!({"id":"sbx-1","operationId":"op-1","sandboxId":"sbx-1","state":"QUEUED"}),
                    "{failure}"
                );
                assert_eq!(stderr.lines().count(), 1, "{stderr}");
                let line: Value = serde_json::from_str(stderr.trim()).unwrap();
                assert!(
                    line["error"]["message"].as_str().unwrap().contains(hint),
                    "{failure}: {stderr}"
                );
            } else {
                assert_eq!(
                    text(&out.stdout),
                    "sandbox sbx-1 accepted (operation op-1, QUEUED)\n",
                    "{failure}"
                );
                assert!(
                    stderr.starts_with("accepted sandbox `sbx-1` (operation `op-1`)"),
                    "{stderr}"
                );
                assert!(stderr.contains(hint), "{failure}: {stderr}");
            }
        }
    }
}

/// When even the first read of the accepted operation fails (a server error,
/// or an operation id the CLI refuses to put in a path), stdout still carries
/// the operation id and nothing else: escaped where a person reads it, the
/// server's raw value in `--json` (data).
#[test]
fn a_create_whose_operation_cannot_be_read_still_prints_the_operation() {
    for (operation_id, shown) in [("op-1", "op-1"), ("op\u{1b}[31m/x", "op\\u001b[31m/x")] {
        for json_mode in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let receipt = json!({"operationId":operation_id,"state":"QUEUED","location":"/v1/operations/op-1"});
            let server = Server::new(move |_, request| {
                if request.is("GET", "/v1/hosts") {
                    return reply(200, json!({"items":[host_row()],"nextCursor":null}));
                }
                if request.is("POST", "/v1/sandboxes") {
                    return reply(202, receipt.clone());
                }
                assert!(request.is("GET", "/v1/operations/op-1"), "{request:?}");
                api_error(500, "INTERNAL_SERVER_ERROR", "Internal error.", None)
            });
            save_login(tmp.path(), &server.url, &sdk_key('C'));
            let mut args = vec![
                "sandbox",
                "create",
                "--template",
                "revision/rev-1",
                "--host",
                "builder",
                "--wait",
            ];
            if json_mode {
                args.push("--json");
            }
            let out = wssp(tmp.path(), &args);
            let stderr = text(&out.stderr);
            assert!(!out.status.success(), "{stderr}");
            assert!(!stderr.contains('\u{1b}') && !text(&out.stdout).contains('\u{1b}'));
            assert!(
                stderr.contains(&format!(
                    "the create was accepted as operation `{shown}`, but its sandbox id could not be read"
                )),
                "{stderr}"
            );
            if json_mode {
                assert_eq!(
                    serde_json::from_slice::<Value>(&out.stdout).unwrap(),
                    json!({"id":null,"operationId":operation_id,"sandboxId":null,"state":"QUEUED"})
                );
            } else {
                assert_eq!(
                    text(&out.stdout),
                    format!(
                        "create accepted (operation {shown}, QUEUED); its sandbox id could not be read\n"
                    )
                );
            }
        }
    }
}

/// `get --wait` starts nothing: a stopped or offloaded sandbox ends the wait
/// at once with the command that would make it READY.
#[test]
fn sandbox_get_wait_does_not_wait_for_a_sandbox_only_a_start_can_wake() {
    for state in ["STOPPED", "STOPPING", "OFFLOADED"] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(move |_, request| {
            assert!(request.is("GET", "/v1/sandboxes/sbx-1"), "{request:?}");
            reply(
                200,
                json!({"id":"sbx-1","name":"quiet-otter","state":state}),
            )
        });
        save_login(tmp.path(), &server.url, &sdk_key('C'));
        let started = Instant::now();
        let out = wssp(tmp.path(), &["sandbox", "get", "sbx-1", "--wait"]);
        assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
        assert!(started.elapsed() < Duration::from_secs(20));
        assert!(
            text(&out.stderr).contains(&format!(
                "sandbox `sbx-1` is {state} and will not become READY by itself; start it with `wssp sandbox start sbx-1 --wait`"
            )),
            "{}",
            text(&out.stderr)
        );
        assert_eq!(server.requests().len(), 2);
    }
}

#[test]
fn sandbox_get_wait_follows_the_sandbox_until_ready() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(move |i, request| {
        assert!(request.is("GET", "/v1/sandboxes/sbx-1"), "{request:?}");
        let state = if i < 2 { "PROVISIONING" } else { "READY" };
        reply(
            200,
            json!({"id":"sbx-1","name":"quiet-otter","state":state}),
        )
    });
    save_login(tmp.path(), &server.url, &sdk_key('C'));
    let out = wssp(tmp.path(), &["sandbox", "get", "sbx-1", "--wait", "--json"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let sandbox: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(sandbox["state"], "READY");
    assert_eq!(server.requests().len(), 3);
}

#[test]
fn sandbox_list_default_leaves_state_selection_to_the_server() {
    let tmp = tempfile::tempdir().unwrap();
    let page = json!({"items":[{"id":"sbx-1","state":"REQUESTED"}],"nextCursor":null});
    let expected = page.clone();
    let server = Server::new(move |_, request| {
        assert_eq!(request.target, "/v1/sandboxes");
        reply(200, page.clone())
    });
    save_login(tmp.path(), &server.url, &sdk_key('C'));
    let out = wssp(tmp.path(), &["sandbox", "list", "--json"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap(),
        expected
    );
}

#[test]
fn template_list_archived_sends_the_filter_and_preserves_it_across_pages() {
    let tmp = tempfile::tempdir().unwrap();
    let mut archived = template_row("tpl-old");
    archived["archivedAt"] = json!("2026-12-01T00:00:00.000Z");
    let server = Server::new(move |i, request| {
        assert!(request.is("GET", "/v1/templates"));
        assert!(request.target.contains("status=retired"));
        assert!(request.target.contains("limit=1"));
        if i == 0 {
            assert!(!request.target.contains("cursor="));
            reply(200, json!({"items":[archived],"nextCursor":"more"}))
        } else {
            assert!(request.target.contains("cursor=more"));
            reply(200, json!({"items":[],"nextCursor":null}))
        }
    });
    save_login(tmp.path(), &server.url, &sdk_key('T'));
    let args = ["template", "list", "--archived", "--limit", "1"];
    let out = wssp(tmp.path(), &args);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let output = text(&out.stdout);
    assert!(output.contains("tpl-old (archived)"));
    assert!(output.contains("wssp template list --archived --limit 1 --cursor more"));

    let out = wssp(
        tmp.path(),
        &[
            "template",
            "list",
            "--archived",
            "--limit",
            "1",
            "--cursor",
            "more",
            "--json",
        ],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let page: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(page, json!({"items":[],"nextCursor":null}));
    assert_eq!(server.requests().len(), 2);
}

#[test]
fn template_get_resolves_slug_before_reading_revisions() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|i, request| {
        if i == 0 {
            assert!(request.is("GET", "/v1/templates"));
            reply(
                200,
                json!({"items":[{"id":"tpl-1","slug":"ubuntu","label":"Ubuntu"}],"nextCursor":null}),
            )
        } else {
            assert!(request.is("GET", "/v1/templates/tpl-1/revisions"));
            reply(200, json!({"items":[{"id":"rev-1"}],"nextCursor":null}))
        }
    });
    save_login(tmp.path(), &server.url, &sdk_key('T'));
    let out = wssp(tmp.path(), &["template", "get", "ubuntu", "--json"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let detail: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(detail["template"]["id"], "tpl-1");
    assert_eq!(detail["revisions"][0]["id"], "rev-1");
}

fn build_row(state: &str, phase: Value) -> Value {
    json!({"id":"build-1","templateId":"tpl-1","tag":"latest","state":state,"phase":phase,"poolId":null,"hostId":"host-1","steps":[{"n":0,"kind":"run","state":"failed","exitCode":1}],"revisionId":null,"cacheHitRevisionId":null,"errorCode":"build_placement_failed","errorDetail":"guest_network_unavailable","failureStepIndex":0,"failureExitCode":1,"egressModeReason":null,"createdAt":"2026-12-01T00:00:00Z","completedAt":"2026-12-01T00:01:00Z"})
}

#[test]
fn template_builds_list_filters_resolve_template_and_normalize_state() {
    for json in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(|_, request| {
            if request.is("GET", "/v1/templates") {
                return reply(
                    200,
                    json!({"items":[{"id":"tpl-1","slug":"ubuntu","label":"Ubuntu"}],"nextCursor":null}),
                );
            }
            assert!(request.is("GET", "/v1/template-builds"), "{request:?}");
            for query in [
                "templateId=tpl-1",
                "state=FAILED",
                "limit=5",
                "cursor=before",
            ] {
                assert!(request.target.contains(query), "{request:?}");
            }
            reply(
                200,
                json!({"items":[build_row("FAILED", Value::Null)],"nextCursor":"after"}),
            )
        });
        save_login(tmp.path(), &server.url, &sdk_key('B'));
        let mut args = vec![
            "template",
            "builds",
            "--template",
            "ubuntu",
            "--state",
            "failed",
            "--limit",
            "5",
            "--cursor",
            "before",
        ];
        if json {
            args.push("--json");
        }
        let out = wssp(tmp.path(), &args);
        assert!(out.status.success(), "{}", text(&out.stderr));
        if json {
            assert_eq!(
                serde_json::from_slice::<Value>(&out.stdout).unwrap()["items"][0],
                build_row("FAILED", Value::Null)
            );
        } else {
            let human = text(&out.stdout);
            for expected in [
                "TEMPLATE",
                "ubuntu",
                "PHASE",
                "CREATED",
                "RESULT",
                "build_placement_failed:guest_network_unavailable",
                "--template ubuntu --state FAILED --limit 5 --cursor after",
            ] {
                assert!(human.contains(expected), "{human}");
            }
        }
        assert_eq!(
            server
                .requests()
                .iter()
                .filter(|r| r.is("GET", "/v1/templates"))
                .count(),
            1
        );
    }
    let tmp = tempfile::tempdir().unwrap();
    let out = wssp(
        tmp.path(),
        &["template", "builds", "--state", "invalid", "--json"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(
        serde_json::from_slice::<Value>(&out.stderr).unwrap()["error"]["message"]
            .as_str()
            .unwrap()
            .contains("expected one of")
    );
}

#[test]
fn template_builds_get_human_json_and_missing_targets() {
    for target in [Some(("hostId", "host-1")), Some(("poolId", "pool-1")), None] {
        for json in [false, true] {
            let mut row = build_row("FAILED", Value::Null);
            row["minDiskGiB"] = json!(32);
            row["defaultDiskGiB"] = json!(48);
            row.as_object_mut().unwrap().remove("hostId");
            row.as_object_mut().unwrap().remove("poolId");
            if let Some((key, value)) = target {
                row[key] = json!(value);
            }
            let tmp = tempfile::tempdir().unwrap();
            let answer = row.clone();
            let server = Server::new(move |_, request| {
                assert!(request.is("GET", "/v1/template-builds/build-1"));
                assert!(!request.target.contains("waitMs"));
                assert_eq!(request.header("Prefer"), Some("wssp-status-details"));
                reply(200, answer.clone())
            });
            save_login(tmp.path(), &server.url, &sdk_key('B'));
            let mut args = vec!["template", "build", "get", "build-1"];
            if json {
                args.push("--json");
            }
            let out = wssp(tmp.path(), &args);
            assert!(out.status.success(), "{}", text(&out.stderr));
            if json {
                assert_eq!(serde_json::from_slice::<Value>(&out.stdout).unwrap(), row);
            } else {
                let human = text(&out.stdout);
                for field in [
                    "id: build-1",
                    "template: tpl-1",
                    "tag: latest",
                    "minDiskGiB: 32",
                    "defaultDiskGiB: 48",
                    "steps: n  kind  state  exitCode",
                    "0  run  failed  1",
                    "failureStepIndex: 0",
                    "failureExitCode: 1",
                    "egressModeReason:",
                    "createdAt:",
                    "completedAt:",
                    "egress guard could not give the build VM a network",
                    "failed: build_placement_failed (guest_network_unavailable)",
                ] {
                    assert!(human.contains(field), "{human}");
                }
                let target = match target {
                    Some(("hostId", _)) => "target: host host-1",
                    Some(_) => "target: pool pool-1",
                    None => "target: -",
                };
                assert!(human.contains(target), "{human}");
            }
        }
    }
}

#[test]
fn template_builds_wait_reports_changes_and_fails_or_cancels_with_operation_exit_code() {
    for state in ["FAILED", "CANCELLED", "SUCCEEDED"] {
        for json in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let server = Server::new(move |i, request| {
                assert!(request.is("GET", "/v1/template-builds/build-1"));
                assert!(request.target.contains("waitMs=30000"));
                let build = match i {
                    0 | 1 => build_row("RUNNING", json!("step")),
                    2 => build_row("RUNNING", json!("lease")),
                    _ => build_row(state, Value::Null),
                };
                reply(200, build)
            });
            save_login(tmp.path(), &server.url, &sdk_key('B'));
            let mut args = vec!["template", "builds", "get", "build-1", "--wait"];
            if json {
                args.push("--json");
            }
            let out = wssp(tmp.path(), &args);
            assert_eq!(
                out.status.code(),
                Some(i32::from(state != "SUCCEEDED")),
                "{}",
                text(&out.stderr)
            );
            assert_eq!(server.requests().len(), 4);
            if json {
                assert_eq!(
                    serde_json::from_slice::<Value>(&out.stdout).unwrap(),
                    build_row(state, Value::Null)
                );
                assert_eq!(
                    text(&out.stderr).lines().count(),
                    usize::from(state != "SUCCEEDED")
                );
            } else {
                let stderr = text(&out.stderr);
                assert_eq!(stderr.matches("RUNNING step").count(), 1, "{stderr}");
                assert_eq!(stderr.matches("RUNNING lease").count(), 1, "{stderr}");
                if state == "FAILED" {
                    assert!(
                        text(&out.stdout).ends_with(
                            "failed: build_placement_failed (guest_network_unavailable)\n"
                        )
                    );
                }
            }
        }
    }
}

#[test]
fn template_build_routes_preserve_scope_errors_from_older_servers() {
    for args in [
        vec!["template", "builds", "--json"],
        vec!["template", "builds", "get", "build-1", "--json"],
    ] {
        let out = against(
            api_error(403, "FORBIDDEN", "missing templates:build scope", None),
            &args,
        );
        assert_eq!(out.status.code(), Some(8));
        assert!(text(&out.stderr).contains("missing templates:build scope"));
    }
}

#[test]
fn template_build_list_enriches_from_one_scan_and_falls_back_to_ids() {
    for readable in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(move |_, request| {
            if request.is("GET", "/v1/templates") {
                if !readable {
                    return api_error(403, "FORBIDDEN", "missing templates:read", None);
                }
                assert!(request.target.contains("limit=100"));
                return reply(
                    200,
                    json!({"items":[{"id":"tpl-1","slug":"ubuntu"}],"nextCursor":null}),
                );
            }
            assert!(request.is("GET", "/v1/template-builds"));
            let mut captured = build_row("SUCCEEDED", Value::Null);
            captured["revisionId"] = json!("rev-captured");
            let mut cached = build_row("SUCCEEDED", Value::Null);
            cached["id"] = json!("build-2");
            cached["templateId"] = json!("tpl-unknown");
            cached["cacheHitRevisionId"] = json!("rev-cached");
            reply(200, json!({"items":[captured,cached],"nextCursor":null}))
        });
        save_login(tmp.path(), &server.url, &sdk_key('B'));
        let out = wssp(tmp.path(), &["template", "builds"]);
        assert!(out.status.success(), "{}", text(&out.stderr));
        assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
        let human = text(&out.stdout);
        for expected in [
            if readable { "ubuntu" } else { "tpl-1" },
            "tpl-unknown",
            "rev-captured",
            "rev-cached",
        ] {
            assert!(human.contains(expected), "{human}");
        }
        assert_eq!(
            server
                .requests()
                .iter()
                .filter(|r| r.is("GET", "/v1/templates"))
                .count(),
            1
        );
    }
}

#[test]
fn template_build_wait_falls_back_to_the_existing_25_second_server_limit() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|i, request| {
        assert!(request.is("GET", "/v1/template-builds/build-1"));
        if i == 0 {
            assert!(request.target.contains("waitMs=30000"));
            return api_error(400, "BAD_REQUEST", "waitMs must be at most 25000", None);
        }
        assert!(request.target.contains("waitMs=25000"));
        reply(
            200,
            if i == 1 {
                build_row("RUNNING", json!("step"))
            } else {
                build_row("SUCCEEDED", Value::Null)
            },
        )
    });
    save_login(tmp.path(), &server.url, &sdk_key('B'));
    let out = wssp(
        tmp.path(),
        &["template", "builds", "get", "build-1", "--wait", "--json"],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(out.stderr.is_empty(), "{}", text(&out.stderr));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["state"],
        "SUCCEEDED"
    );
    assert_eq!(server.requests().len(), 3);
}

#[test]
fn login_request_falls_back_on_old_server() {
    let tmp = tempfile::tempdir().unwrap();
    let secret = sdk_key('R');
    let server = Server::new(move |i, request| match i {
        0 => {
            assert_eq!(
                request.json()["scope"],
                "user-login access:read pools:build,gpu own-only limit:3 expires:90"
            );
            reply(400, json!({"error":"invalid_scope"}))
        }
        1 => {
            assert_eq!(request.json()["scope"], "user-login");
            reply(200, issued(600, 1))
        }
        2 => reply(200, minted(&secret)),
        3 => reply(200, selected_key_info()),
        _ => panic!("unexpected request"),
    });
    let out = wssp(
        tmp.path(),
        &[
            "login",
            "--server",
            &server.url,
            "--access",
            "read",
            "--pools",
            "build,gpu",
            "--own-only",
            "--limit",
            "3",
            "--expires",
            "90",
            "--json",
        ],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let lines: Vec<Value> = text(&out.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        lines[0]["requested"],
        "user-login access:read pools:build,gpu own-only limit:3 expires:90"
    );
    let warnings = lines[1]["warnings"].to_string();
    assert!(warnings.contains("this server does not accept login requests"));
    assert!(warnings.contains("granted write access; you asked for read"));
    assert!(warnings.contains("could not verify the granted expiry against your request (--expires 90); check `expires:` below"));
}

#[test]
fn login_does_not_fall_back_on_an_untyped_or_unrelated_scope_refusal() {
    for (status, body) in [
        (400, "<html>invalid_scope</html>"),
        (
            400,
            r#"{"error":"invalid_client","error_description":"invalid_scope"}"#,
        ),
        (401, r#"{"error":"invalid_scope"}"#),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(move |_, _| Reply {
            status,
            body: body.into(),
            headers: Vec::new(),
        });
        let out = wssp(
            tmp.path(),
            &["login", "--server", &server.url, "--access", "write"],
        );
        assert!(!out.status.success());
        assert_eq!(server.requests().len(), 1);
        assert!(!login_file(tmp.path()).exists());
    }
}

// Increment 2 template mutations use the same resolver and API client as reads.
fn mutation_resolution(request: &Request) -> Option<Reply> {
    for (path, rows) in [
        (
            "/v1/templates",
            json!([{"id":"tpl-1","slug":"base","label":"Base"}]),
        ),
        (
            "/v1/pools",
            json!([{"id":"pool-1","slug":"builders","label":"Builders"}]),
        ),
        (
            "/v1/hosts",
            json!([{"id":"host-1","slug":"local","label":"Local"}]),
        ),
    ] {
        if request.is("GET", path) {
            assert!(request.target.contains("limit=100"));
            return Some(reply(200, json!({"items": rows,"nextCursor":null})));
        }
    }
    None
}

#[test]
fn new_mutations_use_literal_selectors_when_discovery_is_forbidden() {
    for command in ["community", "build", "capture"] {
        for target in ["--pool", "--host"] {
            if command == "capture" && target == "--host" {
                continue;
            }
            let tmp = tempfile::tempdir().unwrap();
            let source = tmp.path().join("Dockerfile");
            fs::write(&source, "FROM base").unwrap();
            let server = Server::new(move |_, request| {
                if request.method == "GET" {
                    return api_error(403, "FORBIDDEN", "missing discovery scope", None);
                }
                let target_key = if target == "--pool" {
                    "poolId"
                } else {
                    "sandboxHostId"
                };
                match command {
                    "community" => {
                        assert!(request.is("POST", "/v1/templates/community"));
                        assert_eq!(request.json()[target_key], "literal-target");
                        reply(
                            201,
                            json!({"template":{"id":"tpl-1","slug":"base","label":"Base"},"existing":true,"build":null}),
                        )
                    }
                    "build" => {
                        assert!(request.is("POST", "/v1/template-builds"));
                        assert_eq!(request.json()[target_key], "literal-target");
                        assert_eq!(request.json()["template"], json!({"id":"new-slug"}));
                        reply(
                            201,
                            json!({"build":build_row("QUEUED", json!("queued")),"joined":false,"cacheHit":false,"contextUpload":null}),
                        )
                    }
                    _ => {
                        assert!(request.is("POST", "/v1/sandboxes/sbx-1/capture"));
                        assert_eq!(request.json()["templateId"], "literal-template");
                        reply(
                            202,
                            json!({"operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"}),
                        )
                    }
                }
            });
            save_login(tmp.path(), &server.url, &sdk_key('B'));
            let args = match command {
                "community" => vec![
                    "template",
                    "create",
                    "--community",
                    "ubuntu-26.04",
                    target,
                    "literal-target",
                ],
                "build" => vec![
                    "template",
                    "build",
                    "start",
                    "--template",
                    "new-slug",
                    "--dockerfile",
                    source.to_str().unwrap(),
                    target,
                    "literal-target",
                ],
                _ => vec![
                    "sandbox",
                    "capture",
                    "sbx-1",
                    "--template",
                    "literal-template",
                ],
            };
            let out = wssp(tmp.path(), &args);
            assert!(out.status.success(), "{}", text(&out.stderr));
            assert_eq!(
                server.requests().len(),
                if command == "build" { 3 } else { 2 }
            );
        }
    }
}

#[test]
fn community_create_resolves_targets_sends_idempotency_and_follows_prep() {
    for target in ["--pool", "--host"] {
        for wait in [false, true] {
            for json in [false, true] {
                let tmp = tempfile::tempdir().unwrap();
                let polls = Arc::new(Mutex::new(0));
                let count = polls.clone();
                let server = Server::new(move |_, request| {
                    if let Some(answer) = mutation_resolution(request) {
                        return answer;
                    }
                    if request.is("POST", "/v1/templates/community") {
                        assert!(request.header("idempotency-key").is_some());
                        assert_eq!(
                            request.json(),
                            if target == "--pool" {
                                json!({"source":"ubuntu-26.04","poolId":"pool-1","label":"My Ubuntu"})
                            } else {
                                json!({"source":"ubuntu-26.04","sandboxHostId":"host-1","label":"My Ubuntu"})
                            }
                        );
                        return reply(
                            201,
                            json!({"template":{"id":"tpl-1","slug":"ubuntu","label":"My Ubuntu"},"existing":true,"build":build_row("QUEUED",json!("queued"))}),
                        );
                    }
                    assert!(request.is("GET", "/v1/template-builds/build-1"));
                    assert!(request.target.contains("waitMs=30000"));
                    let mut count = count.lock().unwrap();
                    *count += 1;
                    reply(
                        200,
                        build_row(
                            if *count == 1 { "RUNNING" } else { "SUCCEEDED" },
                            Value::Null,
                        ),
                    )
                });
                save_login(tmp.path(), &server.url, &sdk_key('B'));
                let mut args = vec![
                    "template",
                    "create",
                    "--community",
                    "ubuntu-26.04",
                    target,
                    if target == "--pool" {
                        "Builders"
                    } else {
                        "Local"
                    },
                    "--label",
                    "My Ubuntu",
                ];
                if wait {
                    args.push("--wait");
                }
                if json {
                    args.push("--json");
                }
                let out = wssp(tmp.path(), &args);
                assert!(out.status.success(), "{}", text(&out.stderr));
                assert_eq!(*polls.lock().unwrap(), if wait { 2 } else { 0 });
                if json {
                    let result: Value = serde_json::from_slice(&out.stdout).unwrap();
                    assert_eq!(
                        if wait {
                            result["state"].clone()
                        } else {
                            result["existing"].clone()
                        },
                        if wait {
                            json!("SUCCEEDED")
                        } else {
                            json!(true)
                        }
                    );
                } else {
                    for expected in [
                        "id: tpl-1",
                        "slug: ubuntu",
                        "label: My Ubuntu",
                        "existing: true",
                        "prep build: build-1 (QUEUED)",
                    ] {
                        assert!(
                            text(&out.stdout).contains(expected),
                            "{}",
                            text(&out.stdout)
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn community_create_wait_handles_an_existing_ready_template_without_a_build() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|_, request| {
        if let Some(answer) = mutation_resolution(request) {
            return answer;
        }
        assert_eq!(
            request.json(),
            json!({"source":"ubuntu-26.04","poolId":"pool-1"})
        );
        reply(
            201,
            json!({"template":{"id":"tpl-1"},"existing":true,"build":null}),
        )
    });
    save_login(tmp.path(), &server.url, &sdk_key('B'));
    let out = wssp(
        tmp.path(),
        &[
            "template",
            "create",
            "--community",
            "ubuntu-26.04",
            "--pool",
            "builders",
            "--wait",
            "--json",
        ],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(server.requests().len(), 2);
}

#[test]
fn build_start_wait_reports_accepted_id_and_retries_the_held_read() {
    for json in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("Dockerfile");
        fs::write(&source, "FROM base\nRUN true\n").unwrap();
        let polls = Mutex::new(0);
        let server = Server::new(move |_, request| {
            if let Some(answer) = mutation_resolution(request) {
                return answer;
            }
            if request.is("POST", "/v1/template-builds") {
                return reply(201, json!({"build":build_row("QUEUED", json!("queued"))}));
            }
            assert!(request.is("GET", "/v1/template-builds/build-1"));
            let attempt = {
                let mut polls = polls.lock().unwrap();
                *polls += 1;
                *polls
            };
            match attempt {
                1 => Reply {
                    status: 0,
                    body: String::new(),
                    headers: Vec::new(),
                },
                2 => Reply {
                    status: 503,
                    body: "<html>service unavailable</html>".into(),
                    headers: vec![("Retry-After".into(), "1".into())],
                },
                3 => reply(200, build_row("SUCCEEDED", Value::Null)),
                _ => panic!("unexpected build status poll"),
            }
        });
        save_login(tmp.path(), &server.url, &sdk_key('B'));
        let mut args = vec![
            "template",
            "builds",
            "start",
            "--template",
            "base",
            "--dockerfile",
            source.to_str().unwrap(),
            "--host",
            "Local",
            "--wait",
        ];
        if json {
            args.push("--json");
        }
        let out = wssp(tmp.path(), &args);
        let stderr = text(&out.stderr);
        assert!(out.status.success(), "{stderr}");
        if json {
            assert!(stderr.is_empty(), "{stderr}");
            let value: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(value["id"], "build-1");
            assert_eq!(value["state"], "SUCCEEDED");
        } else {
            assert!(stderr.starts_with("accepted build `build-1`"), "{stderr}");
            assert!(stderr.contains("SUCCEEDED"), "{stderr}");
        }
        let requests = server.requests();
        assert_eq!(
            requests
                .iter()
                .filter(|r| r.is("POST", "/v1/template-builds"))
                .count(),
            1
        );
        assert_eq!(
            requests
                .iter()
                .filter(|r| r.is("GET", "/v1/template-builds/build-1"))
                .count(),
            3
        );
    }
}

#[test]
fn build_start_sends_recipe_or_dockerfile_resources_args_and_resolved_or_new_template() {
    for recipe in [false, true] {
        for existing in [false, true] {
            for wait in [false, true] {
                let tmp = tempfile::tempdir().unwrap();
                let source = tmp.path().join("build-source");
                fs::write(
                    &source,
                    if recipe {
                        r#"{"version":1,"base":"base","steps":[]}"#
                    } else {
                        "FROM base\nRUN true\n"
                    },
                )
                .unwrap();
                let server = Server::new(move |i, request| {
                    if let Some(answer) = mutation_resolution(request) {
                        return answer;
                    }
                    if request.is("POST", "/v1/template-builds") {
                        assert!(request.header("idempotency-key").is_some());
                        assert_eq!(request.header("Prefer"), Some("wssp-status-details"));
                        let mut expected = json!({"template":if existing {json!({"id":"tpl-1"})} else {json!({"slug":"brand-new"})},"sandboxHostId":"host-1","cpuCount":2,"memoryMiB":1024,"diskGiB":8,"defaultDiskGiB":12,"timeoutMinutes":10,"noCache":true,"buildArgs":{"A":"last=part","B":""}});
                        if recipe {
                            expected["recipe"] = json!({"version":1,"base":"base","steps":[]});
                        } else {
                            expected["dockerfile"] = json!("FROM base\nRUN true\n");
                        }
                        assert_eq!(request.json(), expected);
                        return reply(
                            201,
                            json!({"build":build_row("QUEUED",json!("queued")),"joined":true,"cacheHit":false,"contextUpload":null}),
                        );
                    }
                    assert!(request.is("GET", "/v1/template-builds/build-1"));
                    assert!(request.target.contains("waitMs=30000"));
                    reply(
                        200,
                        build_row(if i == 3 { "RUNNING" } else { "SUCCEEDED" }, Value::Null),
                    )
                });
                save_login(tmp.path(), &server.url, &sdk_key('B'));
                let mut args = vec![
                    "template",
                    "build",
                    "start",
                    "--template",
                    if existing { "Base" } else { "brand-new" },
                    if recipe { "--recipe" } else { "--dockerfile" },
                    source.to_str().unwrap(),
                    "--host",
                    "Local",
                    "--cpu",
                    "2",
                    "--memory",
                    "1024",
                    "--disk",
                    "8",
                    "--default-disk",
                    "12",
                    "--timeout-minutes",
                    "10",
                    "--no-cache",
                    "--build-arg",
                    "A=first",
                    "--build-arg",
                    "A=last=part",
                    "--build-arg",
                    "B=",
                    "--json",
                ];
                if wait {
                    args.push("--wait");
                }
                let out = wssp(tmp.path(), &args);
                assert!(out.status.success(), "{}", text(&out.stderr));
                let result: Value = serde_json::from_slice(&out.stdout).unwrap();
                if wait {
                    assert_eq!(result["state"], "SUCCEEDED");
                } else {
                    assert_eq!(result["joined"], true);
                    assert_eq!(result["cacheHit"], false);
                }
                assert_eq!(server.requests().len(), if wait { 5 } else { 3 });
            }
        }
    }
}

#[test]
fn build_slug_fallback_requires_resolver_not_found_and_valid_slug() {
    for case in [
        "ambiguous",
        "invalid",
        "server-not-found",
        "transport-error",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("Dockerfile");
        fs::write(&source, "FROM base").unwrap();
        let server = Server::new(move |_, request| {
            assert!(request.is("GET", "/v1/templates"));
            match case {
                "ambiguous" => reply(
                    200,
                    json!({"items":[{"id":"a","slug":"new"},{"id":"b","slug":"new"}],"nextCursor":null}),
                ),
                "server-not-found" => api_error(404, "NOT_FOUND", "missing route", None),
                "transport-error" => api_error(500, "INTERNAL_SERVER_ERROR", "failed", None),
                _ => reply(200, json!({"items":[],"nextCursor":null})),
            }
        });
        save_login(tmp.path(), &server.url, &sdk_key('B'));
        let out = wssp(
            tmp.path(),
            &[
                "template",
                "builds",
                "start",
                "--template",
                if case == "invalid" { "UPPER" } else { "new" },
                "--dockerfile",
                source.to_str().unwrap(),
                "--pool",
                "builders",
            ],
        );
        assert!(!out.status.success());
        assert_eq!(server.requests().len(), 1);
        assert!(!text(&out.stderr).contains("this login cannot write templates"));
    }
}

#[test]
fn build_source_validation_precedes_network_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|_, request| panic!("unexpected {request:?}"));
    save_login(tmp.path(), &server.url, &sdk_key('B'));
    let source = tmp.path().join("source");
    for (flag, contents, message) in [
        ("--dockerfile", "x".repeat(65537), "exceeds 65536"),
        ("--dockerfile", String::new(), "Dockerfile is empty"),
        ("--recipe", "x".repeat(65537), "exceeds 65536"),
        ("--recipe", "[]".into(), "must be an object"),
        ("--recipe", "{broken".into(), "parsing the JSON recipe"),
    ] {
        fs::write(&source, contents).unwrap();
        let out = wssp(
            tmp.path(),
            &[
                "template",
                "builds",
                "start",
                "--template",
                "base",
                flag,
                source.to_str().unwrap(),
                "--pool",
                "builders",
            ],
        );
        assert!(!out.status.success());
        assert!(text(&out.stderr).contains(message), "{}", text(&out.stderr));
    }
    assert!(server.requests().is_empty());
}

#[test]
fn build_context_needed_cancels_accepted_build_but_never_a_join() {
    for signal in ["contextUpload", "state", "phase", "refusal", "joined"] {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("Dockerfile");
        fs::write(&source, "FROM base\nCOPY file /file").unwrap();
        let server = Server::new(move |_, request| {
            if let Some(answer) = mutation_resolution(request) {
                return answer;
            }
            if request.is("POST", "/v1/template-builds") {
                if signal == "refusal" {
                    return api_error(400, "template.build_context_required", "need context", None);
                }
                let mut answer = json!({"build":build_row("QUEUED",Value::Null),"joined":signal=="joined","cacheHit":false,"contextUpload":null});
                match signal {
                    "contextUpload" => answer["contextUpload"] = json!({"buildId":"build-1"}),
                    "phase" => answer["build"]["phase"] = json!("build_context"),
                    _ => answer["build"]["state"] = json!("AWAITING_CONTEXT"),
                }
                return reply(201, answer);
            }
            assert!(request.is("POST", "/v1/template-builds/build-1/cancel"));
            assert_eq!(request.json(), json!({}));
            assert!(request.header("idempotency-key").is_none());
            reply(200, build_row("CANCELLED", Value::Null))
        });
        save_login(tmp.path(), &server.url, &sdk_key('B'));
        let out = wssp(
            tmp.path(),
            &[
                "template",
                "builds",
                "start",
                "--template",
                "base",
                "--dockerfile",
                source.to_str().unwrap(),
                "--pool",
                "builders",
                "--wait",
                "--json",
            ],
        );
        assert!(!out.status.success());
        assert!(text(&out.stderr).contains("COPY builds need the SDK or dashboard for now"));
        assert_eq!(
            server
                .requests()
                .iter()
                .filter(|r| r.is("POST", "/v1/template-builds/build-1/cancel"))
                .count(),
            usize::from(!matches!(signal, "refusal" | "joined"))
        );
    }
}

#[test]
fn build_cancel_has_no_idempotency_header_and_prints_the_build() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|_, request| {
        assert!(request.is("POST", "/v1/template-builds/build-1/cancel"));
        assert_eq!(request.json(), json!({}));
        assert!(request.header("idempotency-key").is_none());
        reply(200, build_row("CANCELLING", Value::Null))
    });
    save_login(tmp.path(), &server.url, &sdk_key('B'));
    for json in [false, true] {
        let mut args = vec!["template", "builds", "cancel", "build-1"];
        if json {
            args.push("--json");
        }
        let out = wssp(tmp.path(), &args);
        assert!(out.status.success(), "{}", text(&out.stderr));
        assert!(text(&out.stdout).contains("CANCELLING"));
    }
}

#[test]
fn capture_resolves_template_or_creates_private_template_and_waits_for_revision() {
    for new in [false, true] {
        for wait in [false, true] {
            for json in [false, true] {
                let tmp = tempfile::tempdir().unwrap();
                let polls = Arc::new(Mutex::new(0));
                let count = polls.clone();
                let server = Server::new(move |_, request| {
                    if let Some(answer) = mutation_resolution(request) {
                        return answer;
                    }
                    if request.is("POST", "/v1/sandboxes/sbx-1/capture") {
                        assert!(request.header("idempotency-key").is_some());
                        let mut expected = json!({"scrubPaths":["/home/guest/.cache","/tmp/*.secret"],"defaultDiskGiB":16,"defaultCpu":4,"defaultMemoryGiB":8.25});
                        if new {
                            expected["newTemplate"] = json!({"slug":"my-image","label":"my-image"});
                        } else {
                            expected["templateId"] = json!("tpl-1");
                        }
                        assert_eq!(request.json(), expected);
                        return reply(
                            202,
                            json!({"operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"}),
                        );
                    }
                    assert!(request.is("GET", "/v1/operations/op-1"));
                    assert!(request.target.contains("waitMs=20000"));
                    let mut count = count.lock().unwrap();
                    *count += 1;
                    reply(
                        200,
                        if *count == 1 {
                            json!({"outcome":"pending","state":"RUNNING"})
                        } else {
                            json!({"outcome":"succeeded","state":"SUCCEEDED","capturedRevisionId":"rev-new","shrinkWarning":"published_unshrunk"})
                        },
                    )
                });
                save_login(tmp.path(), &server.url, &sdk_key('B'));
                let mut args = vec![
                    "sandbox",
                    "capture",
                    "sbx-1",
                    if new { "--new-template" } else { "--template" },
                    if new { "my-image" } else { "Base" },
                    "--scrub",
                    "/home/guest/.cache",
                    "--scrub",
                    "/tmp/*.secret",
                    "--default-disk",
                    "16",
                    "--cpu",
                    "4",
                    "--memory",
                    "8.25",
                ];
                if wait {
                    args.push("--wait");
                }
                if json {
                    args.push("--json");
                }
                let out = wssp(tmp.path(), &args);
                assert!(out.status.success(), "{}", text(&out.stderr));
                assert_eq!(*polls.lock().unwrap(), if wait { 2 } else { 0 });
                if json {
                    let result: Value = serde_json::from_slice(&out.stdout).unwrap();
                    if wait {
                        assert_eq!(result["capturedRevisionId"], "rev-new");
                        assert_eq!(result["shrinkWarning"], "published_unshrunk");
                    } else {
                        assert_eq!(result["operationId"], "op-1");
                    }
                } else if wait {
                    assert!(text(&out.stdout).contains("revision: rev-new"));
                    assert!(
                        text(&out.stderr)
                            .contains("published the scrubbed disk at its original size")
                    );
                    assert!(text(&out.stdout).contains(if new {
                        "wssp template get my-image"
                    } else {
                        "wssp template get tpl-1"
                    }));
                } else {
                    assert!(text(&out.stdout).contains("operation op-1"));
                    assert!(text(&out.stdout).contains("GET /v1/operations/op-1"));
                }
            }
        }
    }
}

#[test]
fn capture_slug_conflict_hint_preserves_code() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|_, request| {
        if let Some(answer) = mutation_resolution(request) {
            return answer;
        }
        api_error(
            409,
            "sandbox.template_slug_exists",
            "slug already exists",
            None,
        )
    });
    save_login(tmp.path(), &server.url, &sdk_key('B'));
    for json in [false, true] {
        let mut args = vec!["sandbox", "capture", "sbx-1", "--new-template", "my-image"];
        if json {
            args.push("--json");
        }
        let out = wssp(tmp.path(), &args);
        assert_eq!(out.status.code(), Some(10));
        assert!(
            text(&out.stderr)
                .contains("use --template <slug> to capture into the existing template")
        );
        if json {
            let error: Value = serde_json::from_slice(&out.stderr).unwrap();
            assert_eq!(error["error"]["code"], "sandbox.template_slug_exists");
        }
    }
}

#[test]
fn capture_new_template_label_and_community_refusal_hint_preserve_code() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|_, request| {
        if let Some(answer) = mutation_resolution(request) {
            return answer;
        }
        if request.json().get("newTemplate").is_some() {
            assert_eq!(
                request.json(),
                json!({"newTemplate":{"slug":"my-image","label":"My Image"}})
            );
            reply(
                202,
                json!({"operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"}),
            )
        } else {
            api_error(409, "template.community_managed", "managed by wssp", None)
        }
    });
    save_login(tmp.path(), &server.url, &sdk_key('B'));
    let out = wssp(
        tmp.path(),
        &[
            "sandbox",
            "capture",
            "sbx-1",
            "--new-template",
            "my-image",
            "--label",
            "My Image",
        ],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let out = wssp(
        tmp.path(),
        &[
            "sandbox",
            "capture",
            "sbx-1",
            "--template",
            "base",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(10));
    let error: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(error["error"]["code"], "template.community_managed");
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("use --new-template <slug>")
    );
}

#[test]
fn template_mutation_usage_rejects_missing_exclusive_options_and_invalid_slugs() {
    let tmp = tempfile::tempdir().unwrap();
    for args in [
        vec!["sandbox", "capture", "sbx-1"],
        vec![
            "sandbox",
            "capture",
            "sbx-1",
            "--template",
            "base",
            "--new-template",
            "new",
        ],
        vec![
            "sandbox",
            "capture",
            "sbx-1",
            "--template",
            "base",
            "--label",
            "wrong",
        ],
        vec!["sandbox", "capture", "sbx-1", "--new-template", "Upper"],
        vec!["sandbox", "capture", "sbx-1", "--new-template", "a--b"],
        vec!["sandbox", "capture", "sbx-1", "--new-template", "-a"],
        vec!["template", "create", "--community", "ubuntu-26.04"],
        vec![
            "template",
            "create",
            "--community",
            "ubuntu-26.04",
            "--host",
            "local",
            "--pool",
            "builders",
        ],
        vec![
            "template",
            "builds",
            "start",
            "--template",
            "base",
            "--pool",
            "builders",
        ],
        vec![
            "template",
            "builds",
            "start",
            "--template",
            "base",
            "--pool",
            "builders",
            "--dockerfile",
            "a",
            "--recipe",
            "b",
        ],
    ] {
        let out = wssp(tmp.path(), &args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?}: {}",
            text(&out.stderr)
        );
        if args.len() == 3 {
            for needle in ["--template", "--new-template"] {
                assert!(text(&out.stderr).contains(needle));
            }
        }
    }
    for slug in ["a".repeat(64), "a-".into(), "".into(), "a_b".into()] {
        let out = wssp(
            tmp.path(),
            &["sandbox", "capture", "sbx-1", "--new-template", &slug],
        );
        assert_eq!(out.status.code(), Some(2));
    }
}

#[test]
fn template_write_scope_hint_is_limited_to_forbidden_scope_and_keeps_json_code() {
    const HINT: &str = "this login cannot create, build or capture templates; log in again with 'wssp login --access write --templates' and tick \"Also create, build and capture templates\" on the approval page (or use an SDK key that holds templates:write and templates:build)";
    for (status, code, has_hint) in [
        (403, "FORBIDDEN", true),
        (403, "insufficient_scope", true),
        (403, "template.community_key_scope", false),
        (409, "template.build_disabled", false),
        (401, "UNAUTHORIZED", false),
    ] {
        for command_kind in ["community", "start", "cancel", "capture", "logs"] {
            let tmp = tempfile::tempdir().unwrap();
            let source = tmp.path().join("Dockerfile");
            fs::write(&source, "FROM base").unwrap();
            let server = Server::new(move |_, request| {
                if let Some(answer) = mutation_resolution(request) {
                    return answer;
                }
                api_error(status, code, "scope refusal", None)
            });
            save_login(tmp.path(), &server.url, &sdk_key('B'));
            let mut args = match command_kind {
                "community" => vec![
                    "template",
                    "create",
                    "--community",
                    "ubuntu-26.04",
                    "--pool",
                    "builders",
                ],
                "start" => vec![
                    "template",
                    "builds",
                    "start",
                    "--template",
                    "base",
                    "--dockerfile",
                    source.to_str().unwrap(),
                    "--host",
                    "local",
                ],
                "cancel" => vec!["template", "builds", "cancel", "build-1"],
                "logs" => vec!["template", "builds", "logs", "build-1", "--step", "0"],
                _ => vec!["sandbox", "capture", "sbx-1", "--new-template", "new"],
            };
            args.push("--json");
            let out = wssp(tmp.path(), &args);
            assert!(!out.status.success());
            let error: Value = serde_json::from_slice(&out.stderr).unwrap();
            assert_eq!(error["error"]["code"], code);
            assert_eq!(
                error["error"]["message"].as_str().unwrap().contains(HINT),
                has_hint,
                "{error}"
            );
        }
    }
}

#[test]
fn build_logs_without_step_lists_steps_and_prompts_for_step() {
    for json in [false, true] {
        let out = against(
            reply(200, build_row("RUNNING", Value::Null)),
            if json {
                &["template", "builds", "logs", "build-1", "--json"]
            } else {
                &["template", "builds", "logs", "build-1"]
            },
        );
        assert!(out.status.success(), "{}", text(&out.stderr));
        assert!(text(&out.stderr).contains("pass --step <n>"));
        if json {
            assert_eq!(
                serde_json::from_slice::<Value>(&out.stdout).unwrap()["steps"][0]["n"],
                0
            );
        } else {
            assert!(text(&out.stdout).contains("0  run  failed  1"));
        }
    }
}

#[test]
fn build_logs_pages_raw_bytes_deduplicates_hints_and_long_polls_until_drained() {
    for follow in [false, true] {
        for json in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let pages = std::sync::atomic::AtomicUsize::new(0);
            let server = Server::new(move |_, request| {
                if request.is("GET", "/v1/template-builds/build-1") {
                    return reply(200, build_row("RUNNING", Value::Null));
                }
                let i = pages.fetch_add(1, Ordering::SeqCst);
                assert!(request.is("GET", "/v1/template-builds/build-1/logs"));
                assert!(request.target.contains("step=0"));
                assert_eq!(request.target.contains("waitMs=25000"), follow);
                if i > 0 {
                    assert!(request.target.contains(&format!("cursor=c{i}")));
                }
                let mut output = match i {
                    0 => output_page_at(0, &[("stdout", b"a\0\x1b[31m")], None, false),
                    1 => output_page_at(
                        0,
                        &[("stdout", b"a\0\x1b[31m"), ("stderr", b"b\xff")],
                        Some(0),
                        !follow,
                    ),
                    _ => output_page_at(9, &[("stdout", b"end")], Some(0), true),
                };
                output["nextCursor"] = json!(format!("c{}", i + 1));
                output["hasMore"] = json!(i == 0);
                reply(
                    200,
                    json!({"buildId":"build-1","step":{"n":0,"kind":"run","state":if follow && i<2 {"running"} else {"succeeded"},"exitCode":0},"output":output,"hints":[{"message":"host\u{1b}[31m blocked name","source":"foreign_node"}]}),
                )
            });
            save_login(tmp.path(), &server.url, &sdk_key('B'));
            let mut args = vec!["template", "builds", "logs", "build-1", "--step", "0"];
            if follow {
                args.push("--follow");
            }
            if json {
                args.push("--json");
            }
            let out = wssp(tmp.path(), &args);
            assert!(out.status.success(), "{}", text(&out.stderr));
            assert_eq!(server.requests().len(), if follow { 4 } else { 2 });
            if json {
                assert_eq!(
                    text(&out.stdout).lines().count(),
                    if follow { 3 } else { 2 }
                );
                assert!(out.stderr.is_empty());
            } else {
                let mut expected = b"a\0\x1b[31mb\xff".to_vec();
                if follow {
                    expected.extend_from_slice(b"end");
                }
                assert_eq!(out.stdout, expected);
                assert_eq!(text(&out.stderr).matches("# hint:").count(), 1);
                assert!(!out.stderr.contains(&0x1b));
            }
        }
    }
}

#[test]
fn build_logs_rejects_repeated_cursor_and_wrong_build_or_step() {
    for case in ["cursor", "build", "step"] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(move |_, _| {
            let mut output = output_page(&[("stdout", b"hello")], None, false);
            output["hasMore"] = json!(true);
            reply(
                200,
                json!({"buildId":if case=="build" {"wrong"} else {"build-1"},"step":{"n":if case=="step" {1} else {0},"state":"running"},"output":output,"hints":[]}),
            )
        });
        save_login(tmp.path(), &server.url, &sdk_key('B'));
        let out = wssp(
            tmp.path(),
            &["template", "builds", "logs", "build-1", "--step", "0"],
        );
        assert!(!out.status.success());
        assert!(server.requests().len() <= 2);
    }
}

#[test]
fn new_template_submission_waits_preserve_build_and_operation_failure_exits() {
    for kind in ["community", "build", "capture"] {
        for terminal in ["FAILED", "CANCELLED"] {
            let tmp = tempfile::tempdir().unwrap();
            let source = tmp.path().join("Dockerfile");
            fs::write(&source, "FROM base").unwrap();
            let server = Server::new(move |_, request| {
                if let Some(answer) = mutation_resolution(request) {
                    return answer;
                }
                if request.is("POST", "/v1/templates/community") {
                    return reply(
                        201,
                        json!({"template":{"id":"tpl-1"},"existing":false,"build":build_row("QUEUED",Value::Null)}),
                    );
                }
                if request.is("POST", "/v1/template-builds") {
                    assert_eq!(
                        request.json(),
                        json!({"template":{"id":"tpl-1"},"dockerfile":"FROM base","poolId":"pool-1"})
                    );
                    return reply(
                        201,
                        json!({"build":build_row("QUEUED",Value::Null),"joined":false,"cacheHit":false,"contextUpload":null}),
                    );
                }
                if request.is("POST", "/v1/sandboxes/sbx-1/capture") {
                    return reply(
                        202,
                        json!({"operationId":"op-1","state":"QUEUED","location":"/v1/operations/op-1"}),
                    );
                }
                if kind == "capture" {
                    assert!(request.is("GET", "/v1/operations/op-1"));
                    reply(
                        200,
                        json!({"outcome":terminal.to_ascii_lowercase(),"state":terminal,"errorCode":"capture_failed"}),
                    )
                } else {
                    assert!(request.is("GET", "/v1/template-builds/build-1"));
                    reply(200, build_row(terminal, Value::Null))
                }
            });
            save_login(tmp.path(), &server.url, &sdk_key('B'));
            let mut args = match kind {
                "community" => vec![
                    "template",
                    "create",
                    "--community",
                    "ubuntu-26.04",
                    "--pool",
                    "builders",
                ],
                "build" => vec![
                    "template",
                    "builds",
                    "start",
                    "--template",
                    "base",
                    "--dockerfile",
                    source.to_str().unwrap(),
                    "--pool",
                    "builders",
                ],
                _ => vec!["sandbox", "capture", "sbx-1", "--new-template", "new"],
            };
            args.extend(["--wait", "--json"]);
            let out = wssp(tmp.path(), &args);
            assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
            let error: Value = serde_json::from_slice(&out.stderr).unwrap();
            assert_eq!(
                error["error"]["code"],
                if kind == "capture" {
                    "capture_failed"
                } else {
                    "build_placement_failed"
                }
            );
        }
    }
}

#[test]
fn build_cache_hit_human_output_shows_join_and_cache_flags() {
    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("Dockerfile");
    fs::write(&source, "FROM base").unwrap();
    let server = Server::new(|_, request| {
        if let Some(answer) = mutation_resolution(request) {
            return answer;
        }
        assert!(request.is("POST", "/v1/template-builds"));
        let mut build = build_row("SUCCEEDED", Value::Null);
        build["cacheHitRevisionId"] = json!("rev-cached");
        reply(
            201,
            json!({"build":build,"joined":false,"cacheHit":true,"contextUpload":null}),
        )
    });
    save_login(tmp.path(), &server.url, &sdk_key('B'));
    let out = wssp(
        tmp.path(),
        &[
            "template",
            "builds",
            "start",
            "--template",
            "base",
            "--dockerfile",
            source.to_str().unwrap(),
            "--pool",
            "builders",
        ],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    for expected in [
        "joined: false",
        "cacheHit: true",
        "cacheHitRevisionId: rev-cached",
    ] {
        assert!(text(&out.stdout).contains(expected));
    }
}

#[test]
fn build_logs_reports_gaps_and_dispatch_restarts_and_waits_before_output_exists() {
    let tmp = tempfile::tempdir().unwrap();
    let pages = std::sync::atomic::AtomicUsize::new(0);
    let server = Server::new(move |_, request| {
        if request.is("GET", "/v1/template-builds/build-1") {
            return reply(200, build_row("RUNNING", Value::Null));
        }
        assert!(request.is("GET", "/v1/template-builds/build-1/logs"));
        let i = pages.fetch_add(1, Ordering::SeqCst);
        assert!(request.target.contains("waitMs=25000"));
        let mut output = match i {
            0 => Value::Null,
            1 => output_page_at(0, &[("stdout", b"head")], None, false),
            2 => output_page_at(0, &[("stdout", b"again")], None, false),
            _ => output_page_at(9, &[("stdout", b"tail")], Some(0), true),
        };
        if i > 0 {
            output["nextCursor"] = json!(format!("c{i}"));
            output["attempt"] = json!(if i == 1 { 1 } else { 2 });
            output["hasMore"] = json!(i < 3);
        }
        if i == 3 {
            output["gaps"] = json!([{"start":5,"end":9}]);
        }
        reply(
            200,
            json!({"buildId":"build-1","step":{"n":0,"state":if i==3 {"succeeded"} else {"running"}},"output":output,"hints":[]}),
        )
    });
    save_login(tmp.path(), &server.url, &sdk_key('B'));
    let out = wssp(
        tmp.path(),
        &[
            "template", "builds", "logs", "build-1", "--step", "0", "--follow",
        ],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(out.stdout, b"headagaintail");
    assert!(text(&out.stderr).contains("command restarted"));
    assert!(text(&out.stderr).contains("output bytes 5–9 were not retained"));
    assert_eq!(server.requests().len(), 5);
}

#[test]
fn build_logs_follow_paces_immediate_empty_idle_cycles() {
    let tmp = tempfile::tempdir().unwrap();
    let times = Arc::new(Mutex::new(Vec::new()));
    let observed = times.clone();
    let server = Server::new(move |i, request| {
        if matches!(i, 0 | 2) {
            return reply(502, json!("bad gateway"));
        }
        if request.is("GET", "/v1/template-builds/build-1") {
            return reply(200, build_row("RUNNING", Value::Null));
        }
        assert!(request.is("GET", "/v1/template-builds/build-1/logs"));
        assert!(request.target.contains("waitMs=25000"));
        let mut times = observed.lock().unwrap();
        times.push(Instant::now());
        assert!(times.len() <= 4);
        reply(
            200,
            json!({"buildId":"build-1","step":{"n":0,"state":if times.len()==4 {"succeeded"} else {"running"}},"output":null,"hints":[]}),
        )
    });
    save_login(tmp.path(), &server.url, &sdk_key('B'));
    let out = wssp(
        tmp.path(),
        &[
            "template", "builds", "logs", "build-1", "--step", "0", "--follow",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let requests = server.requests();
    assert_eq!(requests[0].target, requests[1].target);
    assert_eq!(requests[2].target, requests[3].target);
    let times = times.lock().unwrap();
    assert_eq!(times.len(), 4);
    // A cycle under 500 ms sleeps for one second; allow scheduling slack.
    for pair in times.windows(2) {
        let interval = pair[1].duration_since(pair[0]);
        assert!(
            interval >= Duration::from_millis(400),
            "idle interval: {interval:?}"
        );
    }
}

#[test]
fn build_logs_follow_drains_and_exits_when_the_build_ends_before_the_step() {
    for (build_state, step_state, failure_step) in [
        ("CANCELLED", "pending", None),
        ("CANCELLED", "running", None),
        ("FAILED", "pending", Some(0)),
        ("FAILED", "pending", None),
        ("FAILED", "running", None),
        ("SUCCEEDED", "pending", None),
        ("SUCCEEDED", "running", None),
    ] {
        for json in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let server = Server::new(move |i, request| {
                if i == 1 {
                    assert!(request.is("GET", "/v1/template-builds/build-1"));
                    let mut build = build_row(build_state, Value::Null);
                    build["failureStepIndex"] = json!(failure_step);
                    return reply(200, build);
                }
                assert!(request.is("GET", "/v1/template-builds/build-1/logs"));
                assert!(request.target.contains("step=1"));
                assert_eq!(request.target.contains("waitMs="), i == 0);
                let output = if step_state == "pending" {
                    assert!(i <= 2, "follow did not stop for an unstarted step");
                    Value::Null
                } else if i == 0 {
                    output_page_at(0, &[("stdout", b"head\n")], None, false)
                } else {
                    assert!(i <= 3, "follow did not stop after draining");
                    if i == 3 {
                        assert!(request.target.contains("cursor=tail-1"));
                    }
                    let mut output =
                        output_page_at((i - 1) * 5, &[("stdout", b"tail\n")], None, false);
                    output["hasMore"] = json!(i == 2);
                    output["nextCursor"] = json!(format!("tail-{}", i - 1));
                    output
                };
                reply(
                    200,
                    json!({"buildId":"build-1","step":{"n":1,"state":step_state},"output":output,"hints":[]}),
                )
            });
            save_login(tmp.path(), &server.url, &sdk_key('B'));
            let mut args = vec![
                "template", "builds", "logs", "build-1", "--step", "1", "--follow",
            ];
            if json {
                args.push("--json");
            }
            let out = wssp(tmp.path(), &args);
            assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
            assert_eq!(
                text(&out.stderr),
                format!("# build {build_state}; step 1 did not finish\n")
            );
            if json {
                let pages: Vec<Value> = text(&out.stdout)
                    .lines()
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect();
                assert_eq!(pages.len(), if step_state == "pending" { 2 } else { 3 });
                if step_state == "running" {
                    let head = output_page_at(0, &[("stdout", b"head\n")], None, false);
                    assert_eq!(pages[0]["output"], head);
                    for (index, page) in pages.iter().enumerate().skip(1) {
                        let mut expected =
                            output_page_at(index * 5, &[("stdout", b"tail\n")], None, false);
                        expected["hasMore"] = json!(index == 1);
                        expected["nextCursor"] = json!(format!("tail-{index}"));
                        assert_eq!(page["output"], expected);
                    }
                } else {
                    assert!(pages.iter().all(|page| page["output"].is_null()));
                }
            } else if step_state == "pending" {
                assert!(out.stdout.is_empty());
            } else {
                assert_eq!(out.stdout, b"head\ntail\ntail\n");
            }
            assert_eq!(
                server.requests().len(),
                if step_state == "pending" { 3 } else { 4 }
            );
        }
    }
}

#[test]
fn build_logs_follow_finishes_the_step_during_the_final_drain() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|i, request| {
        if i == 1 {
            assert!(request.is("GET", "/v1/template-builds/build-1"));
            return reply(200, build_row("SUCCEEDED", Value::Null));
        }
        assert!(request.is("GET", "/v1/template-builds/build-1/logs"));
        assert!(i <= 2);
        reply(
            200,
            json!({"buildId":"build-1","step":{"n":0,"state":if i==0 {"running"} else {"succeeded"}},"output":null,"hints":[]}),
        )
    });
    save_login(tmp.path(), &server.url, &sdk_key('B'));
    let out = wssp(
        tmp.path(),
        &[
            "template", "builds", "logs", "build-1", "--step", "0", "--follow",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(out.stderr.is_empty());
    assert_eq!(server.requests().len(), 3);
}

#[test]
fn build_logs_into_a_closed_stdout_exit_141() {
    for json in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(|_, request| {
            assert!(request.is("GET", "/v1/template-builds/build-1/logs"));
            // Keep producing output so a closed reader must be detected.
            let mut output = output_page(&[("stdout", b"chunk\n")], None, false);
            output["hasMore"] = json!(true);
            reply(
                200,
                json!({"buildId":"build-1","step":{"n":0,"state":"running"},"output":output,"hints":[]}),
            )
        });
        save_login(tmp.path(), &server.url, &sdk_key('B'));
        let mut args = vec![
            "template", "builds", "logs", "build-1", "--step", "0", "--follow",
        ];
        if json {
            args.push("--json");
        }
        let out = run_with(command(tmp.path(), &args), true);
        assert_eq!(out.status.code(), Some(141), "{}", text(&out.stderr));
        if json {
            let error: Value = serde_json::from_slice(&out.stderr).unwrap();
            assert_eq!(error["error"]["code"], "output_closed");
        }
        assert_eq!(server.requests().len(), 1);
    }
}

#[test]
fn build_logs_follow_exits_for_failed_step_without_an_output_watermark() {
    let mut output = output_page(&[("stdout", b"failed\n")], None, false);
    output["state"] = json!("UNKNOWN_OUTCOME");
    let out = against(
        reply(
            200,
            json!({"buildId":"build-1","step":{"n":0,"state":"failed"},"output":output,"hints":[]}),
        ),
        &[
            "template", "builds", "logs", "build-1", "--step", "0", "--follow",
        ],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(out.stdout, b"failed\n");
}

#[test]
fn login_templates_requires_explicit_write_access_before_network() {
    for flags in [vec!["--templates"], vec!["--access", "read", "--templates"]] {
        let tmp = tempfile::tempdir().unwrap();
        let mut args = vec!["login", "--server", "http://127.0.0.1:1"];
        args.extend(flags);
        let out = wssp(tmp.path(), &args);
        assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
        assert!(text(&out.stderr).contains("--access"));
        assert!(!login_file(tmp.path()).exists());
    }
}

#[test]
fn login_templates_scope_warning_and_whoami_follow_the_granted_scopes() {
    for template_scopes in [
        vec![],
        vec!["templates:write"],
        vec!["templates:build"],
        vec!["templates:write", "templates:build"],
    ] {
        let granted = template_scopes.len() == 2;
        let tmp = tempfile::tempdir().unwrap();
        let secret = sdk_key('T');
        let mut scopes = vec!["sandboxes:read", "sandboxes:create"];
        scopes.extend(template_scopes);
        let server = Server::new(move |i, request| match i {
            0 => {
                assert_eq!(request.json()["scope"], "user-login access:write templates");
                reply(200, issued(600, 1))
            }
            1 => {
                let mut response = minted(&secret);
                response["json"]["scopes"] = json!(scopes);
                reply(200, response)
            }
            _ => {
                assert!(request.is("GET", "/v1/key"));
                let mut response = key_info();
                response["scopes"] = json!(scopes);
                reply(200, response)
            }
        });
        let out = wssp(
            tmp.path(),
            &[
                "login",
                "--server",
                &server.url,
                "--access",
                "write",
                "--templates",
                "--json",
            ],
        );
        assert!(out.status.success(), "{}", text(&out.stderr));
        let lines: Vec<Value> = text(&out.stdout)
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines[0]["requested"], "user-login access:write templates");
        assert_eq!(lines[1]["templates"], granted);
        assert_eq!(
            lines[1]["warnings"]
                .to_string()
                .contains("you asked for templates; the approval did not grant them"),
            !granted
        );
        for flags in [
            vec!["whoami", "--offline", "--json"],
            vec!["whoami", "--json"],
        ] {
            let out = wssp(tmp.path(), &flags);
            assert!(out.status.success(), "{}", text(&out.stderr));
            let body: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(body["templates"], granted);
            assert_eq!(body["login"]["templates"], granted);
        }
        let out = wssp(tmp.path(), &["whoami"]);
        assert!(out.status.success());
        assert!(text(&out.stdout).contains(&format!("key template authoring: {granted}")));
    }
}

#[test]
fn login_templates_falls_back_on_an_old_server_and_warns_about_missing_authoring() {
    let tmp = tempfile::tempdir().unwrap();
    let secret = sdk_key('T');
    let server = Server::new(move |i, request| match i {
        0 => {
            assert_eq!(request.json()["scope"], "user-login access:write templates");
            reply(400, json!({"error":"invalid_scope"}))
        }
        1 => {
            assert_eq!(request.json()["scope"], "user-login");
            reply(200, issued(600, 1))
        }
        2 => reply(200, minted(&secret)),
        _ => panic!("unexpected request"),
    });
    let out = wssp(
        tmp.path(),
        &[
            "login",
            "--server",
            &server.url,
            "--access",
            "write",
            "--templates",
            "--json",
        ],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let lines: Vec<Value> = text(&out.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let warnings = lines[1]["warnings"].to_string();
    assert!(warnings.contains("this server does not accept login requests"));
    assert!(warnings.contains("you asked for templates; the approval did not grant them"));
}

#[test]
fn whoami_offline_with_environment_credentials_does_not_guess_template_authority() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cmd = command(tmp.path(), &["whoami", "--offline", "--json"]);
    cmd.env("WSSP_SERVER", "http://127.0.0.1:1");
    cmd.env("WSSP_API_KEY", sdk_key('T'));
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(body.get("templates").is_none());
    assert!(body.get("templatesRetire").is_none());
    assert!(body.get("credentials").is_none());
}

#[test]
fn nested_virt_cli_flags_send_shared_api_field_and_preserve_omission() {
    for kind in ["sandbox", "build"] {
        for (flag, expected) in [
            (None, None),
            (Some("--nested-virt"), Some(true)),
            (Some("--nested-virt=false"), Some(false)),
            (Some("--no-nested-virt"), Some(false)),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let source = tmp.path().join("Dockerfile");
            fs::write(&source, "FROM base\nRUN true\n").unwrap();
            let server = Server::new(move |_, request| {
                if let Some(reply) = mutation_resolution(request) {
                    return reply;
                }
                if request.is("GET", "/v1/operations/op-1") {
                    return reply(
                        200,
                        json!({"id":"op-1", "sandboxId":"sbx-1", "state":"QUEUED"}),
                    );
                }
                assert_eq!(
                    request.json().get("nestedVirt").and_then(Value::as_bool),
                    expected
                );
                assert!(request.header("idempotency-key").is_some());
                match kind {
                    "sandbox" => {
                        assert!(request.is("POST", "/v1/sandboxes"));
                        reply(
                            202,
                            json!({"operationId":"op-1", "state":"QUEUED",
                            "location":"/v1/operations/op-1"}),
                        )
                    }
                    _ => {
                        assert!(request.is("POST", "/v1/template-builds"));
                        reply(
                            201,
                            json!({"build":{"id":"build-1"}, "joined":false, "cacheHit":false}),
                        )
                    }
                }
            });
            save_login(tmp.path(), &server.url, &sdk_key('N'));
            let mut args = match kind {
                "sandbox" => vec!["sandbox", "create", "--template", "revision/rev-1"],
                _ => vec![
                    "template",
                    "build",
                    "start",
                    "--template",
                    "Base",
                    "--dockerfile",
                    source.to_str().unwrap(),
                ],
            };
            args.extend(["--host", "Local", "--json"]);
            if let Some(flag) = flag {
                args.push(flag);
            }
            let out = wssp(tmp.path(), &args);
            assert!(out.status.success(), "{}", text(&out.stderr));
            assert!(
                server
                    .requests()
                    .iter()
                    .any(|request| request.method == "POST")
            );
        }
    }
}

#[test]
fn login_retire_and_credentials_require_write_access_before_network() {
    for flags in [
        vec!["--templates-retire"],
        vec!["--access", "read", "--templates-retire"],
        vec!["--credentials", "read"],
        vec!["--access", "read", "--credentials", "read"],
        vec!["--access", "write", "--credentials", "read,read"],
        vec!["--access", "write", "--credentials", "use"],
        vec!["--access", "write", "--credentials", "use:"],
        vec!["--access", "write", "--credentials", "use:all,codex"],
        vec!["--access", "write", "--credentials", "admin"],
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let mut args = vec!["login", "--server", "http://127.0.0.1:1"];
        args.extend(flags);
        let out = wssp(tmp.path(), &args);
        assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
        assert!(!login_file(tmp.path()).exists());
    }
}

#[test]
fn login_retire_and_credentials_scope_warnings_and_whoami() {
    // 1. Selected login allowlist: requests read + use:codex,claude; approval grants read + use (codex only).
    let tmp = tempfile::tempdir().unwrap();
    let secret = sdk_key('R');
    let granted_scopes = vec![
        "sandboxes:read",
        "sandboxes:create",
        "templates:retire",
        "credentials:read",
        "credentials:use",
    ];
    let server = Server::new(move |i, request| match i {
        0 => {
            assert_eq!(
                request.json()["scope"],
                "user-login access:write templates-retire credentials:read credentials-use:codex,claude"
            );
            reply(200, issued(600, 1))
        }
        1 => {
            let mut response = minted(&secret);
            response["json"]["scopes"] = json!(granted_scopes);
            response["json"]["credentialMode"] = json!("SELECTED");
            response["json"]["credentialIds"] = json!(["cred-1"]);
            reply(200, response)
        }
        _ => {
            assert!(request.is("GET", "/v1/key"));
            let mut response = key_info();
            response["scopes"] = json!(granted_scopes);
            response["credentialMode"] = json!("selected");
            response["credentials"] = json!([{ "id": "cred-1", "name": "codex" }]);
            reply(200, response)
        }
    });
    let out = wssp(
        tmp.path(),
        &[
            "login",
            "--server",
            &server.url,
            "--access",
            "write",
            "--templates-retire",
            "--credentials",
            "read",
            "--credentials",
            "use:codex,claude",
            "--json",
        ],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let lines: Vec<Value> = text(&out.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        lines[0]["requested"],
        "user-login access:write templates-retire credentials:read credentials-use:codex,claude"
    );
    assert_eq!(lines[1]["templatesRetire"], true);
    assert_eq!(lines[1]["credentials"], json!(["read", "use"]));
    assert_eq!(lines[1]["credentialUse"], json!(["codex"]));
    let warnings = lines[1]["warnings"].to_string();
    assert!(warnings.contains("different tool sign-ins than you requested"));
    assert!(!warnings.contains("credentials:read"));
    assert!(!warnings.contains("template archiving"));

    let offline = wssp(tmp.path(), &["whoami", "--offline", "--json"]);
    assert!(offline.status.success(), "{}", text(&offline.stderr));
    let offline_body: Value = serde_json::from_slice(&offline.stdout).unwrap();
    assert_eq!(offline_body["templatesRetire"], true);
    assert_eq!(offline_body["credentials"], json!(["read", "use"]));
    assert_eq!(offline_body["credentialUse"], json!(["cred-1"]));

    let online = wssp(tmp.path(), &["whoami", "--json"]);
    assert!(online.status.success(), "{}", text(&online.stderr));
    let online_body: Value = serde_json::from_slice(&online.stdout).unwrap();
    assert_eq!(online_body["credentialUse"], json!(["codex"]));

    let out = wssp(tmp.path(), &["whoami"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("template archive, retire and delete: true"));
    assert!(stdout.contains("credentials: read, use (codex)"));
    assert!(stdout.contains("key template archive, retire and delete: true"));
    assert!(stdout.contains("key credentials: read, use (codex)"));

    // 2. Explicit `use:all` login prints `use (all)` in whoami and warns if not granted.
    let tmp_all = tempfile::tempdir().unwrap();
    let secret_all = sdk_key('A');
    let all_scopes = vec!["sandboxes:read", "sandboxes:create", "credentials:use"];
    let server_all = Server::new(move |i, request| match i {
        0 => {
            assert_eq!(
                request.json()["scope"],
                "user-login access:write credentials-use-all"
            );
            reply(200, issued(600, 1))
        }
        1 => {
            let mut response = minted(&secret_all);
            response["json"]["scopes"] = json!(all_scopes);
            response["json"]["credentialMode"] = json!("ALL_OWNED");
            response["json"]["credentialIds"] = json!([]);
            reply(200, response)
        }
        _ => {
            assert!(request.is("GET", "/v1/key"));
            let mut response = key_info();
            response["scopes"] = json!(all_scopes);
            response["credentialMode"] = json!("allOwned");
            response["credentials"] = json!([]);
            reply(200, response)
        }
    });
    let out = wssp(
        tmp_all.path(),
        &[
            "login",
            "--server",
            &server_all.url,
            "--access",
            "write",
            "--credentials",
            "use:all",
            "--json",
        ],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    let lines: Vec<Value> = text(&out.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines[1]["credentialUse"], json!("all"));
    let out = wssp(tmp_all.path(), &["whoami"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("credentials: use (all)"));
    assert!(text(&out.stdout).contains("key credentials: use (all)"));
}

#[test]
fn template_tags_and_retirement_moves() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|_, request| {
        if request.is("GET", "/v1/capabilities") {
            return reply(200, json!({"features": ["templates.tags"]}));
        }
        if request.is("GET", "/v1/templates") {
            return reply(
                200,
                json!({"items": [{"id": "tpl-1", "slug": "tools", "label": "Tools", "archivedAt": null}], "nextCursor": null}),
            );
        }
        if request.is("GET", "/v1/templates/tpl-1/revisions") {
            return reply(
                200,
                json!({"items": [
                {"id": "rev-2", "revision": 2, "tags": ["latest", "old"], "retiredAt": null},
                {"id": "rev-3", "revision": 3, "tags": [], "retiredAt": null, "pendingVerify": false, "source": {"kind": "CAPTURE"}}
            ], "nextCursor": null}),
            );
        }
        if request.is("POST", "/v1/templates/tpl-1/revisions/rev-2/retire") {
            if request.json() == json!({}) {
                return api_error(409, "sandbox.template_revision_tagged", "tagged", None);
            }
            assert_eq!(
                request.json(),
                json!({"tagMoves": [{"tag": "latest", "revisionId": "rev-3"}, {"tag": "old", "revisionId": null}]})
            );
            return reply(
                200,
                json!({"id": "rev-2", "templateId": "tpl-1", "revision": 2, "retiredAt": "now"}),
            );
        }
        if request.is("PUT", "/v1/templates/tpl-1/tags/latest") {
            assert_eq!(request.json(), json!({"revisionId": "rev-3"}));
            return reply(
                200,
                json!({"templateId": "tpl-1", "tag": "latest", "revisionId": "rev-3"}),
            );
        }
        assert!(request.is("DELETE", "/v1/templates/tpl-1/tags/latest"));
        assert!(request.body.is_empty());
        reply(
            200,
            json!({"templateId": "tpl-1", "tag": "latest", "deleted": true}),
        )
    });
    save_login(tmp.path(), &server.url, &sdk_key('A'));
    let duplicate = wssp(
        tmp.path(),
        &[
            "template",
            "retire",
            "tools",
            "2",
            "--move-tag",
            "latest=3",
            "--drop-tag",
            "latest",
            "--yes",
        ],
    );
    assert_eq!(duplicate.status.code(), Some(2));
    assert!(server.requests().is_empty());
    let invalid = wssp(
        tmp.path(),
        &["template", "tag", "set", "tools", "bad!", "3"],
    );
    assert_eq!(invalid.status.code(), Some(2));
    assert!(server.requests().is_empty());
    let unconfirmed = wssp(
        tmp.path(),
        &["template", "tag", "rm", "tools", "latest", "--json"],
    );
    assert_eq!(unconfirmed.status.code(), Some(2));
    assert!(server.requests().is_empty());
    let moved = wssp(
        tmp.path(),
        &[
            "template",
            "retire",
            "tools",
            "2",
            "--move-tag",
            "latest=#3",
            "--drop-tag",
            "old",
            "--yes",
        ],
    );
    assert!(moved.status.success(), "{}", text(&moved.stderr));
    let conflict = wssp(tmp.path(), &["template", "retire", "tools", "2", "--yes"]);
    assert_eq!(conflict.status.code(), Some(10));
    let message = text(&conflict.stderr);
    assert!(
        message.contains("wssp template retire tpl-1 rev-2 --move-tag latest=rev-3"),
        "{message}"
    );
    let set = wssp(
        tmp.path(),
        &["template", "tag", "set", "tools", "latest", "3"],
    );
    assert!(set.status.success(), "{}", text(&set.stderr));
    assert!(
        text(&set.stdout).contains("tag latest of template tools now points at revision rev-3")
    );
    let set_json = wssp(
        tmp.path(),
        &["template", "tag", "set", "tools", "latest", "3", "--json"],
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&set_json.stdout).unwrap()["revisionId"],
        "rev-3"
    );
    let rm = wssp(
        tmp.path(),
        &["template", "tag", "rm", "tools", "latest", "--yes"],
    );
    assert!(rm.status.success(), "{}", text(&rm.stderr));
    assert!(text(&rm.stdout).contains("removed tag latest"));
    let rm_json = wssp(
        tmp.path(),
        &[
            "template", "tag", "rm", "tools", "latest", "--yes", "--json",
        ],
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&rm_json.stdout).unwrap()["deleted"],
        true
    );
    let get = wssp(tmp.path(), &["template", "get", "tools"]);
    assert!(get.status.success(), "{}", text(&get.stderr));
    assert!(text(&get.stdout).contains("tags: latest, old"));
    let get_json = wssp(tmp.path(), &["template", "get", "tools", "--json"]);
    assert_eq!(
        serde_json::from_slice::<Value>(&get_json.stdout).unwrap()["revisions"][0]["tags"],
        json!(["latest", "old"])
    );

    let old_tmp = tempfile::tempdir().unwrap();
    let old_server = Server::new(|_, request| {
        assert!(request.is("GET", "/v1/capabilities"));
        reply(200, json!({"features": []}))
    });
    save_login(old_tmp.path(), &old_server.url, &sdk_key('A'));
    for args in [
        vec!["template", "tag", "set", "tools", "latest", "3"],
        vec!["template", "tag", "rm", "tools", "latest", "--yes"],
        vec![
            "template",
            "retire",
            "tools",
            "2",
            "--drop-tag",
            "latest",
            "--yes",
        ],
    ] {
        let result = wssp(old_tmp.path(), &args);
        assert!(!result.status.success());
        assert!(text(&result.stderr).contains("upgrade the server"));
    }
}

#[test]
fn retirement_overflow_and_capacity_advice() {
    for overflow in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(move |_, request| {
            if request.is("GET", "/v1/templates") {
                return reply(
                    200,
                    json!({"items": [{"id": "tpl-1", "slug": "tools", "archivedAt": null, "community": null}], "nextCursor": null}),
                );
            }
            if request.is("GET", "/v1/templates/tpl-1/revisions") {
                return reply(
                    200,
                    json!({"items": [
                    {"id": "old", "revision": 1, "retiredAt": null, "tags": ["first", "second"], "tagsTruncated": overflow},
                    {"id": "space", "revision": 2, "retiredAt": null, "source": {"kind": "BUILD"}, "tags": (0..31).map(|i| format!("tag{i}")).collect::<Vec<_>>()},
                    {"id": "full", "revision": 3, "retiredAt": null, "source": {"kind": "BUILD"}, "tags": (0..32).map(|i| format!("full{i}")).collect::<Vec<_>>()}
                ], "nextCursor": null}),
                );
            }
            api_error(409, "sandbox.template_revision_tagged", "tagged", None)
        });
        save_login(tmp.path(), &server.url, &sdk_key('A'));
        let get = wssp(tmp.path(), &["template", "get", "tools"]);
        assert!(get.status.success(), "{}", text(&get.stderr));
        assert_eq!(
            text(&get.stdout).contains("(more tags not shown)"),
            overflow
        );
        let out = wssp_at_terminal(
            tmp.path(),
            &["template", "retire", "tools", "1"],
            "y\n",
            BOTH,
        );
        assert_eq!(out.code, Some(10), "{}", out.screen);
        if overflow {
            assert!(out.screen.contains("more than 32 tags"), "{}", out.screen);
            assert!(
                out.screen.matches("wssp template tag rm").count() >= 2,
                "{}",
                out.screen
            );
        } else {
            assert!(
                out.screen.contains("--move-tag first=space"),
                "{}",
                out.screen
            );
            assert!(out.screen.contains("--drop-tag second"), "{}", out.screen);
            assert!(
                !out.screen.contains("--move-tag first=full"),
                "{}",
                out.screen
            );
        }
    }
}

#[test]
fn retirement_advice_respects_template_and_scopes() {
    for kind in ["archived", "community"] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(move |_, request| {
            if request.is("GET", "/v1/templates") {
                return reply(
                    200,
                    json!({"items": [{"id": "tpl-1", "slug": "tools", "archivedAt": if kind == "archived" { json!("now") } else { Value::Null }, "community": if kind == "community" { json!({"source": "ubuntu-26.04", "refresh": true}) } else { Value::Null }}], "nextCursor": null}),
                );
            }
            if request.is("GET", "/v1/templates/tpl-1/revisions") {
                return reply(
                    200,
                    json!({"items": [
                    {"id": "old", "revision": 1, "retiredAt": null, "tags": ["latest"]},
                    {"id": "build", "revision": 2, "retiredAt": null, "source": {"kind": "BUILD"}},
                    {"id": "capture", "revision": 3, "retiredAt": null, "source": {"kind": "CAPTURE"}}
                ], "nextCursor": null}),
                );
            }
            api_error(409, "sandbox.template_revision_tagged", "tagged", None)
        });
        save_login(tmp.path(), &server.url, &sdk_key('A'));
        let out = wssp(tmp.path(), &["template", "retire", "tools", "1", "--yes"]);
        let message = text(&out.stderr);
        assert!(message.contains("--drop-tag latest"), "{message}");
        assert!(!message.contains("--move-tag latest=capture"), "{message}");
        if kind == "archived" {
            assert!(!message.contains("wssp template archive"), "{message}");
        }
        assert_eq!(
            message.contains("--move-tag latest=build"),
            kind == "community",
            "{message}"
        );
    }
    for scope in ["templates:write", "templates:retire"] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(move |_, request| {
            if request.is("GET", "/v1/capabilities") {
                return reply(200, json!({"features": ["templates.tags"]}));
            }
            if request.is("GET", "/v1/templates") {
                return reply(
                    200,
                    json!({"items": [{"id": "tpl-1", "slug": "tools", "archivedAt": null}], "nextCursor": null}),
                );
            }
            if request.is("GET", "/v1/templates/tpl-1/revisions") {
                return reply(
                    200,
                    json!({"items": [{"id": "old", "revision": 1}, {"id": "new", "revision": 2}], "nextCursor": null}),
                );
            }
            api_error(
                403,
                "forbidden",
                "denied",
                Some(json!({"missingScopes": [scope]})),
            )
        });
        save_login(tmp.path(), &server.url, &sdk_key('A'));
        let out = wssp(
            tmp.path(),
            &[
                "template",
                "retire",
                "tools",
                "1",
                "--move-tag",
                "latest=2",
                "--yes",
            ],
        );
        let message = text(&out.stderr);
        assert!(
            message.contains("--access write --templates --templates-retire"),
            "{message}"
        );
        assert!(
            message.contains("Also create, build and capture templates"),
            "{message}"
        );
        assert!(
            message.contains("Also archive, retire and permanently delete templates"),
            "{message}"
        );
        if scope == "templates:retire" {
            let drop = wssp(
                tmp.path(),
                &[
                    "template",
                    "retire",
                    "tools",
                    "1",
                    "--drop-tag",
                    "latest",
                    "--yes",
                ],
            );
            let message = text(&drop.stderr);
            assert!(
                message.contains("--access write --templates-retire"),
                "{message}"
            );
            assert!(
                !message.contains("Also create, build and capture templates"),
                "{message}"
            );
        }
    }
}

#[test]
fn template_tag_errors_are_json_and_missing_tag_is_explained() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|_, request| {
        if request.is("GET", "/v1/capabilities") {
            return reply(200, json!({"features": ["templates.tags"]}));
        }
        if request.is("GET", "/v1/templates") {
            return reply(
                200,
                json!({"items": [{"id": "tpl-1", "slug": "tools", "archivedAt": null}], "nextCursor": null}),
            );
        }
        if request.is("GET", "/v1/templates/tpl-1/revisions") {
            return reply(
                200,
                json!({"items": [{"id": "rev-1", "revision": 1}], "nextCursor": null}),
            );
        }
        api_error(404, "sandbox.template_not_found", "not found", None)
    });
    save_login(tmp.path(), &server.url, &sdk_key('A'));
    let rm = wssp(
        tmp.path(),
        &["template", "tag", "rm", "tools", "latest", "--yes"],
    );
    assert_eq!(rm.status.code(), Some(3));
    assert!(text(&rm.stderr).contains("tag latest is not set on template tools"));
    for args in [
        vec!["template", "tag", "set", "tools", "latest", "1", "--json"],
        vec![
            "template", "tag", "rm", "tools", "latest", "--yes", "--json",
        ],
    ] {
        let out = wssp(tmp.path(), &args);
        assert_eq!(out.status.code(), Some(3));
        let parsed: Value = serde_json::from_slice(&out.stderr).unwrap();
        assert_eq!(parsed["error"]["code"], "sandbox.template_not_found");
    }
}

#[test]
fn template_archive_retire_and_delete_commands() {
    // 1. Archive requires --yes non-interactively, resolves slug -> logical ID, sends Idempotency-Key.
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|_, request| {
        if request.is("GET", "/v1/templates") {
            return reply(
                200,
                json!({
                    "items": [{
                        "id": "tpl-logical-1",
                        "slug": "dev-base",
                        "label": "Dev Base",
                        "archivedAt": null
                    }],
                    "nextCursor": null
                }),
            );
        }
        assert!(request.is("POST", "/v1/templates/tpl-logical-1/retire"));
        assert!(request.header("idempotency-key").is_some());
        reply(
            200,
            json!({
                "id": "tpl-logical-1",
                "slug": "dev-base",
                "label": "Dev Base",
                "archivedAt": "2026-12-09T12:00:00Z",
                "createdAt": "2026-12-01T00:00:00Z",
                "updatedAt": "2026-12-09T12:00:00Z",
                "imagePlacement": "INHERIT",
                "captureKeep": 3,
                "pruneAfterDays": null
            }),
        )
    });
    save_login(tmp.path(), &server.url, &sdk_key('A'));
    // Missing --yes fails with Usage (2) before POST.
    let no_yes = wssp(tmp.path(), &["template", "archive", "dev-base", "--json"]);
    assert_eq!(no_yes.status.code(), Some(2), "{}", text(&no_yes.stderr));
    assert!(
        !server
            .requests()
            .iter()
            .any(|request| request.method == "POST")
    );

    let archived = wssp(
        tmp.path(),
        &["template", "archive", "dev-base", "--yes", "--json"],
    );
    assert!(archived.status.success(), "{}", text(&archived.stderr));
    let body: Value = serde_json::from_slice(&archived.stdout).unwrap();
    assert_eq!(body["id"], "tpl-logical-1");
    assert_eq!(body["archivedAt"], "2026-12-09T12:00:00Z");

    // 2. Retire revision resolves template slug + revision #2 -> rev-2 and posts with Idempotency-Key.
    let tmp2 = tempfile::tempdir().unwrap();
    let rev_server = Server::new(|_, request| {
        if request.is("GET", "/v1/templates") {
            return reply(
                200,
                json!({"items": [{"id": "tpl-1", "slug": "dev-base", "label": "Dev Base", "archivedAt": null}], "nextCursor": null}),
            );
        }
        if request.is("GET", "/v1/templates/tpl-1/revisions") {
            return reply(
                200,
                json!({"items": [{"id": "rev-2", "revision": 2}], "nextCursor": null}),
            );
        }
        assert!(request.is("POST", "/v1/templates/tpl-1/revisions/rev-2/retire"));
        assert!(request.header("idempotency-key").is_some());
        assert_eq!(request.json(), json!({}));
        reply(
            200,
            json!({
                "id": "rev-2",
                "templateId": "tpl-1",
                "revision": 2,
                "retiredAt": "2026-12-09T12:05:00Z"
            }),
        )
    });
    save_login(tmp2.path(), &rev_server.url, &sdk_key('A'));
    let retired = wssp(
        tmp2.path(),
        &["template", "retire", "dev-base", "#2", "--yes", "--json"],
    );
    assert!(retired.status.success(), "{}", text(&retired.stderr));
    let body: Value = serde_json::from_slice(&retired.stdout).unwrap();
    assert_eq!(body["id"], "rev-2");
    assert_eq!(body["retiredAt"], "2026-12-09T12:05:00Z");

    // 3. Scope hint on a 403 naming templates:retire mentions --templates-retire;
    //    a 403 that names no missing scope (an inactive credential, an
    //    allowlist) keeps the server error without that advice.
    let tmp_denied = tempfile::tempdir().unwrap();
    let denied_server = Server::new(|_, _| {
        api_error(
            403,
            "FORBIDDEN",
            "This key cannot perform this action.",
            Some(json!({"missingScopes": ["templates:retire"]})),
        )
    });
    save_login(tmp_denied.path(), &denied_server.url, &sdk_key('F'));
    let denied = wssp(
        tmp_denied.path(),
        &["template", "archive", "tpl-1", "--yes"],
    );
    assert_eq!(denied.status.code(), Some(8), "{}", text(&denied.stderr));
    assert!(text(&denied.stderr).contains("--templates-retire"));
    let tmp_plain = tempfile::tempdir().unwrap();
    let plain_server = Server::new(|_, _| {
        api_error(
            403,
            "FORBIDDEN",
            "This key cannot perform this action.",
            None,
        )
    });
    save_login(tmp_plain.path(), &plain_server.url, &sdk_key('F'));
    let plain = wssp(tmp_plain.path(), &["template", "archive", "tpl-1", "--yes"]);
    assert_eq!(plain.status.code(), Some(8), "{}", text(&plain.stderr));
    assert!(!text(&plain.stderr).contains("--templates-retire"));

    // 4. Delete checks /v1/capabilities: refuses cleanly on a server without the
    //    templates.retire release, and calls DELETE /v1/templates/{id} (no body, no
    //    idempotency key) when present; a 403 names the --templates-retire opt-in.
    let tmp3 = tempfile::tempdir().unwrap();
    let no_delete_server = Server::new(|_, request| {
        assert!(request.is("GET", "/v1/capabilities"));
        reply(200, json!({"features": ["templates.write"]}))
    });
    save_login(tmp3.path(), &no_delete_server.url, &sdk_key('D'));
    let unsupported = wssp(tmp3.path(), &["template", "delete", "tpl-1", "--yes"]);
    assert!(!unsupported.status.success());
    assert!(text(&unsupported.stderr).contains("templates.retire"));

    let tmp4 = tempfile::tempdir().unwrap();
    let delete_server = Server::new(|_, request| {
        if request.is("GET", "/v1/capabilities") {
            return reply(200, json!({"features": ["templates.retire"]}));
        }
        if request.is("GET", "/v1/templates") {
            return reply(
                200,
                json!({"items": [{"id": "tpl-arch-1", "slug": "old-tpl", "label": "Old", "archivedAt": "2026-12-01T00:00:00Z"}], "nextCursor": null}),
            );
        }
        assert!(request.is("DELETE", "/v1/templates/tpl-arch-1"));
        assert!(request.header("idempotency-key").is_none());
        reply(200, json!({"id": "tpl-arch-1", "deleted": true}))
    });
    save_login(tmp4.path(), &delete_server.url, &sdk_key('D'));
    let deleted = wssp(
        tmp4.path(),
        &["template", "delete", "old-tpl", "--yes", "--json"],
    );
    assert!(deleted.status.success(), "{}", text(&deleted.stderr));
    let body: Value = serde_json::from_slice(&deleted.stdout).unwrap();
    assert_eq!(body["id"], "tpl-arch-1");

    let tmp5 = tempfile::tempdir().unwrap();
    let delete_denied = Server::new(|_, request| {
        if request.is("GET", "/v1/capabilities") {
            return reply(200, json!({"features": ["templates.retire"]}));
        }
        if request.is("GET", "/v1/templates") {
            return reply(200, json!({"items": [], "nextCursor": null}));
        }
        api_error(
            403,
            "FORBIDDEN",
            "This key cannot perform this action.",
            Some(json!({"missingScopes": ["templates:retire"]})),
        )
    });
    save_login(tmp5.path(), &delete_denied.url, &sdk_key('D'));
    let denied = wssp(tmp5.path(), &["template", "delete", "tpl-1", "--yes"]);
    assert_eq!(denied.status.code(), Some(8), "{}", text(&denied.stderr));
    let stderr = text(&denied.stderr);
    assert!(
        stderr.contains("cannot permanently delete templates"),
        "{stderr}"
    );
    assert!(stderr.contains("--templates-retire"), "{stderr}");
    assert!(
        stderr.contains("Also archive, retire and permanently delete templates"),
        "{stderr}"
    );
    assert!(!stderr.contains("--templates'"), "{stderr}");

    // A refusal for some other missing scope keeps the server error without the
    // --templates-retire advice.
    let tmp6 = tempfile::tempdir().unwrap();
    let other_scope = Server::new(|_, request| {
        if request.is("GET", "/v1/capabilities") {
            return reply(200, json!({"features": ["templates.retire"]}));
        }
        if request.is("GET", "/v1/templates") {
            return reply(200, json!({"items": [], "nextCursor": null}));
        }
        api_error(
            403,
            "FORBIDDEN",
            "This key cannot perform this action.",
            Some(json!({"missingScopes": ["templates:read"]})),
        )
    });
    save_login(tmp6.path(), &other_scope.url, &sdk_key('D'));
    let denied = wssp(tmp6.path(), &["template", "delete", "tpl-1", "--yes"]);
    assert_eq!(denied.status.code(), Some(8), "{}", text(&denied.stderr));
    assert!(!text(&denied.stderr).contains("--templates-retire"));
}

#[test]
fn template_commands_resolve_a_slug_like_its_id_whatever_its_status() {
    // E6: `template delete <active slug>` must reach the same server answer
    // as the id ("archive it first", rc 10), not a local "not found".
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|_, request| {
        if request.is("GET", "/v1/capabilities") {
            return reply(200, json!({"features": ["templates.retire"]}));
        }
        if request.is("GET", "/v1/templates") {
            return reply(
                200,
                json!({"items": [
                    {"id": "tpl-active", "slug": "base", "label": "Base", "archivedAt": null},
                    {"id": "tpl-old", "slug": "legacy", "label": "Legacy", "archivedAt": "2026-12-01T00:00:00Z"},
                    // An archived label equal to the active slug never wins over it.
                    {"id": "tpl-decoy", "slug": "base-2025", "label": "base", "archivedAt": "2026-11-01T00:00:00Z"}
                ], "nextCursor": null}),
            );
        }
        if request.is("GET", "/v1/template-builds") {
            assert!(request.target.contains("templateId=tpl-old"), "{request:?}");
            return reply(200, json!({"items": [], "nextCursor": null}));
        }
        if request.is("GET", "/v1/templates/tpl-old/revisions") {
            return reply(200, json!({"items": [], "nextCursor": null}));
        }
        if request.is("POST", "/v1/templates/tpl-old/retire") {
            return reply(
                200,
                json!({"id": "tpl-old", "slug": "legacy", "archivedAt": "2026-12-01T00:00:00Z"}),
            );
        }
        assert!(
            request.is("DELETE", "/v1/templates/tpl-active"),
            "{request:?}"
        );
        api_error(
            409,
            "sandbox.template_not_archived",
            "Archive the template before deleting it.",
            None,
        )
    });
    save_login(tmp.path(), &server.url, &sdk_key('D'));
    let out = wssp(tmp.path(), &["template", "delete", "base", "--yes"]);
    assert_eq!(out.status.code(), Some(10), "{}", text(&out.stderr));
    // Discovery lists every status (no `status=` filter), so both match.
    assert!(
        server
            .requests()
            .iter()
            .filter(|request| request.is("GET", "/v1/templates"))
            .all(|request| !request.target.contains("status=")),
        "{:?}",
        server.requests()
    );
    assert!(text(&out.stderr).contains("Archive the template before deleting it."));
    // An archived template's slug resolves for get and archive too.
    let out = wssp(tmp.path(), &["template", "get", "legacy", "--json"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["template"]["id"], "tpl-old");
    let out = wssp(
        tmp.path(),
        &["template", "archive", "legacy", "--yes", "--json"],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    // A read filter resolves an archived slug too.
    let out = wssp(
        tmp.path(),
        &["template", "builds", "--template", "legacy", "--json"],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
}

#[test]
fn credentials_cli_definitions_list_get_add_archive_and_local_validation() {
    // Invalid definition fails locally with exit 2 BEFORE any network call or login check.
    let tmp = tempfile::tempdir().unwrap();
    let bad_file = tmp.path().join("bad.json");
    fs::write(&bad_file, r#"{"schemaVersion": 99, "id": "bad"}"#).unwrap();
    let bad = wssp(
        tmp.path(),
        &[
            "credentials",
            "definitions",
            "add",
            bad_file.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(bad.status.code(), Some(2), "{}", text(&bad.stderr));
    assert!(text(&bad.stderr).contains("definition.schema_version_unsupported"));

    // A display name with a line break, DEL or a bidi override fails locally too,
    // naming the field and the character (never the value), plain and --json.
    for (display_name, code_point) in [
        ("Tool\nSECRET", "U+000A"),
        ("Tool\u{7f}SECRET", "U+007F"),
        ("Tool\u{202e}SECRET", "U+202E"),
    ] {
        let named = tmp.path().join("named.json");
        let document = serde_json::json!({
            "schemaVersion": 1,
            "id": "demo-tool",
            "displayName": display_name,
            "login": { "command": "demo login", "method": "device-code" },
            "credentials": { "env": [{ "name": "DEMO_TOKEN", "required": true }] }
        });
        fs::write(&named, serde_json::to_string(&document).unwrap()).unwrap();
        for json in [false, true] {
            let mut args = vec!["credentials", "definitions", "add", named.to_str().unwrap()];
            if json {
                args.push("--json");
            }
            let refused = wssp(tmp.path(), &args);
            let stderr = text(&refused.stderr);
            assert_eq!(refused.status.code(), Some(2), "{stderr}");
            assert!(
                stderr.contains(&format!(
                    "`displayName`: Line breaks, control characters and text-direction controls are not allowed (found {code_point})."
                )),
                "{stderr}"
            );
            assert!(!stderr.contains("SECRET"), "{stderr}");
        }
    }

    // Valid definition passes local login-definition validation and uploads to POST /v1/credential-definitions.
    let valid_def = serde_json::json!({
        "schemaVersion": 1,
        "id": "demo-tool",
        "displayName": "Demo Tool",
        "login": { "command": "demo login", "method": "device-code" },
        "credentials": {
            "env": [{ "name": "DEMO_TOKEN", "required": true }]
        }
    });
    let good_file = tmp.path().join("good.json");
    fs::write(
        &good_file,
        serde_json::to_string_pretty(&valid_def).unwrap(),
    )
    .unwrap();

    let server = Server::new(|_, request| {
        let path = request.target.split('?').next().unwrap_or("");
        match (request.method.as_str(), path) {
            ("POST", "/v1/credential-definitions") => {
                assert!(
                    request.json()["text"]
                        .as_str()
                        .unwrap()
                        .contains("demo-tool")
                );
                reply(
                    201,
                    json!({
                        "id": "def-1",
                        "slug": "demo-tool",
                        "version": 1,
                        "digest": "sha256:abc",
                        "displayName": "Demo Tool",
                        "archivedAt": null,
                        "createdAt": "2026-12-09T00:00:00Z",
                        "warnings": []
                    }),
                )
            }
            ("GET", "/v1/credential-definitions") => reply(
                200,
                json!({
                    "items": [{
                        "id": "def-1",
                        "slug": "demo-tool",
                        "version": 1,
                        "digest": "sha256:abc",
                        "displayName": "Demo Tool",
                        "archivedAt": null,
                        "createdAt": "2026-12-09T00:00:00Z"
                    }],
                    "nextCursor": null
                }),
            ),
            ("GET", "/v1/credential-definitions/def-1") => reply(
                200,
                json!({
                    "id": "def-1",
                    "slug": "demo-tool",
                    "version": 1,
                    "digest": "sha256:abc",
                    "displayName": "Demo Tool",
                    "archivedAt": null,
                    "createdAt": "2026-12-09T00:00:00Z",
                    "document": {"schemaVersion": 1, "id": "demo-tool"},
                    "warnings": []
                }),
            ),
            ("DELETE", "/v1/credential-definitions/def-1") => reply(
                200,
                json!({
                    "id": "def-1",
                    "slug": "demo-tool",
                    "version": 1,
                    "digest": "sha256:abc",
                    "displayName": "Demo Tool",
                    "archivedAt": "2026-12-09T01:00:00Z",
                    "createdAt": "2026-12-09T00:00:00Z"
                }),
            ),
            ("GET", "/v1/credentials") => reply(
                200,
                json!({
                    "items": [{
                        "id": "cred-1",
                        "name": "My Demo Login",
                        "definition": {"id": "def-1", "slug": "demo-tool", "version": 1, "displayName": "Demo Tool"},
                        "definitionDigest": "sha256:abc",
                        "mode": "EXCLUSIVE",
                        "delivery": "GUEST",
                        "copyBack": true,
                        "checkpointIntervalMin": 15,
                        "foreignAllowed": false,
                        "createdAt": "2026-12-09T00:00:00Z",
                        "updatedAt": "2026-12-09T00:00:00Z"
                    }],
                    "nextCursor": null
                }),
            ),
            ("GET", "/v1/credentials/cred-1") => reply(
                200,
                json!({
                    "id": "cred-1",
                    "name": "My Demo Login",
                    "definition": {"id": "def-1", "slug": "demo-tool", "version": 1, "displayName": "Demo Tool"},
                    "definitionDigest": "sha256:abc",
                    "mode": "EXCLUSIVE",
                    "delivery": "GUEST",
                    "copyBack": true,
                    "checkpointIntervalMin": 15,
                    "foreignAllowed": false,
                    "createdAt": "2026-12-09T00:00:00Z",
                    "updatedAt": "2026-12-09T00:00:00Z"
                }),
            ),
            other => panic!("unexpected request: {other:?}"),
        }
    });
    save_login(tmp.path(), &server.url, &sdk_key('C'));

    let added = wssp(
        tmp.path(),
        &[
            "credentials",
            "definitions",
            "add",
            good_file.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(added.status.success(), "{}", text(&added.stderr));
    assert_eq!(
        serde_json::from_slice::<Value>(&added.stdout).unwrap()["id"],
        "def-1"
    );

    let def_list = wssp(tmp.path(), &["credentials", "definitions", "list"]);
    assert!(def_list.status.success(), "{}", text(&def_list.stderr));
    assert!(text(&def_list.stdout).contains("demo-tool"));

    let def_get = wssp(tmp.path(), &["credentials", "definitions", "get", "def-1"]);
    assert!(def_get.status.success(), "{}", text(&def_get.stderr));
    assert!(text(&def_get.stdout).contains("displayName: Demo Tool"));

    // E7: archiving asks first; without a terminal it needs `--yes` and
    // sends nothing (the same rule as `template archive`).
    let before = server.requests().len();
    for args in [
        vec!["credentials", "definitions", "archive", "def-1", "--json"],
        vec!["credentials", "definitions", "archive", "def-1"],
    ] {
        let refused = wssp(tmp.path(), &args);
        assert_eq!(refused.status.code(), Some(2), "{}", text(&refused.stderr));
        assert!(text(&refused.stderr).contains("pass `--yes` to archive login definition `def-1`"));
    }
    assert_eq!(server.requests().len(), before);
    let def_arch = wssp(
        tmp.path(),
        &[
            "credentials",
            "definitions",
            "archive",
            "def-1",
            "--yes",
            "--json",
        ],
    );
    assert!(def_arch.status.success(), "{}", text(&def_arch.stderr));
    assert_eq!(
        serde_json::from_slice::<Value>(&def_arch.stdout).unwrap()["archivedAt"],
        "2026-12-09T01:00:00Z"
    );

    let cred_list = wssp(tmp.path(), &["credentials", "list"]);
    assert!(cred_list.status.success(), "{}", text(&cred_list.stderr));
    assert!(text(&cred_list.stdout).contains("My Demo Login"));

    let cred_get = wssp(tmp.path(), &["credentials", "get", "My Demo Login"]);
    assert!(cred_get.status.success(), "{}", text(&cred_get.stderr));
    assert!(text(&cred_get.stdout).contains("id: cred-1"));
}

#[test]
fn sandbox_create_with_credential_and_attach_free() {
    let tmp = tempfile::tempdir().unwrap();
    let server = Server::new(|_, request| {
        if let Some(res) = mutation_resolution(request) {
            return res;
        }
        let path = request.target.split('?').next().unwrap_or("");
        match (request.method.as_str(), path) {
            ("GET", "/v1/credentials") => reply(
                200,
                json!({"items": [{"id": "cred-1", "name": "claude-main"}], "nextCursor": null}),
            ),
            ("POST", "/v1/sandboxes") => {
                assert_eq!(
                    request.json()["credentials"],
                    json!([{"credentialId": "cred-1"}])
                );
                assert!(request.header("idempotency-key").is_some());
                reply(
                    202,
                    json!({"operationId": "op-c", "state": "QUEUED", "location": "/v1/operations/op-c"}),
                )
            }
            ("GET", "/v1/operations/op-c") => reply(
                200,
                json!({"id": "op-c", "sandboxId": "sbx-1", "state": "QUEUED"}),
            ),
            ("POST", "/v1/sandboxes/sbx-1/credentials") => {
                assert_eq!(
                    request.json(),
                    json!({"credentialId": "cred-1", "accountId": "acct-1"})
                );
                assert!(request.header("idempotency-key").is_some());
                reply(
                    202,
                    json!({"operationId": "op-att", "state": "QUEUED", "location": "/v1/operations/op-att"}),
                )
            }
            ("DELETE", "/v1/sandboxes/sbx-1/credentials/cred-1") => {
                assert_eq!(request.json(), json!({"credentialCapture": "skip"}));
                assert!(request.header("idempotency-key").is_some());
                reply(
                    202,
                    json!({"operationId": "op-free", "state": "QUEUED", "location": "/v1/operations/op-free"}),
                )
            }
            other => panic!("unexpected request: {other:?}"),
        }
    });
    save_login(tmp.path(), &server.url, &sdk_key('U'));

    let created = wssp(
        tmp.path(),
        &[
            "sandbox",
            "create",
            "--template",
            "revision/rev-1",
            "--host",
            "Local",
            "--credential",
            "claude-main",
            "--json",
        ],
    );
    assert!(created.status.success(), "{}", text(&created.stderr));
    assert_eq!(
        serde_json::from_slice::<Value>(&created.stdout).unwrap()["id"],
        "sbx-1"
    );

    let attached = wssp(
        tmp.path(),
        &[
            "sandbox",
            "credentials",
            "attach",
            "sbx-1",
            "claude-main",
            "--account",
            "acct-1",
            "--json",
        ],
    );
    assert!(attached.status.success(), "{}", text(&attached.stderr));
    assert_eq!(
        serde_json::from_slice::<Value>(&attached.stdout).unwrap()["operationId"],
        "op-att"
    );

    let freed = wssp(
        tmp.path(),
        &[
            "sandbox",
            "credentials",
            "free",
            "sbx-1",
            "claude-main",
            "--skip-capture",
            "--json",
        ],
    );
    assert!(freed.status.success(), "{}", text(&freed.stderr));
    assert_eq!(
        serde_json::from_slice::<Value>(&freed.stdout).unwrap()["operationId"],
        "op-free"
    );

    for verb in ["attach", "free"] {
        let mut args = vec![
            "sandbox",
            "credentials",
            verb,
            "sbx-1",
            "--credential",
            "claude-main",
        ];
        if verb == "attach" {
            args.extend(["--account", "acct-1"]);
        } else {
            args.push("--skip-capture");
        }
        let flagged = wssp(tmp.path(), &args);
        assert!(flagged.status.success(), "{}", text(&flagged.stderr));

        let both = wssp(
            tmp.path(),
            &[
                "sandbox",
                "credentials",
                verb,
                "sbx-1",
                "claude-main",
                "--credential",
                "claude-main",
            ],
        );
        assert_eq!(both.status.code(), Some(2));
        let missing = wssp(tmp.path(), &["sandbox", "credentials", verb, "sbx-1"]);
        assert_eq!(missing.status.code(), Some(2));
    }

    // A key with credentials:use ONLY (403 on GET /v1/credentials) resolves names
    // through GET /v1/key's live allowlist before falling back to a literal id.
    let tmp_use_only = tempfile::tempdir().unwrap();
    let use_only_server = Server::new(|_, request| {
        let path = request.target.split('?').next().unwrap_or("");
        match (request.method.as_str(), path) {
            ("GET", "/v1/credentials") => {
                api_error(403, "FORBIDDEN", "missing credentials:read", None)
            }
            ("GET", "/v1/key") => {
                let mut info = key_info();
                info["scopes"] = json!(["sandboxes:manage", "credentials:use"]);
                info["credentialMode"] = json!("selected");
                info["credentials"] = json!([{ "id": "cred-codex", "name": "codex" }]);
                reply(200, info)
            }
            ("POST", "/v1/sandboxes/sbx-1/credentials") => {
                let id = request.json()["credentialId"].as_str().unwrap().to_owned();
                assert!(id == "cred-codex" || id == "cred-literal", "got {id}");
                reply(
                    202,
                    json!({"operationId": "op-lit", "state": "QUEUED", "location": "/v1/operations/op-lit"}),
                )
            }
            other => panic!("unexpected request: {other:?}"),
        }
    });
    save_login(tmp_use_only.path(), &use_only_server.url, &sdk_key('U'));
    let by_name = wssp(
        tmp_use_only.path(),
        &[
            "sandbox",
            "credentials",
            "attach",
            "sbx-1",
            "codex",
            "--json",
        ],
    );
    assert!(by_name.status.success(), "{}", text(&by_name.stderr));
    let lit = wssp(
        tmp_use_only.path(),
        &[
            "sandbox",
            "credentials",
            "attach",
            "sbx-1",
            "cred-literal",
            "--json",
        ],
    );
    assert!(lit.status.success(), "{}", text(&lit.stderr));

    // Missing credentials:use emits valid `--credentials use:<login>` recovery hint.
    let tmp_denied = tempfile::tempdir().unwrap();
    let denied_server = Server::new(|_, request| {
        let path = request.target.split('?').next().unwrap_or("");
        match (request.method.as_str(), path) {
            ("GET", "/v1/credentials") => {
                api_error(403, "FORBIDDEN", "missing credentials:read", None)
            }
            ("GET", "/v1/key") => reply(200, key_info()),
            ("POST", "/v1/sandboxes/sbx-1/credentials") => {
                api_error(403, "FORBIDDEN", "missing credentials:use", None)
            }
            other => panic!("unexpected request: {other:?}"),
        }
    });
    save_login(tmp_denied.path(), &denied_server.url, &sdk_key('N'));
    let denied = wssp(
        tmp_denied.path(),
        &["sandbox", "credentials", "attach", "sbx-1", "cred-1"],
    );
    assert_eq!(denied.status.code(), Some(8), "{}", text(&denied.stderr));
    assert!(text(&denied.stderr).contains("--credentials use:<login>"));
    assert!(text(&denied.stderr).contains("--credentials use:all"));

    // Legacy /v1/key response for an ALLOWLIST SDK key without credentialMode must NOT print "use (all)".
    let tmp_legacy = tempfile::tempdir().unwrap();
    let legacy_server = Server::new(|_, request| {
        assert!(request.is("GET", "/v1/key"));
        let mut info = key_info();
        info["origin"] = json!("dashboard");
        info["resourceMode"] = json!("allowlist");
        info["scopes"] = json!(["sandboxes:manage", "credentials:use"]);
        reply(200, info)
    });
    let mut cmd = command(tmp_legacy.path(), &["whoami"]);
    cmd.env("WSSP_SERVER", &legacy_server.url)
        .env("WSSP_API_KEY", sdk_key('L'));
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("key credentials: use (allowlist unavailable)"),
        "{stdout}"
    );
    assert!(!stdout.contains("use (all)"), "{stdout}");
}

#[test]
fn unresolved_credential_name_reports_discovery_hint() {
    for key_fails in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let server = Server::new(move |_, request| {
            if let Some(res) = mutation_resolution(request) {
                return res;
            }
            let path = request.target.split('?').next().unwrap_or("");
            match (request.method.as_str(), path) {
                ("GET", "/v1/credentials") => {
                    api_error(403, "FORBIDDEN", "missing credentials:read", None)
                }
                ("GET", "/v1/key") if key_fails => {
                    api_error(500, "INTERNAL", "key lookup failed", None)
                }
                ("GET", "/v1/key") => {
                    let mut info = key_info();
                    info["scopes"] = json!(["sandboxes:manage", "credentials:use"]);
                    info["credentialMode"] = json!("allOwned");
                    info["credentials"] = json!([]);
                    reply(200, info)
                }
                ("POST", "/v1/sandboxes")
                | ("POST", "/v1/sandboxes/sbx-1/credentials")
                | ("DELETE", "/v1/sandboxes/sbx-1/credentials/example-login") => {
                    let code = if key_fails {
                        "NOT_FOUND"
                    } else {
                        "credential.not_found"
                    };
                    api_error(404, code, "not found", None)
                }
                other => panic!("unexpected request: {other:?}"),
            }
        });
        save_login(tmp.path(), &server.url, &sdk_key('U'));
        for args in [
            vec![
                "sandbox",
                "create",
                "--template",
                "revision/rev-1",
                "--host",
                "Local",
                "--credential",
                "example-login",
            ],
            vec!["sandbox", "credentials", "attach", "sbx-1", "example-login"],
            vec!["sandbox", "credentials", "free", "sbx-1", "example-login"],
        ] {
            let out = wssp(tmp.path(), &args);
            assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
            let stderr = text(&out.stderr);
            assert!(stderr.contains("credentials:read"), "{stderr}");
            assert!(
                stderr.contains("--credentials read,use:<login>"),
                "{stderr}"
            );
            assert!(stderr.contains("wssp credentials list"), "{stderr}");
        }
    }
}
