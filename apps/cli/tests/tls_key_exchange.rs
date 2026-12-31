//! Wire-level TLS 1.3 key-exchange proofs (`X25519MLKEM768` / `0x11ec` first,
//! classical fallback retained) and static guardrails for `wssp` and `xtask`.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::thread;
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, ServerConfig, ServerConnection,
};

#[path = "../test-support/certificates.rs"]
mod certificates;

const CODEPOINT_X25519MLKEM768: u16 = 0x11ec;
const CODEPOINT_X25519: u16 = 0x001d;
const CODEPOINT_SECP256R1: u16 = 0x0017;
const CODEPOINT_SECP384R1: u16 = 0x0018;
const EXPECTED_GROUP_CODEPOINTS: [u16; 4] = [
    CODEPOINT_X25519MLKEM768,
    CODEPOINT_SECP384R1,
    CODEPOINT_X25519,
    CODEPOINT_SECP256R1,
];
const X25519MLKEM768_CLIENT_SHARE_LEN: usize = 1216;
const SECP384R1_CLIENT_SHARE_LEN: usize = 97;

const TLS_RECORD_ALERT: u8 = 21;
const TLS_RECORD_HANDSHAKE: u8 = 22;
const TLS_RECORD_APPLICATION_DATA: u8 = 23;

static CERTS: LazyLock<certificates::Certificates> = LazyLock::new(certificates::generate);

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("apps/cli sits two levels below the repository root")
        .to_owned()
}

fn trust_test_ca() -> (tempfile::TempDir, wssp::tls::Trust) {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &CERTS.ca_pem).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ca_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let trust = wssp::tls::Trust::load(Some(&ca_path)).expect("load test CA");
    (dir, trust)
}

fn hybrid_server_config() -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cert = CertificateDer::from(CERTS.leaf.clone());
    let key = PrivatePkcs8KeyDer::from(CERTS.leaf_key.clone()).into();
    Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
    )
}

fn classical_only_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|g| g.name() != NamedGroup::X25519MLKEM768);
    assert_eq!(
        provider
            .kx_groups
            .iter()
            .map(|g| u16::from(g.name()))
            .collect::<Vec<_>>(),
        vec![CODEPOINT_SECP384R1, CODEPOINT_X25519, CODEPOINT_SECP256R1]
    );
    Arc::new(provider)
}

fn classical_server_config() -> Arc<ServerConfig> {
    let cert = CertificateDer::from(CERTS.leaf.clone());
    let key = PrivatePkcs8KeyDer::from(CERTS.leaf_key.clone()).into();
    Arc::new(
        ServerConfig::builder_with_provider(classical_only_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
    )
}

fn classical_client_config() -> Arc<ClientConfig> {
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(CERTS.ca_pem.as_bytes()).unwrap())
        .unwrap();
    Arc::new(
        ClientConfig::builder_with_provider(classical_only_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedClientHello {
    supported_groups: Vec<u16>,
    key_shares: Vec<(u16, usize)>,
}

fn read_u16(input: &[u8], pos: &mut usize) -> Result<u16, String> {
    let bytes = input
        .get(*pos..*pos + 2)
        .ok_or_else(|| "truncated u16".to_owned())?;
    *pos += 2;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u24(input: &[u8], pos: &mut usize) -> Result<usize, String> {
    let bytes = input
        .get(*pos..*pos + 3)
        .ok_or_else(|| "truncated u24".to_owned())?;
    *pos += 3;
    Ok(((bytes[0] as usize) << 16) | ((bytes[1] as usize) << 8) | (bytes[2] as usize))
}

fn read_slice<'a>(input: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], String> {
    let slice = input
        .get(*pos..*pos + len)
        .ok_or_else(|| format!("truncated slice of {len} bytes"))?;
    *pos += len;
    Ok(slice)
}

/// Reassemble the first TLS Handshake message (ClientHello) across one or more
/// TLS 1.x plaintext records and parse `supported_groups` (0x000a) and
/// `key_share` (0x0033).
fn parse_client_hello_from_records(wire: &[u8]) -> Result<ParsedClientHello, String> {
    let mut pos = 0usize;
    let mut handshake_bytes = Vec::new();
    let mut expected_handshake_len: Option<usize> = None;

    while expected_handshake_len.is_none_or(|need| handshake_bytes.len() < need) {
        if pos >= wire.len() {
            return Err("truncated TLS record stream before ClientHello completed".to_owned());
        }
        let header = read_slice(wire, &mut pos, 5)?;
        let record_type = header[0];
        if record_type != TLS_RECORD_HANDSHAKE {
            return Err(format!(
                "expected TLS Handshake record (22), got {record_type}"
            ));
        }
        let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let fragment = read_slice(wire, &mut pos, record_len)?;
        handshake_bytes.extend_from_slice(fragment);
        if expected_handshake_len.is_none() && handshake_bytes.len() >= 4 {
            if handshake_bytes[0] != 1 {
                return Err(format!(
                    "expected ClientHello handshake type (1), got {}",
                    handshake_bytes[0]
                ));
            }
            let body_len = ((handshake_bytes[1] as usize) << 16)
                | ((handshake_bytes[2] as usize) << 8)
                | (handshake_bytes[3] as usize);
            expected_handshake_len = Some(4 + body_len);
        }
    }

    let need = expected_handshake_len.ok_or_else(|| "empty ClientHello".to_owned())?;
    let body = &handshake_bytes[4..need];
    let mut p = 0usize;

    // legacy_version (2) + random (32)
    let _ = read_slice(body, &mut p, 2 + 32)?;
    // legacy_session_id
    let sid_len = *read_slice(body, &mut p, 1)?.first().unwrap() as usize;
    let _ = read_slice(body, &mut p, sid_len)?;
    // cipher_suites
    let cs_len = read_u16(body, &mut p)? as usize;
    let _ = read_slice(body, &mut p, cs_len)?;
    // legacy_compression_methods
    let comp_len = *read_slice(body, &mut p, 1)?.first().unwrap() as usize;
    let _ = read_slice(body, &mut p, comp_len)?;
    // extensions
    let ext_total = read_u16(body, &mut p)? as usize;
    let exts = read_slice(body, &mut p, ext_total)?;
    if p != body.len() {
        return Err("trailing bytes after ClientHello extensions".to_owned());
    }

    let mut supported_groups = None;
    let mut key_shares = None;
    let mut ep = 0usize;
    while ep < exts.len() {
        let ext_type = read_u16(exts, &mut ep)?;
        let ext_len = read_u16(exts, &mut ep)? as usize;
        let ext_data = read_slice(exts, &mut ep, ext_len)?;
        match ext_type {
            // supported_groups (RFC 8446 §4.2.7)
            0x000a => {
                let mut gp = 0usize;
                let list_len = read_u16(ext_data, &mut gp)? as usize;
                if !list_len.is_multiple_of(2) || gp + list_len != ext_data.len() {
                    return Err("malformed supported_groups extension".to_owned());
                }
                let mut groups = Vec::with_capacity(list_len / 2);
                while gp < ext_data.len() {
                    groups.push(read_u16(ext_data, &mut gp)?);
                }
                supported_groups = Some(groups);
            }
            // key_share (RFC 8446 §4.2.8)
            0x0033 => {
                let mut kp = 0usize;
                let list_len = read_u16(ext_data, &mut kp)? as usize;
                if kp + list_len != ext_data.len() {
                    return Err("malformed key_share extension".to_owned());
                }
                let mut shares = Vec::new();
                while kp < ext_data.len() {
                    let group = read_u16(ext_data, &mut kp)?;
                    let key_len = read_u16(ext_data, &mut kp)? as usize;
                    let _ = read_slice(ext_data, &mut kp, key_len)?;
                    shares.push((group, key_len));
                }
                key_shares = Some(shares);
            }
            _ => {}
        }
    }

    Ok(ParsedClientHello {
        supported_groups: supported_groups
            .ok_or_else(|| "ClientHello missing supported_groups extension".to_owned())?,
        key_shares: key_shares
            .ok_or_else(|| "ClientHello missing key_share extension".to_owned())?,
    })
}

/// Inspect raw TLS records on a byte stream and verify whether any plaintext
/// alert (record type 21) appeared before encrypted application data (type 23).
fn scan_record_types(wire: &[u8]) -> Result<Vec<u8>, String> {
    let mut pos = 0usize;
    let mut types = Vec::new();
    while pos < wire.len() {
        let header = read_slice(wire, &mut pos, 5)?;
        let record_type = header[0];
        let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let _ = read_slice(wire, &mut pos, record_len)?;
        types.push(record_type);
    }
    Ok(types)
}

fn assert_pq_first_client_hello(wire: &[u8]) {
    let hello = parse_client_hello_from_records(wire).expect("valid ClientHello");
    assert_eq!(
        hello.supported_groups, EXPECTED_GROUP_CODEPOINTS,
        "ClientHello must offer X25519MLKEM768 (0x11ec) first, then classical groups"
    );
    assert_eq!(
        hello.key_shares[0],
        (CODEPOINT_X25519MLKEM768, X25519MLKEM768_CLIENT_SHARE_LEN),
        "first key share must be X25519MLKEM768 (0x11ec, 1216 bytes)"
    );
    // On a first connection rustls also sends a share for the first classical group it
    // offers; on a later one only for the group the server chose before.
    if let Some(second) = hello.key_shares.get(1) {
        assert_eq!(
            *second,
            (CODEPOINT_SECP384R1, SECP384R1_CLIENT_SHARE_LEN),
            "second key share must be the first classical group, secp384r1 (0x0018, 97 bytes)"
        );
    }
}

/// Pass-through wrapper around `TcpStream` that records every raw byte read
/// from the client so tests can parse the exact ClientHello and TLS record
/// types that crossed loopback.
struct RecordingStream {
    inner: TcpStream,
    received: Vec<u8>,
}

impl RecordingStream {
    fn new(inner: TcpStream) -> Self {
        Self {
            inner,
            received: Vec::new(),
        }
    }
}

impl Read for RecordingStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.received.extend_from_slice(&buf[..n]);
        Ok(n)
    }
}

impl Write for RecordingStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn accept_bounded(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                return stream;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for loopback client"
                );
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("accept failed: {e}"),
        }
    }
}

/// Half-close write side and drain to EOF so Windows Winsock never emits
/// WSAECONNRESET (10054) when a socket is dropped with unread peer bytes.
fn graceful_close(stream: &mut TcpStream) {
    let _ = stream.shutdown(Shutdown::Write);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let mut drain = [0u8; 1024];
    while let Ok(n) = stream.read(&mut drain) {
        if n == 0 {
            break;
        }
    }
}

fn read_first_client_hello_only(listener: &TcpListener) -> Vec<u8> {
    let mut tcp = accept_bounded(listener);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        match tcp.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if parse_client_hello_from_records(&buf).is_ok() {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(_) => break,
        }
    }
    graceful_close(&mut tcp);
    buf
}

fn run_http_tls_server(
    listener: TcpListener,
    server_config: Arc<ServerConfig>,
    expected_group: NamedGroup,
) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let tcp = accept_bounded(&listener);
        let mut rec = RecordingStream::new(tcp);
        let mut conn = ServerConnection::new(server_config).unwrap();
        while conn.is_handshaking() {
            conn.complete_io(&mut rec).expect("server handshake");
        }
        assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            conn.negotiated_key_exchange_group().map(|g| g.name()),
            Some(expected_group)
        );
        let mut tls = rustls::Stream::new(&mut conn, &mut rec);
        let mut req = Vec::new();
        let mut byte = [0u8; 1];
        while !req.ends_with(b"\r\n\r\n") {
            tls.read_exact(&mut byte).expect("read HTTP request");
            req.push(byte[0]);
            assert!(req.len() < 16 * 1024);
        }
        let body = b"ok-pq";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        tls.write_all(resp.as_bytes()).unwrap();
        tls.write_all(body).unwrap();
        tls.flush().unwrap();
        conn.send_close_notify();
        let _ = conn.complete_io(&mut rec);
        graceful_close(&mut rec.inner);
        rec.received
    })
}

fn assert_clean_tls_wire(wire: &[u8]) {
    assert_pq_first_client_hello(wire);
    let types = scan_record_types(wire).expect("valid TLS record framing");
    assert!(
        !types.contains(&TLS_RECORD_ALERT),
        "unexpected plaintext TLS alert (21) on wire: {types:?}"
    );
    assert!(
        types.contains(&TLS_RECORD_APPLICATION_DATA),
        "expected encrypted TLS 1.3 application data (23) on wire: {types:?}"
    );
}

#[test]
fn default_provider_prefers_x25519mlkem768_and_is_not_fips() {
    wssp::tls::install_crypto_provider().expect("install provider");
    let provider = rustls::crypto::CryptoProvider::get_default().expect("provider installed");
    assert!(!provider.fips(), "FIPS mode must be disabled");
    let codepoints: Vec<u16> = provider
        .kx_groups
        .iter()
        .map(|g| u16::from(g.name()))
        .collect();
    assert_eq!(codepoints, EXPECTED_GROUP_CODEPOINTS);
    assert_eq!(
        u16::from(NamedGroup::X25519MLKEM768),
        CODEPOINT_X25519MLKEM768
    );
}

#[test]
fn full_tls_1_3_round_trip_negotiates_hybrid_and_falls_back_to_classical() {
    let (_dir, trust) = trust_test_ca();
    let hybrid_client = trust.wss_client_config().unwrap();
    let classical_client = classical_client_config();

    type HandshakeCase<'a> = (
        &'a str,
        Arc<ClientConfig>,
        Arc<ServerConfig>,
        NamedGroup,
        bool,
    );
    let cases: [HandshakeCase<'_>; 3] = [
        (
            "hybrid client <-> hybrid server",
            hybrid_client.clone(),
            hybrid_server_config(),
            NamedGroup::X25519MLKEM768,
            true,
        ),
        (
            "hybrid client <-> classical-only server",
            hybrid_client,
            classical_server_config(),
            NamedGroup::secp384r1,
            true,
        ),
        (
            "classical-only client <-> hybrid server",
            classical_client,
            hybrid_server_config(),
            NamedGroup::secp384r1,
            false,
        ),
    ];

    for (label, client_cfg, server_cfg, expected_group, client_offers_pq) in cases {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let tcp = accept_bounded(&listener);
            let mut rec = RecordingStream::new(tcp);
            let mut conn = ServerConnection::new(server_cfg).unwrap();
            while conn.is_handshaking() {
                conn.complete_io(&mut rec).unwrap();
            }
            assert_eq!(conn.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            assert_eq!(
                conn.negotiated_key_exchange_group().map(|g| g.name()),
                Some(expected_group)
            );
            let mut stream = rustls::Stream::new(&mut conn, &mut rec);
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"ping");
            stream.write_all(b"pong").unwrap();
            stream.flush().unwrap();
            conn.send_close_notify();
            let _ = conn.complete_io(&mut rec);
            graceful_close(&mut rec.inner);
            rec.received
        });

        let mut tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut conn =
            ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp).unwrap();
        }
        assert_eq!(
            conn.protocol_version(),
            Some(ProtocolVersion::TLSv1_3),
            "{label}"
        );
        assert_eq!(
            conn.negotiated_key_exchange_group().map(|g| g.name()),
            Some(expected_group),
            "{label}"
        );
        {
            let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
            stream.write_all(b"ping").unwrap();
            stream.flush().unwrap();
            let mut reply = [0u8; 4];
            stream.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"pong", "{label}");
        }
        conn.send_close_notify();
        let _ = conn.complete_io(&mut tcp);
        graceful_close(&mut tcp);

        let wire = server.join().unwrap();
        if client_offers_pq {
            assert_clean_tls_wire(&wire);
        } else {
            let hello = parse_client_hello_from_records(&wire).unwrap();
            assert!(!hello.supported_groups.contains(&CODEPOINT_X25519MLKEM768));
        }
    }
}

#[test]
fn ureq_http_agent_offers_x25519mlkem768_first_and_negotiates_hybrid_and_classical() {
    let (_dir, trust) = trust_test_ca();
    for (server_cfg, expected_group) in [
        (hybrid_server_config(), NamedGroup::X25519MLKEM768),
        (classical_server_config(), NamedGroup::secp384r1),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = run_http_tls_server(listener, server_cfg, expected_group);

        let config = ureq::Agent::config_builder()
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(10)))
            .build();
        let agent = trust.http_agent(config).expect("build ureq agent");
        let mut resp = agent
            .get(format!("https://localhost:{port}/health"))
            .call()
            .expect("ureq HTTPS GET must succeed");
        assert_eq!(resp.status().as_u16(), 200);
        let body = resp.body_mut().read_to_string().unwrap();
        assert_eq!(body, "ok-pq");

        let wire = server.join().unwrap();
        assert_clean_tls_wire(&wire);
    }
}

#[test]
fn ureq_default_trust_client_hello_offers_x25519mlkem768_first() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || read_first_client_hello_only(&listener));

    let config = ureq::Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(5)))
        .build();
    let agent = wssp::tls::Trust::default()
        .http_agent(config)
        .expect("default ureq agent");
    let _ = agent.get(format!("https://localhost:{port}/")).call();

    let wire = server.join().unwrap();
    assert_pq_first_client_hello(&wire);
}

#[test]
fn tungstenite_ws_connector_offers_x25519mlkem768_first_and_negotiates_hybrid_and_classical() {
    let (_dir, trust) = trust_test_ca();
    let tls_cfg = trust.wss_client_config().unwrap();

    for (server_cfg, expected_group) in [
        (hybrid_server_config(), NamedGroup::X25519MLKEM768),
        (classical_server_config(), NamedGroup::secp384r1),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let tcp = accept_bounded(&listener);
            let rec = RecordingStream::new(tcp);
            let conn = ServerConnection::new(server_cfg).unwrap();
            let tls_stream = rustls::StreamOwned::new(conn, rec);
            let mut ws = tungstenite::accept(tls_stream).expect("accept wss");
            assert_eq!(
                ws.get_ref().conn.protocol_version(),
                Some(ProtocolVersion::TLSv1_3)
            );
            assert_eq!(
                ws.get_ref()
                    .conn
                    .negotiated_key_exchange_group()
                    .map(|g| g.name()),
                Some(expected_group)
            );
            let msg = ws.read().expect("read ws ping");
            assert_eq!(msg.to_text().unwrap(), "hello-pq");
            ws.send(tungstenite::Message::Text("ack-pq".into()))
                .unwrap();
            let _ = ws.close(None);
            let _ = ws.read();
            let mut inner = ws.into_inner();
            graceful_close(&mut inner.sock.inner);
            inner.sock.received
        });

        let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let connector = wssp::tls::ws_connector(Some(tls_cfg.clone()), true)
            .expect("ws_connector")
            .expect("connector present");
        let (mut ws, _) = tungstenite::client_tls_with_config(
            format!("wss://localhost:{port}/ws/sandbox-host"),
            tcp,
            None,
            Some(connector),
        )
        .expect("wss handshake");
        ws.send(tungstenite::Message::Text("hello-pq".into()))
            .unwrap();
        let reply = ws.read().expect("read ws reply");
        assert_eq!(reply.to_text().unwrap(), "ack-pq");
        let _ = ws.close(None);
        drop(ws);

        let wire = server.join().unwrap();
        assert_clean_tls_wire(&wire);
    }

    // Default ws_connector(None, true) (no extra CA) must also send X25519MLKEM768 first.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || read_first_client_hello_only(&listener));
    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let connector = wssp::tls::ws_connector(None, true).unwrap();
    let _ = tungstenite::client_tls_with_config(
        format!("wss://localhost:{port}/ws/sandbox-host"),
        tcp,
        None,
        connector,
    );
    let wire = server.join().unwrap();
    assert_pq_first_client_hello(&wire);
}

#[test]
fn connect_client_connect_offers_x25519mlkem768_first_and_negotiates_hybrid_and_classical() {
    use wssp::connect_client::Connection;
    use wssp::connect_client::wire::{self, Limits, PerKind, ServerControl};
    use wssp::user_state::{CredentialSource, UserCredential};

    let (dir, _trust) = trust_test_ca();
    let ca_path = dir.path().join("ca.pem");

    struct ConnectSubprotocol;
    impl tungstenite::handshake::server::Callback for ConnectSubprotocol {
        fn on_request(
            self,
            _: &tungstenite::handshake::server::Request,
            mut response: tungstenite::handshake::server::Response,
        ) -> Result<
            tungstenite::handshake::server::Response,
            tungstenite::handshake::server::ErrorResponse,
        > {
            response
                .headers_mut()
                .insert("Sec-WebSocket-Protocol", wire::SUBPROTOCOL.parse().unwrap());
            Ok(response)
        }
    }

    for (server_cfg, expected_group) in [
        (hybrid_server_config(), NamedGroup::X25519MLKEM768),
        (classical_server_config(), NamedGroup::secp384r1),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let tcp = accept_bounded(&listener);
            let rec = RecordingStream::new(tcp);
            let conn = ServerConnection::new(server_cfg).unwrap();
            let tls_stream = rustls::StreamOwned::new(conn, rec);
            let mut ws =
                tungstenite::accept_hdr(tls_stream, ConnectSubprotocol).expect("accept connect ws");
            assert_eq!(
                ws.get_ref().conn.protocol_version(),
                Some(ProtocolVersion::TLSv1_3)
            );
            assert_eq!(
                ws.get_ref()
                    .conn
                    .negotiated_key_exchange_group()
                    .map(|g| g.name()),
                Some(expected_group)
            );
            let hello = wire::encode_control(&ServerControl::Hello {
                connection_id: "conn-pq".into(),
                sandbox_id: "sbx-pq".into(),
                limits: Limits {
                    max_channels: 8,
                    max_pty_channels: 4,
                    opens_per_minute: 60,
                    window_frames: PerKind { pty: 8, exec: 16 },
                    data_max_bytes: PerKind {
                        pty: 16384,
                        exec: 32768,
                    },
                    ack_stall_ms: 30_000,
                    ping_interval_ms: 20_000,
                    idle_timeout_ms: 60_000,
                    open_timeout_ms: 30_000,
                    unacked_input_bytes: 1024 * 1024,
                },
            })
            .unwrap();
            ws.send(tungstenite::Message::Text(hello.into())).unwrap();
            let _ = ws.read();
            let mut inner = ws.into_inner();
            graceful_close(&mut inner.sock.inner);
            inner.sock.received
        });

        let credential = UserCredential {
            origin: format!("https://localhost:{port}"),
            secret: format!("wssp_sdk_{}", "a".repeat(43)),
            source: CredentialSource::Env,
            login: None,
            ca_file: Some(ca_path.clone()),
        };
        let conn =
            Connection::connect(&credential, "sbx-pq").expect("Connection::connect must succeed");
        drop(conn);

        let wire = server.join().unwrap();
        assert_clean_tls_wire(&wire);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_idle_http_agent_and_credential_proxy_offer_x25519mlkem768_first() {
    let (_dir, trust) = trust_test_ca();
    let tls_cfg = trust.wss_client_config().unwrap();

    for (server_cfg, expected_group) in [
        (hybrid_server_config(), NamedGroup::X25519MLKEM768),
        (classical_server_config(), NamedGroup::secp384r1),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = run_http_tls_server(listener, server_cfg, expected_group);

        let config = ureq::Agent::config_builder()
            .proxy(None)
            .timeout_global(Some(Duration::from_secs(10)))
            .build();
        let agent = wssp::tls::Trust::http_agent_from(
            Some(tls_cfg.clone()),
            config,
            Duration::from_secs(5),
        )
        .expect("build idle agent");
        let mut resp = agent
            .get(format!("https://localhost:{port}/image"))
            .call()
            .expect("idle agent HTTPS GET must succeed");
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(resp.body_mut().read_to_string().unwrap(), "ok-pq");

        let wire = server.join().unwrap();
        assert_clean_tls_wire(&wire);
    }

    // Credential proxy upstream default config must also use the aws-lc-rs PQ provider.
    let upstream_cfg = wssp::sandbox_relay::credentials::proxy::upstream::webpki_client_config()
        .expect("upstream webpki config");
    assert!(!upstream_cfg.crypto_provider().fips());
    assert_eq!(
        upstream_cfg
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect::<Vec<_>>(),
        wssp::tls::EXPECTED_KX_GROUPS
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || read_first_client_hello_only(&listener));
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut conn = ClientConnection::new(
        Arc::new(upstream_cfg),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let _ = conn.complete_io(&mut tcp);
    graceful_close(&mut tcp);
    let wire = server.join().unwrap();
    assert_pq_first_client_hello(&wire);
}

#[cfg(target_os = "linux")]
#[test]
fn http_downloader_offers_x25519mlkem768_first_in_fresh_proxy_free_process() {
    let exe = std::env::current_exe().expect("current test binary");
    let status = std::process::Command::new(exe)
        .args([
            "--exact",
            "http_downloader_fresh_process_probe",
            "--ignored",
            "--nocapture",
        ])
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("ALL_PROXY")
        .env_remove("all_proxy")
        .env("NO_PROXY", "localhost,127.0.0.1")
        .status()
        .expect("spawn fresh proxy-free HttpDownloader probe");
    assert!(
        status.success(),
        "fresh proxy-free HttpDownloader probe failed: {status}"
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "invoked in a fresh proxy-free child by http_downloader_offers_x25519mlkem768_first_in_fresh_proxy_free_process"]
fn http_downloader_fresh_process_probe() {
    use wssp::sandbox_relay::update::install::{Downloader, HttpDownloader};

    assert!(
        rustls::crypto::CryptoProvider::get_default().is_none(),
        "child probe must start with no process-wide rustls provider installed"
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || read_first_client_hello_only(&listener));
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("sha256.sum");
    let _ = HttpDownloader.fetch_until(
        &format!("https://127.0.0.1:{port}/sha256.sum"),
        &dest,
        1024,
        Instant::now() + Duration::from_secs(5),
    );

    let installed = rustls::crypto::CryptoProvider::get_default()
        .expect("HttpDownloader must install the process-wide rustls provider");
    assert!(!installed.fips());
    assert_eq!(
        installed
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect::<Vec<_>>(),
        wssp::tls::EXPECTED_KX_GROUPS
    );

    let wire = server.join().unwrap();
    assert_pq_first_client_hello(&wire);
}

#[test]
fn client_hello_parser_rejects_truncated_and_non_handshake_input() {
    assert!(parse_client_hello_from_records(&[]).is_err());
    assert!(
        parse_client_hello_from_records(&[TLS_RECORD_HANDSHAKE, 0x03, 0x01, 0x00, 0x05, 1, 0])
            .is_err()
    );
    // Plaintext alert record (type 21) is rejected as ClientHello and flagged by record scanner.
    let alert_record = [TLS_RECORD_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
    assert!(parse_client_hello_from_records(&alert_record).is_err());
    assert_eq!(
        scan_record_types(&alert_record).unwrap(),
        vec![TLS_RECORD_ALERT]
    );
    let _ = read_u24(&[0x00, 0x00, 0x01], &mut 0usize).unwrap();
}

/// Strip comments, string/char literals, and strictly test-only `#[cfg(test)]`
/// / `#[cfg(all(test, ...))]` items (never `#[cfg(any(test, ...))]`) from Rust
/// source so static TLS bypass checks only inspect production code.
fn strip_non_production_rust(src: &str) -> String {
    let tokens = strip_comments_and_literals(src);
    strip_cfg_test_items(&tokens)
}

fn strip_comments_and_literals(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    let mut prev_non_ws: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        // Line comment
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        // Raw string literal: r"...", r#"..."#, br"...", cr"..."
        if (b == b'r' || ((b == b'b' || b == b'c') && bytes.get(i + 1) == Some(&b'r')))
            && prev_non_ws.is_none_or(|p| !(p.is_ascii_alphanumeric() || p == b'_'))
        {
            let r_pos = if b == b'r' { i } else { i + 1 };
            let mut j = r_pos + 1;
            let mut hashes = 0usize;
            while bytes.get(j) == Some(&b'#') {
                hashes += 1;
                j += 1;
            }
            if bytes.get(j) == Some(&b'"') {
                j += 1;
                while j < bytes.len() {
                    if bytes[j] == b'"' {
                        let mut k = 0;
                        while k < hashes && bytes.get(j + 1 + k) == Some(&b'#') {
                            k += 1;
                        }
                        if k == hashes {
                            j += 1 + hashes;
                            break;
                        }
                    }
                    if bytes[j] == b'\n' {
                        out.push('\n');
                    }
                    j += 1;
                }
                out.push_str("\"\"");
                prev_non_ws = Some(b'"');
                i = j;
                continue;
            }
        }
        // Normal / byte / c string literal
        if b == b'"'
            || ((b == b'b' || b == b'c')
                && bytes.get(i + 1) == Some(&b'"')
                && prev_non_ws.is_none_or(|p| !(p.is_ascii_alphanumeric() || p == b'_')))
        {
            let mut j = if b == b'"' { i + 1 } else { i + 2 };
            while j < bytes.len() {
                if bytes[j] == b'\\' {
                    j = (j + 2).min(bytes.len());
                    continue;
                }
                if bytes[j] == b'"' {
                    j += 1;
                    break;
                }
                if bytes[j] == b'\n' {
                    out.push('\n');
                }
                j += 1;
            }
            out.push_str("\"\"");
            prev_non_ws = Some(b'"');
            i = j;
            continue;
        }
        // Byte char literal b'x' or char literal 'x' (avoiding lifetimes like 'a / 'static)
        if b == b'b'
            && bytes.get(i + 1) == Some(&b'\'')
            && prev_non_ws.is_none_or(|p| !(p.is_ascii_alphanumeric() || p == b'_'))
        {
            let mut j = i + 2;
            if bytes.get(j) == Some(&b'\\') {
                j += 2;
                while j < bytes.len() && bytes[j] != b'\'' {
                    j += 1;
                }
            } else {
                j += 1;
            }
            if bytes.get(j) == Some(&b'\'') {
                out.push_str("''");
                prev_non_ws = Some(b'\'');
                i = j + 1;
                continue;
            }
        }
        if b == b'\''
            && let Some(end) = match_char_literal(bytes, i)
        {
            out.push_str("''");
            prev_non_ws = Some(b'\'');
            i = end;
            continue;
        }

        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        if !ch.is_whitespace() {
            prev_non_ws = Some(b);
        }
        i += ch.len_utf8();
    }
    out
}

fn match_char_literal(bytes: &[u8], start: usize) -> Option<usize> {
    let mut j = start + 1;
    let next = *bytes.get(j)?;
    if next == b'\\' {
        j += 2;
        while j < bytes.len() && bytes[j] != b'\'' && bytes[j] != b'\n' {
            j += 1;
        }
        return (bytes.get(j) == Some(&b'\'')).then_some(j + 1);
    }
    // Single UTF-8 char followed by closing quote.
    let s = std::str::from_utf8(&bytes[j..]).ok()?;
    let ch = s.chars().next()?;
    if ch == '\'' || ch == '\n' {
        return None;
    }
    let after = j + ch.len_utf8();
    (bytes.get(after) == Some(&b'\'')).then_some(after + 1)
}

fn is_strict_cfg_test(attr_inner: &str) -> bool {
    let compact: String = attr_inner.chars().filter(|c| !c.is_whitespace()).collect();
    if compact == "cfg(test)" {
        return true;
    }
    if let Some(rest) = compact
        .strip_prefix("cfg(all(")
        .and_then(|s| s.strip_suffix("))"))
    {
        let mut depth = 0usize;
        let mut start = 0usize;
        for (idx, ch) in rest.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    if &rest[start..idx] == "test" {
                        return true;
                    }
                    start = idx + 1;
                }
                _ => {}
            }
        }
        return depth == 0 && &rest[start..] == "test";
    }
    false
}

fn strip_cfg_test_items(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'#'
            && bytes.get(i + 1) == Some(&b'[')
            && let Some((attr_end, inner)) = parse_bracket_group(bytes, i + 1)
            && is_strict_cfg_test(&inner)
        {
            i = skip_annotated_item(bytes, attr_end);
            continue;
        }
        let ch = src[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn parse_bracket_group(bytes: &[u8], open: usize) -> Option<(usize, String)> {
    let mut depth = 0usize;
    let mut i = open;
    while i < bytes.len() {
        match bytes[i] {
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    let inner = std::str::from_utf8(&bytes[open + 1..i]).ok()?.to_owned();
                    return Some((i + 1, inner));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn skip_annotated_item(bytes: &[u8], mut i: usize) -> usize {
    // Skip whitespace and any sibling attributes on the same item.
    loop {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i) == Some(&b'#')
            && bytes.get(i + 1) == Some(&b'[')
            && let Some((end, _)) = parse_bracket_group(bytes, i + 1)
        {
            i = end;
            continue;
        }
        break;
    }
    // Advance to the item's terminating `;` or balanced `{ ... }` block.
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut brace = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => paren += 1,
            b')' => paren = paren.saturating_sub(1),
            b'[' => bracket += 1,
            b']' => bracket = bracket.saturating_sub(1),
            b'{' => brace += 1,
            b'}' => {
                brace = brace.saturating_sub(1);
                if brace == 0 && paren == 0 && bracket == 0 {
                    return i + 1;
                }
            }
            b';' if brace == 0 && paren == 0 && bracket == 0 => {
                return i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    i
}

fn has_unconfigured_client_tls_call(src: &str) -> bool {
    let needle = "client_tls_with_config";
    let mut search = src;
    while let Some(idx) = search.find(needle) {
        let after = &search[idx + needle.len()..];
        let trimmed = after.trim_start();
        if let Some(rest) = trimmed.strip_prefix('(') {
            let mut paren = 1usize;
            let mut bracket = 0usize;
            let mut brace = 0usize;
            let mut args = Vec::new();
            let mut start = 0usize;
            for (pos, ch) in rest.char_indices() {
                match ch {
                    '(' => paren += 1,
                    ')' => {
                        paren -= 1;
                        if paren == 0 {
                            args.push(rest[start..pos].trim());
                            break;
                        }
                    }
                    '[' => bracket += 1,
                    ']' => bracket = bracket.saturating_sub(1),
                    '{' => brace += 1,
                    '}' => brace = brace.saturating_sub(1),
                    ',' if paren == 1 && bracket == 0 && brace == 0 => {
                        args.push(rest[start..pos].trim());
                        start = pos + 1;
                    }
                    _ => {}
                }
            }
            if args.get(3).is_some_and(|connector| *connector == "None") {
                return true;
            }
        }
        search = &search[idx + needle.len()..];
    }
    false
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn is_test_only_file(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    name == "tests.rs"
        || name == "test_support.rs"
        || name == "protocol_test.rs"
        || name.ends_with("_tests.rs")
}

fn has_implicit_ureq_agent_conversion(compact: &str) -> bool {
    compact.contains("ureq::Agent::new_with_defaults")
        || compact.contains("ureq::Agent::new_with_config(")
        || compact.contains("Agent::new_with_config(")
        || compact.contains("ureq::Agent::from(")
        || compact.contains("Agent::from(")
        || (compact.contains("ureq::Agent::config_builder(") && compact.contains(".build().into()"))
}

#[test]
fn no_production_file_bypasses_central_tls_setup() {
    let root = repo_root();
    let cli_src = root.join("apps/cli/src");
    let xtask_src = root.join("apps/cli/xtask/src");
    let mut files = Vec::new();
    collect_rs_files(&cli_src, &mut files);
    collect_rs_files(&xtask_src, &mut files);

    let tls_rs = cli_src.join("tls.rs");
    let tls_http_rs = cli_src.join("tls/http.rs");
    let xtask_main = xtask_src.join("main.rs");
    let xtask_vendored = xtask_src.join("vendored.rs");

    for path in files {
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            !raw.contains("rustls::crypto::ring"),
            "{} must never reference rustls::crypto::ring",
            path.display()
        );
        if is_test_only_file(&path) {
            continue;
        }
        let prod = strip_non_production_rust(&raw);
        let compact: String = prod.chars().filter(|c| !c.is_whitespace()).collect();

        assert!(
            !compact.contains("RustlsConnector"),
            "{} must not use ureq's implicit RustlsConnector",
            path.display()
        );
        if path != xtask_vendored {
            assert!(
                !has_implicit_ureq_agent_conversion(&compact),
                "{} must construct ureq::Agent via crate::tls (no implicit Agent::from / new_with_defaults / build().into())",
                path.display()
            );
        }
        if path != tls_http_rs {
            assert!(
                !compact.contains("Agent::with_parts("),
                "{} must not call ureq::Agent::with_parts directly outside src/tls/http.rs",
                path.display()
            );
        }
        assert!(
            !compact.contains("tungstenite::connect(")
                && !compact.contains("tungstenite::client_tls("),
            "{} must not bypass crate::tls::ws_connector",
            path.display()
        );
        assert!(
            !has_unconfigured_client_tls_call(&prod),
            "{} passes literal None to client_tls_with_config",
            path.display()
        );

        if path != tls_rs {
            assert!(
                !compact.contains("ClientConfig::builder")
                    && !compact.contains("builder_with_provider"),
                "{} must construct rustls ClientConfig via crate::tls",
                path.display()
            );
            assert!(
                !compact.contains("default_provider(") || path == xtask_main,
                "{} must not call default_provider() directly",
                path.display()
            );
            assert!(
                !compact.contains("install_default(") || path == xtask_main,
                "{} must not call install_default() directly",
                path.display()
            );
        }

        if path != xtask_vendored {
            for direct in ["ureq::get(", "ureq::post(", "ureq::put(", "ureq::delete("] {
                assert!(
                    !compact.contains(direct),
                    "{} must not use {direct} directly outside crate::tls",
                    path.display()
                );
            }
        }
    }

    // Ensure no integration test file still references rustls::crypto::ring either.
    let mut test_files = Vec::new();
    collect_rs_files(&root.join("apps/cli/tests"), &mut test_files);
    for path in test_files {
        if path.file_name().and_then(|n| n.to_str()) == Some("tls_key_exchange.rs") {
            continue;
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            !raw.contains("rustls::crypto::ring"),
            "{} must not reference rustls::crypto::ring",
            path.display()
        );
    }
}

#[test]
fn static_guard_scanner_handles_cfg_attributes_literals_and_delimiters() {
    let sample = r#"
        // rustls::crypto::ring::default_provider()
        const S: &str = "ClientConfig::builder()";
        const C: char = '"';
        #[cfg(test)]
        mod tests {
            fn helper() { let _ = ClientConfig::builder(); }
        }
        #[cfg(all(test, target_os = "linux"))]
        fn linux_only_test() { let _ = ureq::Agent::new_with_defaults(); }
        #[cfg(any(test, unix))]
        fn still_production_on_unix() { let _ = RustlsConnector::default(); }
        #[cfg(all(any(unix, test, windows)))]
        fn nested_any_still_production() { let _ = ureq::Agent::from(cfg); }
    "#;
    let prod = strip_non_production_rust(sample);
    assert!(!prod.contains("rustls::crypto::ring"));
    assert!(!prod.contains("ClientConfig::builder"));
    assert!(!prod.contains("new_with_defaults"));
    assert!(
        prod.contains("RustlsConnector"),
        "#[cfg(any(test, unix))] is production on unix and must not be stripped"
    );
    assert!(
        prod.contains("ureq::Agent::from"),
        "#[cfg(all(any(unix, test, windows)))] is production and must not be stripped"
    );

    assert!(has_unconfigured_client_tls_call(
        "tungstenite::client_tls_with_config(req, stream, Some(cfg([1, 2], {a, b})), None)"
    ));
    assert!(!has_unconfigured_client_tls_call(
        "tungstenite::client_tls_with_config(req, stream, Some(cfg), connector)"
    ));

    let implicit_into = strip_non_production_rust(
        "fn f() { let agent: ureq::Agent = ureq::Agent::config_builder().max_redirects(0).build().into(); }",
    );
    let compact_into: String = implicit_into
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    assert!(has_implicit_ureq_agent_conversion(&compact_into));

    let implicit_from = strip_non_production_rust(
        "fn f(c: ureq::config::Config) { let _ = ureq::Agent::from(c); }",
    );
    let compact_from: String = implicit_from
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    assert!(has_implicit_ureq_agent_conversion(&compact_from));
}

#[test]
fn manifest_lockfile_deny_and_cargo_config_enforce_aws_lc_rs_prefer_pq() {
    let root = repo_root();

    for manifest_rel in ["apps/cli/Cargo.toml", "apps/cli/xtask/Cargo.toml"] {
        let text = std::fs::read_to_string(root.join(manifest_rel)).unwrap();
        let rustls_line = text
            .lines()
            .find(|l| l.trim_start().starts_with("rustls ="))
            .unwrap_or_else(|| panic!("{manifest_rel} must pin rustls"));
        assert!(
            rustls_line.contains("\"aws_lc_rs\""),
            "{manifest_rel}: {rustls_line}"
        );
        assert!(
            rustls_line.contains("\"prefer-post-quantum\""),
            "{manifest_rel}: {rustls_line}"
        );
        assert!(
            rustls_line.contains("default-features = false"),
            "{manifest_rel}: {rustls_line}"
        );
        assert!(
            !rustls_line.contains("\"ring\""),
            "{manifest_rel}: {rustls_line}"
        );
        assert!(
            !rustls_line.contains("\"fips\""),
            "{manifest_rel}: {rustls_line}"
        );

        let ureq_line = text
            .lines()
            .find(|l| l.trim_start().starts_with("ureq ="))
            .unwrap_or_else(|| panic!("{manifest_rel} must pin ureq"));
        assert!(
            ureq_line.contains("default-features = false"),
            "{manifest_rel}: {ureq_line}"
        );
        assert!(
            ureq_line.contains("\"rustls-no-provider\""),
            "{manifest_rel}: {ureq_line}"
        );
        assert!(
            !ureq_line.contains("\"_ring\""),
            "{manifest_rel}: {ureq_line}"
        );
    }

    // Parse Cargo.lock: rustls must depend on aws-lc-rs, never ring; no aws-lc-fips-sys.
    let lock_text = std::fs::read_to_string(root.join("Cargo.lock")).unwrap();
    let lock: toml::Table = lock_text.parse().unwrap();
    let packages = lock["package"].as_array().unwrap();
    let mut found_rustls = false;
    for pkg in packages {
        let name = pkg["name"].as_str().unwrap();
        assert_ne!(
            name, "aws-lc-fips-sys",
            "FIPS crate aws-lc-fips-sys must not appear in Cargo.lock"
        );
        if name == "rustls" {
            found_rustls = true;
            let deps: Vec<&str> = pkg["dependencies"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            assert!(
                deps.iter()
                    .any(|d| *d == "aws-lc-rs" || d.starts_with("aws-lc-rs ")),
                "rustls must depend on aws-lc-rs: {deps:?}"
            );
            assert!(
                !deps.iter().any(|d| *d == "ring" || d.starts_with("ring ")),
                "rustls must not depend on ring: {deps:?}"
            );
        }
    }
    assert!(found_rustls, "rustls package must exist in Cargo.lock");

    // deny.toml must ban aws-lc-fips-sys.
    let deny = std::fs::read_to_string(root.join("apps/cli/deny.toml")).unwrap();
    assert!(
        deny.contains("aws-lc-fips-sys"),
        "apps/cli/deny.toml must ban aws-lc-fips-sys"
    );

    // .cargo/config.toml must pin AWS_LC_SYS_USE_SYSTEM and all target variants to "0".
    let cargo_cfg = std::fs::read_to_string(root.join(".cargo/config.toml")).unwrap();
    for key in [
        "AWS_LC_SYS_USE_SYSTEM",
        "AWS_LC_SYS_USE_SYSTEM_x86_64_unknown_linux_gnu",
        "AWS_LC_SYS_USE_SYSTEM_aarch64_unknown_linux_gnu",
        "AWS_LC_SYS_USE_SYSTEM_x86_64_unknown_linux_musl",
        "AWS_LC_SYS_USE_SYSTEM_aarch64_unknown_linux_musl",
        "AWS_LC_SYS_USE_SYSTEM_aarch64_apple_darwin",
        "AWS_LC_SYS_USE_SYSTEM_x86_64_apple_darwin",
        "AWS_LC_SYS_USE_SYSTEM_x86_64_pc_windows_msvc",
    ] {
        let line = cargo_cfg
            .lines()
            .find(|l| l.trim_start().starts_with(&format!("{key} =")))
            .unwrap_or_else(|| panic!(".cargo/config.toml missing {key}"));
        assert!(
            line.contains("value = \"0\"") && line.contains("force = true"),
            ".cargo/config.toml must pin {key} to \"0\" with force = true: {line}"
        );
    }
}
