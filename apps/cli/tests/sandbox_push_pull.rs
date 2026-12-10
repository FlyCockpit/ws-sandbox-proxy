//! End-to-end black-box tests of `wssp sandbox push` and `wssp sandbox pull`
//! against an in-process `wssp.connect.v1` WebSocket server.
//!
//! Normal flows run the guest argv inside an isolated temporary `$HOME`
//! directory (verifying the actual guest shell scripts, tar unpacking, atomic
//! replacement, git bundle/pack checkout, and `git write-tree` verification).
//! Hostile flows inject crafted malicious tarballs and tampered guest markers
//! directly on the wire.
#![cfg(unix)]

#[path = "../../../crates/sandbox-runtime/tests/support/managed_child.rs"]
mod managed_child;
use managed_child::ManagedChild;
use std::collections::VecDeque;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Value, json};
use tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tungstenite::{Message, WebSocket};
use wssp::connect_client::wire::{
    self, ClientControl, DataMetadata, DataStream, ExitFrames, Intent, Limits, OutputStream,
    PerKind, ServerControl, StdinStream,
};

const SECRET: &str = "wssp_sdk_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

type Ws = WebSocket<TcpStream>;
type Session = Box<dyn FnOnce(&mut Peer) + Send>;

enum Action {
    Reply(u16, Value),
    Accept(Session),
}

struct Fake {
    url: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

struct Peer {
    ws: Ws,
}

fn limits() -> Limits {
    Limits {
        max_channels: 32,
        max_pty_channels: 8,
        opens_per_minute: 120,
        window_frames: PerKind { pty: 8, exec: 32 },
        data_max_bytes: PerKind {
            pty: 16384,
            exec: 32768,
        },
        ack_stall_ms: 60_000,
        ping_interval_ms: 20_000,
        idle_timeout_ms: 60_000,
        open_timeout_ms: 30_000,
        unacked_input_bytes: 4 * 1024 * 1024,
    }
}

#[allow(clippy::result_large_err)]
fn accept_subprotocol(_: &Request, mut response: Response) -> Result<Response, ErrorResponse> {
    response
        .headers_mut()
        .insert("Sec-WebSocket-Protocol", wire::SUBPROTOCOL.parse().unwrap());
    Ok(response)
}

fn peek_target(stream: &TcpStream) -> Option<(String, bool)> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut buf = vec![0_u8; 16 * 1024];
    loop {
        let n = stream.peek(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        if let Some(end) = buf[..n].windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]);
            let mut lines = head.split("\r\n");
            let first = lines.next()?;
            let target = first.split_whitespace().nth(1)?.to_owned();
            let upgrade = lines.any(|l| {
                l.split_once(':').is_some_and(|(k, v)| {
                    k.trim().eq_ignore_ascii_case("upgrade")
                        && v.trim().eq_ignore_ascii_case("websocket")
                })
            });
            return Some((target, upgrade));
        }
        if Instant::now() > deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

impl Fake {
    fn new(handler: impl Fn(&str) -> Action + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let handle = thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                let stream = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("accept: {e}"),
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(15)))
                    .unwrap();
                let Some((target, upgrade)) = peek_target(&stream) else {
                    continue;
                };
                match handler(&target) {
                    Action::Reply(status, body) => {
                        let mut s = stream;
                        let mut drain = [0_u8; 16 * 1024];
                        let _ = s.read(&mut drain);
                        let body = body.to_string();
                        let resp = format!(
                            "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes());
                    }
                    Action::Accept(session) => {
                        assert!(upgrade, "expected WebSocket upgrade for {target}");
                        let ws = tungstenite::accept_hdr(stream, accept_subprotocol).unwrap();
                        let mut peer = Peer { ws };
                        session(&mut peer);
                        peer.finish_close();
                    }
                }
            }
        });
        Self {
            url,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.handle.take().unwrap().join();
    }
}

enum Frame {
    Control(ClientControl),
    Data(DataMetadata, Vec<u8>),
    WouldBlock,
    Closed,
}

enum ChildPipeEvent {
    Stdout(Vec<u8>),
    StdoutEof,
    Stderr(Vec<u8>),
    StderrEof,
}

impl Peer {
    /// End the session as the real relay does, never by dropping the socket
    /// with the client's bytes unread: read (and drop) what the client still
    /// sends until its Close frame (answered by tungstenite) or the end of
    /// the stream. A drop could reset the connection, and the reset can
    /// discard the frames the client had not read yet (a pull's `exit`).
    fn finish_close(&mut self) {
        let _ = self
            .ws
            .get_mut()
            .set_read_timeout(Some(Duration::from_millis(100)));
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            match self.ws.read() {
                Ok(_) => {}
                Err(tungstenite::Error::Io(e))
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) => {}
                // `ConnectionClosed` once the handshake is done, or any failure.
                Err(_) => return,
            }
            let _ = self.ws.flush();
        }
    }

    /// The relay's answer to a client `close` (sshd semantics): the node
    /// hangs the channel up and its `exit{intent: client}` follows.
    fn exit_closed(&mut self, channel: u32, stdout: u64, stderr: u64) {
        self.send(&ServerControl::Exit {
            channel,
            exit_code: None,
            signal: None,
            intent: Some(Intent::Client),
            error: None,
            frames: ExitFrames { stdout, stderr },
        });
    }

    fn send(&mut self, frame: &ServerControl) {
        let _ = self
            .ws
            .send(Message::text(wire::encode_control(frame).unwrap()));
    }

    fn send_data(&mut self, channel: u32, stream: DataStream, seq: u64, body: &[u8]) {
        let frame = wire::encode_data(&DataMetadata::new(channel, stream, seq), body).unwrap();
        let _ = self.ws.send(Message::binary(frame));
    }

    fn recv_nonblocking(&mut self) -> Frame {
        loop {
            let msg = match self.ws.read() {
                Ok(m) => m,
                Err(tungstenite::Error::Io(e))
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Frame::WouldBlock;
                }
                Err(_) => return Frame::Closed,
            };
            match msg {
                Message::Text(text) => {
                    return Frame::Control(wire::parse_client_control(&text).unwrap());
                }
                Message::Binary(bytes) => {
                    let (meta, body) = wire::parse_data(&bytes).unwrap();
                    return Frame::Data(meta, body.to_vec());
                }
                Message::Close(_) => return Frame::Closed,
                _ => continue,
            }
        }
    }

    fn recv(&mut self) -> Frame {
        loop {
            match self.recv_nonblocking() {
                Frame::WouldBlock => continue,
                other => return other,
            }
        }
    }

    fn run_guest_exec(&mut self, sandbox: &str, guest_home: &Path) {
        self.run_guest_exec_with_env(sandbox, guest_home, &[]);
    }

    /// Execute the guest `argv` inside `guest_home` as `$HOME` with optional
    /// extra env vars, concurrently pumping stdin, stdout and stderr over the
    /// `wssp.connect.v1` protocol while respecting the per-channel credit
    /// window and early child exits.
    fn run_guest_exec_with_env(
        &mut self,
        sandbox: &str,
        guest_home: &Path,
        extra_env: &[(&str, &str)],
    ) {
        let lim = limits();
        let window = lim.window_frames.exec;
        let chunk_max = usize::try_from(lim.data_max_bytes.exec).unwrap_or(32 * 1024);
        self.send(&ServerControl::Hello {
            connection_id: "c-test".into(),
            sandbox_id: sandbox.into(),
            limits: lim,
        });

        let (channel, argv) = match self.recv() {
            Frame::Control(ClientControl::Open {
                channel,
                argv: Some(argv),
                ..
            }) => (channel, argv),
            _ => panic!("expected exec channel open"),
        };

        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..])
            .env("HOME", guest_home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let mut child = ManagedChild::spawn(&mut cmd).expect("spawn guest command");

        self.send(&ServerControl::Ready { channel, pty: None });

        let mut child_stdin = child.stdin.take().unwrap();
        let mut child_stdout = child.stdout.take().unwrap();
        let mut child_stderr = child.stderr.take().unwrap();

        let (stdin_tx, stdin_rx) = mpsc::sync_channel::<Vec<u8>>(16);
        let stdin_writer = thread::spawn(move || {
            for chunk in stdin_rx {
                if child_stdin.write_all(&chunk).is_err() {
                    break;
                }
            }
            drop(child_stdin);
        });
        let mut stdin_tx = Some(stdin_tx);

        let (pipe_tx, pipe_rx) = mpsc::channel::<ChildPipeEvent>();
        let out_tx = pipe_tx.clone();
        let out_reader = thread::spawn(move || {
            let mut buf = vec![0_u8; chunk_max];
            loop {
                match child_stdout.read(&mut buf) {
                    Ok(0) | Err(_) => {
                        let _ = out_tx.send(ChildPipeEvent::StdoutEof);
                        break;
                    }
                    Ok(n) => {
                        if out_tx
                            .send(ChildPipeEvent::Stdout(buf[..n].to_vec()))
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });
        let err_tx = pipe_tx;
        let err_reader = thread::spawn(move || {
            let mut buf = vec![0_u8; chunk_max];
            loop {
                match child_stderr.read(&mut buf) {
                    Ok(0) | Err(_) => {
                        let _ = err_tx.send(ChildPipeEvent::StderrEof);
                        break;
                    }
                    Ok(n) => {
                        if err_tx
                            .send(ChildPipeEvent::Stderr(buf[..n].to_vec()))
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });

        let _ = self
            .ws
            .get_mut()
            .set_read_timeout(Some(Duration::from_millis(10)));

        let mut pending_out = VecDeque::<Vec<u8>>::new();
        let mut pending_err = VecDeque::<Vec<u8>>::new();
        let mut out_pipe_eof = false;
        let mut err_pipe_eof = false;
        let mut out_eof_sent = false;
        let mut err_eof_sent = false;
        let mut out_seq = 0_u64;
        let mut out_acked = 0_u64;
        let mut err_seq = 0_u64;
        let mut err_acked = 0_u64;

        // The client closed the channel (`close`) or the whole socket.
        let mut channel_closed = false;
        let mut socket_gone = false;

        loop {
            // Drain ready child stdout/stderr chunks without blocking.
            while let Ok(ev) = pipe_rx.try_recv() {
                match ev {
                    ChildPipeEvent::Stdout(bytes) => pending_out.push_back(bytes),
                    ChildPipeEvent::StdoutEof => out_pipe_eof = true,
                    ChildPipeEvent::Stderr(bytes) => pending_err.push_back(bytes),
                    ChildPipeEvent::StderrEof => err_pipe_eof = true,
                }
            }

            // Flush stdout frames within the credit window.
            while out_seq - out_acked < window {
                if let Some(chunk) = pending_out.pop_front() {
                    self.send_data(channel, DataStream::Stdout, out_seq, &chunk);
                    out_seq += 1;
                } else {
                    break;
                }
            }
            if out_pipe_eof && pending_out.is_empty() && !out_eof_sent {
                self.send(&ServerControl::Eof {
                    channel,
                    stream: OutputStream::Stdout,
                    frames: out_seq,
                });
                out_eof_sent = true;
            }

            // Flush stderr frames within the credit window.
            while err_seq - err_acked < window {
                if let Some(chunk) = pending_err.pop_front() {
                    self.send_data(channel, DataStream::Stderr, err_seq, &chunk);
                    err_seq += 1;
                } else {
                    break;
                }
            }
            if err_pipe_eof && pending_err.is_empty() && !err_eof_sent {
                self.send(&ServerControl::Eof {
                    channel,
                    stream: OutputStream::Stderr,
                    frames: err_seq,
                });
                err_eof_sent = true;
            }

            if out_eof_sent && err_eof_sent {
                break;
            }

            // Poll one incoming WebSocket frame (with short timeout so output keeps pumping).
            match self.recv_nonblocking() {
                Frame::Data(meta, body) if meta.channel == channel => {
                    if let Some(tx) = &stdin_tx {
                        let _ = tx.send(body);
                    }
                    self.send(&ServerControl::Ack {
                        channel,
                        stream: StdinStream::Stdin,
                        seq: meta.seq,
                    });
                }
                Frame::Control(ClientControl::Eof { channel: ch, .. }) if ch == channel => {
                    stdin_tx.take();
                }
                Frame::Control(ClientControl::Ack {
                    channel: ch,
                    stream: OutputStream::Stdout,
                    seq,
                }) if ch == channel => {
                    out_acked = out_acked.max(seq + 1);
                }
                Frame::Control(ClientControl::Ack {
                    channel: ch,
                    stream: OutputStream::Stderr,
                    seq,
                }) if ch == channel => {
                    err_acked = err_acked.max(seq + 1);
                }
                Frame::Control(ClientControl::Close { channel: ch }) if ch == channel => {
                    stdin_tx.take();
                    let _ = child.kill();
                    channel_closed = true;
                    break;
                }
                Frame::Closed => {
                    stdin_tx.take();
                    let _ = child.kill();
                    socket_gone = true;
                    break;
                }
                Frame::WouldBlock | Frame::Control(_) | Frame::Data(_, _) => {}
            }
        }

        stdin_tx.take();
        let status = child.wait().expect("wait guest command");
        let _ = stdin_writer.join();
        let _ = out_reader.join();
        let _ = err_reader.join();

        if socket_gone {
            return;
        }
        if channel_closed {
            self.exit_closed(channel, out_seq, err_seq);
            return;
        }

        self.send(&ServerControl::Exit {
            channel,
            exit_code: Some(status.code().unwrap_or(1)),
            signal: None,
            intent: None,
            error: None,
            frames: ExitFrames {
                stdout: out_seq,
                stderr: err_seq,
            },
        });

        // Wait briefly for client acks/close so the TCP socket closes cleanly.
        let _ = self
            .ws
            .get_mut()
            .set_read_timeout(Some(Duration::from_secs(2)));
        while !matches!(self.recv(), Frame::Closed) {}
    }

    /// Stream prebuilt raw bytes on stdout for hostile-tarball pull tests,
    /// respecting the client's credit window for multi-frame payloads.
    fn serve_raw_pull(&mut self, sandbox: &str, payload: &[u8], exit_code: i32) {
        self.serve_raw_pull_then(sandbox, payload, exit_code, false);
    }

    /// [`Peer::serve_raw_pull`]; with `drop_after_exit` the connection is
    /// shut down right after the `exit` (no `end`, no closing handshake).
    fn serve_raw_pull_then(
        &mut self,
        sandbox: &str,
        payload: &[u8],
        exit_code: i32,
        drop_after_exit: bool,
    ) {
        let lim = limits();
        let window = lim.window_frames.exec;
        self.send(&ServerControl::Hello {
            connection_id: "c-hostile".into(),
            sandbox_id: sandbox.into(),
            limits: lim,
        });
        let channel = match self.recv() {
            Frame::Control(ClientControl::Open { channel, .. }) => channel,
            _ => panic!("expected open"),
        };
        self.send(&ServerControl::Ready { channel, pty: None });
        // Expect stdin EOF from pull client.
        let _ = self.recv();

        let mut seq = 0_u64;
        let mut acked = 0_u64;
        for chunk in payload.chunks(32 * 1024) {
            while seq - acked >= window {
                match self.recv() {
                    Frame::Control(ClientControl::Ack {
                        stream: OutputStream::Stdout,
                        seq: ack_seq,
                        ..
                    }) => acked = acked.max(ack_seq + 1),
                    Frame::Control(ClientControl::Close { .. }) => {
                        self.exit_closed(channel, seq, 0);
                        return;
                    }
                    Frame::Closed => return,
                    _ => {}
                }
            }
            self.send_data(channel, DataStream::Stdout, seq, chunk);
            seq += 1;
        }
        self.send(&ServerControl::Eof {
            channel,
            stream: OutputStream::Stdout,
            frames: seq,
        });
        self.send(&ServerControl::Exit {
            channel,
            exit_code: Some(exit_code),
            signal: None,
            intent: None,
            error: None,
            frames: ExitFrames {
                stdout: seq,
                stderr: 0,
            },
        });
        if drop_after_exit {
            let _ = self.ws.get_mut().shutdown(std::net::Shutdown::Both);
            return;
        }
        let _ = self
            .ws
            .get_mut()
            .set_read_timeout(Some(Duration::from_secs(2)));
        while !matches!(self.recv(), Frame::Closed) {}
    }
}

fn run_wssp(url: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wssp"))
        .args(args)
        .env("WSSP_SERVER", url)
        .env("WSSP_API_KEY", SECRET)
        .output()
        .expect("run wssp")
}

fn init_test_git_repo(dir: &Path) {
    let g = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    g(&["init", "-q", "-b", "main"]);
    fs::write(dir.join(".gitignore"), "*.ignored\ntarget/\n").unwrap();
    fs::write(dir.join("app.txt"), "v1\n").unwrap();
    fs::write(dir.join("removed.txt"), "gone\n").unwrap();
    g(&["add", "-A"]);
    g(&["commit", "-q", "-m", "initial commit"]);

    // Uncommitted edits + untracked + deleted + ignored.
    fs::write(dir.join("app.txt"), "v2 uncommitted\n").unwrap();
    fs::remove_file(dir.join("removed.txt")).unwrap();
    fs::write(dir.join("untracked.txt"), "brand new\n").unwrap();
    fs::write(dir.join("secret.ignored"), "do not ship\n").unwrap();
    fs::create_dir(dir.join("target")).unwrap();
    fs::write(dir.join("target/out.bin"), "ignored build artifact").unwrap();
}

fn build_hostile_tar_gz(name: &str, typeflag: u8, body: &[u8], link: Option<&str>) -> Vec<u8> {
    let mut h = [0_u8; 512];
    let n = name.len().min(100);
    h[0..n].copy_from_slice(&name.as_bytes()[..n]);
    h[100..108].copy_from_slice(b"0000644\0");
    h[108..116].copy_from_slice(b"0000000\0");
    h[116..124].copy_from_slice(b"0000000\0");
    let sz = format!("{:011o}\0", body.len());
    h[124..136].copy_from_slice(sz.as_bytes());
    h[136..148].copy_from_slice(b"00000000000\0");
    h[148..156].fill(b' ');
    h[156] = typeflag;
    if let Some(l) = link {
        let ln = l.len().min(100);
        h[157..157 + ln].copy_from_slice(&l.as_bytes()[..ln]);
    }
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    let cs: u64 = h.iter().map(|&b| u64::from(b)).sum();
    let cs_s = format!("{cs:06o}\0 ");
    h[148..156].copy_from_slice(cs_s.as_bytes());

    let mut raw = Vec::new();
    raw.extend_from_slice(&h);
    raw.extend_from_slice(body);
    let rem = body.len() % 512;
    if rem != 0 {
        raw.resize(raw.len() + (512 - rem), 0);
    }
    raw.extend_from_slice(&[0_u8; 1024]);
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(&raw).unwrap();
    enc.finish().unwrap()
}

#[test]
fn push_worktree_and_atomic_replace_and_pull_round_trip() {
    let guest_home = tempfile::tempdir().unwrap();
    let guest_root = Arc::new(guest_home.path().to_path_buf());
    let gh = guest_root.clone();
    let fake = Fake::new(move |_| {
        let home = gh.clone();
        Action::Accept(Box::new(move |peer| {
            peer.run_guest_exec("sbx_1", &home);
        }))
    });

    let repo = tempfile::tempdir().unwrap();
    init_test_git_repo(repo.path());

    // Push default (worktree) into a new destination.
    let out = run_wssp(
        &fake.url,
        &[
            "sandbox",
            "push",
            "sbx_1",
            repo.path().to_str().unwrap(),
            "--to",
            "~/work",
            "--json",
        ],
    );
    assert!(
        out.status.success(),
        "push failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["mode"], "worktree");
    assert_eq!(
        json["guestDir"],
        guest_home.path().join("work").to_str().unwrap()
    );
    assert!(json["files"].as_u64().unwrap() >= 3);

    let pushed = guest_home.path().join("work");
    assert_eq!(
        fs::read_to_string(pushed.join("app.txt")).unwrap(),
        "v2 uncommitted\n"
    );
    assert_eq!(
        fs::read_to_string(pushed.join("untracked.txt")).unwrap(),
        "brand new\n"
    );
    assert!(!pushed.join("removed.txt").exists());
    assert!(!pushed.join("secret.ignored").exists());
    assert!(!pushed.join("target").exists());

    // Add a stale file in guest dir, push again -> atomic replace removes stale file.
    fs::write(pushed.join("stale.txt"), "old").unwrap();
    fs::write(repo.path().join("app.txt"), "v3\n").unwrap();
    let out2 = run_wssp(
        &fake.url,
        &[
            "sandbox",
            "push",
            "sbx_1",
            repo.path().to_str().unwrap(),
            "--to",
            "~/work",
        ],
    );
    assert!(
        out2.status.success(),
        "second push failed: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert_eq!(fs::read_to_string(pushed.join("app.txt")).unwrap(), "v3\n");
    assert!(!pushed.join("stale.txt").exists());

    // Create build artifacts in guest, pull them back with --exclude.
    let art_guest = guest_home.path().join("artifacts");
    fs::create_dir(&art_guest).unwrap();
    fs::write(art_guest.join("steps.tsv"), "build\t0\t3\n").unwrap();
    fs::write(art_guest.join("check.log"), "skip me\n").unwrap();

    let pull_dest = tempfile::tempdir().unwrap();
    let pull_out_dir = pull_dest.path().join("out");
    let pull = run_wssp(
        &fake.url,
        &[
            "sandbox",
            "pull",
            "sbx_1",
            "~/artifacts",
            pull_out_dir.to_str().unwrap(),
            "--exclude",
            "check.log",
            "--json",
        ],
    );
    assert!(
        pull.status.success(),
        "pull failed: {}",
        String::from_utf8_lossy(&pull.stderr)
    );
    let pjson: Value = serde_json::from_slice(&pull.stdout).unwrap();
    assert_eq!(pjson["files"], 1);
    assert_eq!(
        fs::read_to_string(pull_out_dir.join("steps.tsv")).unwrap(),
        "build\t0\t3\n"
    );
    assert!(!pull_out_dir.join("check.log").exists());
}

#[test]
fn push_and_pull_missing_python3_name_the_guest_tool() {
    let fake = Fake::new(move |_| {
        Action::Accept(Box::new(move |peer| {
            peer.ws
                .get_mut()
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            peer.send(&ServerControl::Hello {
                connection_id: "c-test".into(),
                sandbox_id: "sbx_1".into(),
                limits: limits(),
            });
            let deadline = Instant::now() + Duration::from_secs(10);
            let channel = loop {
                assert!(Instant::now() < deadline, "channel did not open");
                match peer.recv_nonblocking() {
                    Frame::Control(ClientControl::Open { channel, .. }) => break channel,
                    Frame::WouldBlock => {}
                    _ => panic!("expected open"),
                }
            };
            peer.send(&ServerControl::Exit {
                channel,
                exit_code: None,
                signal: None,
                intent: None,
                error: Some(wire::WireError {
                    code: "guest_unavailable".into(),
                    message: sandbox_runtime::RuntimeError::guest_python3_missing().message,
                }),
                frames: ExitFrames {
                    stdout: 0,
                    stderr: 0,
                },
            });
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if matches!(peer.recv_nonblocking(), Frame::Closed) {
                    break;
                }
            }
        }))
    });
    let repo = tempfile::tempdir().unwrap();
    init_test_git_repo(repo.path());
    let dest = tempfile::tempdir().unwrap();
    for args in [
        vec![
            "sandbox",
            "push",
            "sbx_1",
            repo.path().to_str().unwrap(),
            "--to",
            "~/work",
        ],
        vec![
            "sandbox",
            "pull",
            "sbx_1",
            "~/work",
            dest.path().to_str().unwrap(),
        ],
    ] {
        let out = run_wssp(&fake.url, &args);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(125), "{stderr}");
        assert!(
            stderr.contains("guest_python3_missing: the guest has no python3 on PATH"),
            "{stderr}"
        );
        assert!(!stderr.contains("channel setup failed"));
    }
}

#[test]
fn push_git_exact_verifies_tree_id_and_creates_real_checkout() {
    let guest_home = tempfile::tempdir().unwrap();
    let gh = Arc::new(guest_home.path().to_path_buf());
    let fake = Fake::new(move |_| {
        let home = gh.clone();
        Action::Accept(Box::new(move |peer| {
            // Even if the guest defaults `git init` to sha256, pushing a SHA-1
            // repo must explicitly pass `--object-format=sha1` and succeed.
            peer.run_guest_exec_with_env("sbx_exact", &home, &[("GIT_DEFAULT_HASH", "sha256")]);
        }))
    });

    let repo = tempfile::tempdir().unwrap();
    init_test_git_repo(repo.path());

    let out = run_wssp(
        &fake.url,
        &[
            "sandbox",
            "push",
            "sbx_exact",
            repo.path().to_str().unwrap(),
            "--to",
            "~/repo ",
            "--git",
            "exact",
            "--json",
        ],
    );
    assert!(
        out.status.success(),
        "exact push failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["mode"], "exact");
    assert_eq!(
        json["guestDir"],
        guest_home.path().join("repo ").to_str().unwrap()
    );
    let reported_tree = json["treeId"].as_str().unwrap();
    assert_eq!(reported_tree.len(), 40);

    // Verify the guest directory is a real git repo with matching `git write-tree`
    // and full commit history.
    let guest_repo = guest_home.path().join("repo ");
    let wt = Command::new("git")
        .arg("-C")
        .arg(&guest_repo)
        .arg("write-tree")
        .output()
        .unwrap();
    assert!(wt.status.success());
    assert_eq!(String::from_utf8_lossy(&wt.stdout).trim(), reported_tree);

    let log = Command::new("git")
        .arg("-C")
        .arg(&guest_repo)
        .args(["log", "--oneline"])
        .output()
        .unwrap();
    let log_text = String::from_utf8_lossy(&log.stdout);
    assert!(
        log_text.contains("initial commit"),
        "history missing: {log_text}"
    );
    assert_eq!(
        fs::read_to_string(guest_repo.join("app.txt")).unwrap(),
        "v2 uncommitted\n"
    );
    assert!(!guest_repo.join("removed.txt").exists());
}

#[test]
fn push_exact_refuses_on_tree_id_mismatch() {
    let fake = Fake::new(move |_| {
        Action::Accept(Box::new(move |peer| {
            peer.send(&ServerControl::Hello {
                connection_id: "c-bad".into(),
                sandbox_id: "sbx_bad".into(),
                limits: limits(),
            });
            let channel = match peer.recv() {
                Frame::Control(ClientControl::Open { channel, .. }) => channel,
                _ => panic!("expected open"),
            };
            peer.send(&ServerControl::Ready { channel, pty: None });
            loop {
                match peer.recv() {
                    Frame::Data(meta, _) => peer.send(&ServerControl::Ack {
                        channel,
                        stream: StdinStream::Stdin,
                        seq: meta.seq,
                    }),
                    Frame::Control(ClientControl::Eof { .. }) => break,
                    _ => {}
                }
            }
            // Tampered guest reports wrong tree id!
            let bogus = format!(
                "WSSP_PUSH_OK /home/user/repo {} {}\n",
                "0".repeat(40),
                "1".repeat(40)
            );
            peer.send_data(channel, DataStream::Stdout, 0, bogus.as_bytes());
            peer.send(&ServerControl::Eof {
                channel,
                stream: OutputStream::Stdout,
                frames: 1,
            });
            peer.send(&ServerControl::Exit {
                channel,
                exit_code: Some(0),
                signal: None,
                intent: None,
                error: None,
                frames: ExitFrames {
                    stdout: 1,
                    stderr: 0,
                },
            });
            let _ = peer
                .ws
                .get_mut()
                .set_read_timeout(Some(Duration::from_secs(2)));
            while !matches!(peer.recv(), Frame::Closed) {}
        }))
    });

    let repo = tempfile::tempdir().unwrap();
    init_test_git_repo(repo.path());

    let out = run_wssp(
        &fake.url,
        &[
            "sandbox",
            "push",
            "sbx_bad",
            repo.path().to_str().unwrap(),
            "--to",
            "~/repo",
            "--git",
            "exact",
        ],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("tree id mismatch"),
        "expected mismatch refusal, got: {stderr}"
    );
}

#[test]
fn push_outside_git_honors_wsspignore() {
    let guest_home = tempfile::tempdir().unwrap();
    let gh = Arc::new(guest_home.path().to_path_buf());
    let fake = Fake::new(move |_| {
        let home = gh.clone();
        Action::Accept(Box::new(move |peer| {
            peer.run_guest_exec("sbx_plain", &home);
        }))
    });

    let src = tempfile::tempdir().unwrap();
    fs::write(src.path().join(".wsspignore"), "*.tmp\ncache/\n").unwrap();
    fs::write(src.path().join("main.py"), "print('ok')\n").unwrap();
    fs::write(src.path().join("junk.tmp"), "ignore\n").unwrap();
    fs::create_dir(src.path().join("cache")).unwrap();
    fs::write(src.path().join("cache/a"), "ignore\n").unwrap();

    let out = run_wssp(
        &fake.url,
        &[
            "sandbox",
            "push",
            "sbx_plain",
            src.path().to_str().unwrap(),
            "--to",
            "~/plain",
            "--json",
        ],
    );
    assert!(
        out.status.success(),
        "plain push failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["mode"], "none");
    let dst = guest_home.path().join("plain");
    assert!(dst.join("main.py").is_file());
    assert!(!dst.join("junk.tmp").exists());
    assert!(!dst.join("cache").exists());
}

#[test]
fn pull_rejects_hostile_tarballs_and_size_caps_over_wire() {
    let cases: Vec<(&str, Vec<u8>, i32, &str)> = vec![
        (
            "dotdot",
            build_hostile_tar_gz("../evil.txt", b'0', b"pwn", None),
            1,
            "traversal",
        ),
        (
            "symlink-escape",
            build_hostile_tar_gz("sub/link", b'2', &[], Some("../../etc/passwd")),
            1,
            "escapes",
        ),
        (
            "device-node",
            build_hostile_tar_gz("devnull", b'3', &[], None),
            1,
            "device",
        ),
        (
            "size-cap",
            build_hostile_tar_gz("big.bin", b'0', &vec![b'x'; 4096], None),
            9,
            "size limit",
        ),
    ];

    for (label, payload, expected_code, needle) in cases {
        let bytes = Arc::new(payload);
        let b = bytes.clone();
        let fake = Fake::new(move |_| {
            let p = b.clone();
            Action::Accept(Box::new(move |peer| {
                peer.serve_raw_pull("sbx_hostile", &p, 0);
            }))
        });

        let dest = tempfile::tempdir().unwrap();
        let out_dir = dest.path().join("out");
        let out = run_wssp(
            &fake.url,
            &[
                "sandbox",
                "pull",
                "sbx_hostile",
                "/tmp/data",
                out_dir.to_str().unwrap(),
                "--max-size",
                "1024",
            ],
        );
        assert_eq!(
            out.status.code(),
            Some(expected_code),
            "case `{label}`: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(needle),
            "case `{label}` expected `{needle}`, got: {stderr}"
        );
        assert!(
            !out_dir.exists(),
            "case `{label}` must not publish `{}`",
            out_dir.display()
        );
    }
}

/// A pull of a missing guest path served the way the relay can order it:
/// the empty stdout ends first, and the guest's stderr and `exit 3` follow
/// `gap` later; with `reset` the server then drops the TCP connection with
/// no closing handshake. Returns whether the client sent `close`.
fn serve_missing_path(peer: &mut Peer, gap: Duration, reset: bool, message: &str) -> bool {
    peer.send(&ServerControl::Hello {
        connection_id: "c-gone".into(),
        sandbox_id: "sbx_gone".into(),
        limits: limits(),
    });
    let channel = match peer.recv() {
        Frame::Control(ClientControl::Open { channel, .. }) => channel,
        _ => panic!("expected open"),
    };
    peer.send(&ServerControl::Ready { channel, pty: None });
    peer.send(&ServerControl::Eof {
        channel,
        stream: OutputStream::Stdout,
        frames: 0,
    });
    let _ = peer
        .ws
        .get_mut()
        .set_read_timeout(Some(Duration::from_millis(20)));
    let mut closed = false;
    let until = Instant::now() + gap;
    while Instant::now() < until {
        if let Frame::Control(ClientControl::Close { .. }) = peer.recv_nonblocking() {
            closed = true;
        }
    }
    peer.send_data(channel, DataStream::Stderr, 0, message.as_bytes());
    peer.send(&ServerControl::Eof {
        channel,
        stream: OutputStream::Stderr,
        frames: 1,
    });
    peer.send(&ServerControl::Exit {
        channel,
        exit_code: Some(3),
        signal: None,
        intent: None,
        error: None,
        frames: ExitFrames {
            stdout: 0,
            stderr: 1,
        },
    });
    if reset {
        let _ = peer.ws.get_mut().shutdown(std::net::Shutdown::Both);
    }
    closed
}

/// The v1.5.0 release race: a missing guest path ends stdout empty before
/// its stderr and exit arrive, and the extractor's empty-archive failure
/// must not close the channel (that discarded the guest's stderr) nor
/// replace the guest's `exit 3`; a connection reset right after the exit
/// must not either.
#[test]
fn pull_missing_guest_path_keeps_the_guest_error_over_races_and_resets() {
    let message = "wssp: guest path not found: ~/gone";
    for (gap, reset) in [
        (Duration::from_millis(400), false),
        (Duration::ZERO, true),
        (Duration::from_millis(400), true),
    ] {
        let closed = Arc::new(AtomicBool::new(false));
        let seen = closed.clone();
        let fake = Fake::new(move |_| {
            let seen = seen.clone();
            Action::Accept(Box::new(move |peer| {
                if serve_missing_path(peer, gap, reset, message) {
                    seen.store(true, Ordering::SeqCst);
                }
            }))
        });
        let dest = tempfile::tempdir().unwrap();
        let out = run_wssp(
            &fake.url,
            &[
                "sandbox",
                "pull",
                "sbx_gone",
                "~/gone",
                dest.path().join("out").to_str().unwrap(),
            ],
        );
        drop(fake);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(3),
            "gap={gap:?} reset={reset}: stderr={stderr}"
        );
        assert!(
            stderr.contains(message),
            "gap={gap:?} reset={reset}: {stderr}"
        );
        assert!(
            !closed.load(Ordering::SeqCst),
            "gap={gap:?} reset={reset}: the client closed the channel"
        );
    }
}

/// A pull whose local extractor fails before any archive byte (it cannot
/// create its staging directory) closes the channel; the relay's answer,
/// `exit{intent: client}`, must not replace the local error.
#[test]
fn pull_reports_a_local_staging_failure_not_the_exit_of_its_own_close() {
    use std::os::unix::fs::PermissionsExt;
    let parent = tempfile::tempdir().unwrap();
    fs::set_permissions(parent.path(), fs::Permissions::from_mode(0o500)).unwrap();
    if fs::write(parent.path().join("probe"), b"x").is_ok() {
        // Running as root: permissions do not stop the staging directory.
        fs::set_permissions(parent.path(), fs::Permissions::from_mode(0o700)).unwrap();
        return;
    }
    let fake = Fake::new(move |_| {
        Action::Accept(Box::new(move |peer| {
            peer.send(&ServerControl::Hello {
                connection_id: "c-local".into(),
                sandbox_id: "sbx_local".into(),
                limits: limits(),
            });
            let channel = match peer.recv() {
                Frame::Control(ClientControl::Open { channel, .. }) => channel,
                _ => panic!("expected open"),
            };
            peer.send(&ServerControl::Ready { channel, pty: None });
            loop {
                match peer.recv() {
                    Frame::Control(ClientControl::Close { .. }) => {
                        peer.exit_closed(channel, 0, 0);
                        return;
                    }
                    Frame::Closed => return,
                    _ => {}
                }
            }
        }))
    });
    let out = run_wssp(
        &fake.url,
        &[
            "sandbox",
            "pull",
            "sbx_local",
            "~/data",
            parent.path().join("out").to_str().unwrap(),
        ],
    );
    drop(fake);
    fs::set_permissions(parent.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_ne!(out.status.code(), Some(0), "{stderr}");
    assert_ne!(out.status.code(), Some(125), "{stderr}");
    assert!(stderr.contains("creating staging directory"), "{stderr}");
}

#[test]
fn pull_missing_guest_path_exits_3_and_missing_scope_exits_8() {
    // Missing guest path -> exit 3
    let guest_home = tempfile::tempdir().unwrap();
    let gh = Arc::new(guest_home.path().to_path_buf());
    let fake_ok = Fake::new(move |_| {
        let home = gh.clone();
        Action::Accept(Box::new(move |peer| {
            peer.run_guest_exec("sbx_miss", &home);
        }))
    });
    let dest = tempfile::tempdir().unwrap();
    let miss = run_wssp(
        &fake_ok.url,
        &[
            "sandbox",
            "pull",
            "sbx_miss",
            "~/does-not-exist",
            dest.path().to_str().unwrap(),
        ],
    );
    assert_eq!(
        miss.status.code(),
        Some(3),
        "stderr={}",
        String::from_utf8_lossy(&miss.stderr)
    );

    // 403 Forbidden -> exit 8 with scope hint
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let s = seen.clone();
    let fake_403 = Fake::new(move |target| {
        s.lock().unwrap().push(target.to_owned());
        Action::Reply(
            403,
            json!({
                "error": {
                    "code": "FORBIDDEN",
                    "message": "Missing scope."
                }
            }),
        )
    });
    let user_dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(user_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let login = json!({
        "origin": format!("{}/", fake_403.url),
        "keyId": "key-ro",
        "name": "readonly",
        "secret": SECRET,
        "scopes": ["sandboxes:read", "files:read", "operations:read"],
        "poolMode": "ALL_USABLE",
        "poolIds": [],
        "ownSandboxesOnly": false,
        "expiresAt": null,
        "maxLiveSandboxes": null,
        "userEmail": "ro@example.test",
        "createdAt": "2026-12-09T00:00:00Z"
    });
    let login_path = user_dir.path().join("login.json");
    fs::write(&login_path, login.to_string()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&login_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let forbidden = Command::new(env!("CARGO_BIN_EXE_wssp"))
        .args([
            "sandbox",
            "pull",
            "sbx_1",
            "~/out",
            dest.path().to_str().unwrap(),
        ])
        .env("WSSP_USER_DIR", user_dir.path())
        .env_remove("WSSP_API_KEY")
        .env_remove("WSSP_SERVER")
        .output()
        .unwrap();
    assert_eq!(forbidden.status.code(), Some(8));
    let stderr = String::from_utf8_lossy(&forbidden.stderr);
    assert!(
        stderr.contains("wssp login --access write"),
        "expected scope hint, got: {stderr}"
    );
}

fn pseudo_random_bytes(len: usize) -> Vec<u8> {
    // Incompressible deterministic stream (xorshift64*) so gzip output stays
    // > 1.5 MiB and exercises the full 32-frame credit window in both directions.
    let mut state: u64 = 0x2545_F491_4F6C_DD1D;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let word = state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
        let take = (len - out.len()).min(word.len());
        out.extend_from_slice(&word[..take]);
    }
    out
}

#[test]
fn push_and_pull_large_multi_frame_stream_exercises_credit_window() {
    let guest_home = tempfile::tempdir().unwrap();
    let gh = Arc::new(guest_home.path().to_path_buf());
    let fake = Fake::new(move |_| {
        let home = gh.clone();
        Action::Accept(Box::new(move |peer| {
            peer.run_guest_exec("sbx_big", &home);
        }))
    });

    let src = tempfile::tempdir().unwrap();
    let payload = pseudo_random_bytes(1_600_000);
    fs::write(src.path().join("blob.bin"), &payload).unwrap();

    let push = run_wssp(
        &fake.url,
        &[
            "sandbox",
            "push",
            "sbx_big",
            src.path().to_str().unwrap(),
            "--to",
            "~/big",
            "--git",
            "none",
        ],
    );
    assert!(
        push.status.success(),
        "large push failed: {}",
        String::from_utf8_lossy(&push.stderr)
    );
    assert_eq!(
        fs::read(guest_home.path().join("big/blob.bin")).unwrap(),
        payload
    );

    let dest = tempfile::tempdir().unwrap();
    let out_dir = dest.path().join("pulled");
    let pull = run_wssp(
        &fake.url,
        &[
            "sandbox",
            "pull",
            "sbx_big",
            "~/big",
            out_dir.to_str().unwrap(),
        ],
    );
    assert!(
        pull.status.success(),
        "large pull failed: {}",
        String::from_utf8_lossy(&pull.stderr)
    );
    assert_eq!(fs::read(out_dir.join("blob.bin")).unwrap(), payload);
}

#[test]
fn pull_valid_archive_followed_by_nonzero_exit_does_not_publish() {
    let valid_payload = build_hostile_tar_gz("good.txt", b'0', b"should not appear\n", None);
    let bytes = Arc::new(valid_payload);
    let fake = Fake::new(move |_| {
        let p = bytes.clone();
        Action::Accept(Box::new(move |peer| {
            peer.serve_raw_pull("sbx_partial", &p, 2);
        }))
    });

    let dest = tempfile::tempdir().unwrap();
    let out_dir = dest.path().join("existing");
    fs::create_dir(&out_dir).unwrap();
    fs::write(out_dir.join("keep.txt"), "original\n").unwrap();

    let out = run_wssp(
        &fake.url,
        &[
            "sandbox",
            "pull",
            "sbx_partial",
            "~/art",
            out_dir.to_str().unwrap(),
        ],
    );
    assert!(
        !out.status.success(),
        "pull must fail when guest exits non-zero after valid archive"
    );
    assert!(!out_dir.join("good.txt").exists());
    assert_eq!(
        fs::read_to_string(out_dir.join("keep.txt")).unwrap(),
        "original\n"
    );
}

#[test]
fn pull_rejects_staged_symlink_chaining_through_preexisting_dest_symlink() {
    // Existing destination already contains `prelink -> ..` (inside dest -> escapes
    // only if traversed from root? Wait: `sub/prelink -> ../..` reaches parent of dest).
    // Give `sub/prelink -> ..` (valid within dest -> points at dest root), and have
    // the pulled archive add `sub/escape -> prelink/../../etc/passwd` — wait:
    // even subtler: `a/b/up -> ../..` (points to dest root) already in dest, and
    // archive adds `a/jump -> b/up/../etc/passwd`: lexically `a/b/up/../etc/passwd`
    // has depth 1->2->3->2->3->4 (never goes <0 lexically!), yet resolving `a/b/up`
    // jumps to root and the following `..` escapes dest!
    let payload = build_hostile_tar_gz("a/jump", b'2', &[], Some("b/up/../etc/passwd"));
    let bytes = Arc::new(payload);
    let fake = Fake::new(move |_| {
        let p = bytes.clone();
        Action::Accept(Box::new(move |peer| {
            peer.serve_raw_pull("sbx_chain", &p, 0);
        }))
    });

    let dest = tempfile::tempdir().unwrap();
    let out_dir = dest.path().join("dest");
    fs::create_dir_all(out_dir.join("a/b")).unwrap();
    std::os::unix::fs::symlink("../..", out_dir.join("a/b/up")).unwrap();

    let out = run_wssp(
        &fake.url,
        &[
            "sandbox",
            "pull",
            "sbx_chain",
            "~/art",
            out_dir.to_str().unwrap(),
        ],
    );
    assert!(
        !out.status.success(),
        "chained escape through pre-existing dest symlink must fail"
    );
    assert!(
        !out_dir.join("a/jump").exists(),
        "hostile symlink must not be published"
    );
}

#[test]
fn push_fails_when_guest_exits_zero_before_consuming_stdin() {
    let fake = Fake::new(move |_| {
        Action::Accept(Box::new(move |peer| {
            peer.send(&ServerControl::Hello {
                connection_id: "c-early0".into(),
                sandbox_id: "sbx_early0".into(),
                limits: limits(),
            });
            let channel = match peer.recv() {
                Frame::Control(ClientControl::Open { channel, .. }) => channel,
                _ => panic!("expected open"),
            };
            peer.send(&ServerControl::Ready { channel, pty: None });
            // Wait for just the first stdin frame, then exit 0 prematurely without
            // consuming the rest of the multi-frame upload!
            let _ = peer.recv();
            let marker = "WSSP_PUSH_OK /home/user/dst\n";
            peer.send_data(channel, DataStream::Stdout, 0, marker.as_bytes());
            peer.send(&ServerControl::Eof {
                channel,
                stream: OutputStream::Stdout,
                frames: 1,
            });
            peer.send(&ServerControl::Eof {
                channel,
                stream: OutputStream::Stderr,
                frames: 0,
            });
            peer.send(&ServerControl::Exit {
                channel,
                exit_code: Some(0),
                signal: None,
                intent: None,
                error: None,
                frames: ExitFrames {
                    stdout: 1,
                    stderr: 0,
                },
            });
            let _ = peer
                .ws
                .get_mut()
                .set_read_timeout(Some(Duration::from_secs(2)));
            while !matches!(peer.recv(), Frame::Closed) {}
        }))
    });

    let src = tempfile::tempdir().unwrap();
    // Large enough to exceed the local channel buffer so the producer cannot finish
    // before the fake server exits early.
    fs::write(src.path().join("big.bin"), pseudo_random_bytes(1_500_000)).unwrap();

    let out = run_wssp(
        &fake.url,
        &[
            "sandbox",
            "push",
            "sbx_early0",
            src.path().to_str().unwrap(),
            "--to",
            "~/dst",
            "--git",
            "none",
        ],
    );
    assert!(
        !out.status.success(),
        "premature exit 0 before upload completes must fail (never exit 0 via BrokenPipe)"
    );
}

#[test]
fn push_exits_9_when_guest_enforces_limit_mid_upload() {
    let fake = Fake::new(move |_| {
        Action::Accept(Box::new(move |peer| {
            peer.send(&ServerControl::Hello {
                connection_id: "c-lim".into(),
                sandbox_id: "sbx_lim".into(),
                limits: limits(),
            });
            let channel = match peer.recv() {
                Frame::Control(ClientControl::Open { channel, .. }) => channel,
                _ => panic!("expected open"),
            };
            peer.send(&ServerControl::Ready { channel, pty: None });
            // Consume one frame, then exit 9 as the guest does when --max-size trips.
            let _ = peer.recv();
            let err = b"push archive exceeded size limit (1024 bytes)\n";
            peer.send_data(channel, DataStream::Stderr, 0, err);
            peer.send(&ServerControl::Eof {
                channel,
                stream: OutputStream::Stdout,
                frames: 0,
            });
            peer.send(&ServerControl::Eof {
                channel,
                stream: OutputStream::Stderr,
                frames: 1,
            });
            peer.send(&ServerControl::Exit {
                channel,
                exit_code: Some(9),
                signal: None,
                intent: None,
                error: None,
                frames: ExitFrames {
                    stdout: 0,
                    stderr: 1,
                },
            });
            let _ = peer
                .ws
                .get_mut()
                .set_read_timeout(Some(Duration::from_secs(2)));
            while !matches!(peer.recv(), Frame::Closed) {}
        }))
    });

    let src = tempfile::tempdir().unwrap();
    fs::write(src.path().join("big.bin"), pseudo_random_bytes(1_500_000)).unwrap();

    let out = run_wssp(
        &fake.url,
        &[
            "sandbox",
            "push",
            "sbx_lim",
            src.path().to_str().unwrap(),
            "--to",
            "~/dst",
            "--git",
            "none",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(9),
        "guest exit 9 mid-upload must map to exit 9, got stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn push_exact_rejects_hostile_symlink_and_enforces_checkout_size_cap() {
    let guest_home = tempfile::tempdir().unwrap();
    let gh = Arc::new(guest_home.path().to_path_buf());
    let fake = Fake::new(move |_| {
        let home = gh.clone();
        Action::Accept(Box::new(move |peer| {
            peer.run_guest_exec("sbx_exact_sec", &home);
        }))
    });

    // 1. Committed symlink escaping the repo root must be rejected before checkout.
    let bad_repo = tempfile::tempdir().unwrap();
    init_test_git_repo(bad_repo.path());
    std::os::unix::fs::symlink("../../etc/passwd", bad_repo.path().join("escape")).unwrap();
    let out_sym = run_wssp(
        &fake.url,
        &[
            "sandbox",
            "push",
            "sbx_exact_sec",
            bad_repo.path().to_str().unwrap(),
            "--to",
            "~/bad-sym",
            "--git",
            "exact",
        ],
    );
    assert!(
        !out_sym.status.success(),
        "exact push with escaping symlink must fail"
    );
    assert!(
        !guest_home.path().join("bad-sym").exists(),
        "rejected exact push must not publish destination"
    );

    // 2. Repo whose checkout size exceeds --max-size must exit 9 before checkout.
    let big_repo = tempfile::tempdir().unwrap();
    init_test_git_repo(big_repo.path());
    fs::write(big_repo.path().join("large.txt"), vec![b'a'; 8192]).unwrap();
    let out_cap = run_wssp(
        &fake.url,
        &[
            "sandbox",
            "push",
            "sbx_exact_sec",
            big_repo.path().to_str().unwrap(),
            "--to",
            "~/too-big",
            "--git",
            "exact",
            "--max-size",
            "2048",
        ],
    );
    assert_eq!(
        out_cap.status.code(),
        Some(9),
        "exact push exceeding --max-size must exit 9, stderr={}",
        String::from_utf8_lossy(&out_cap.stderr)
    );
    assert!(
        !guest_home.path().join("too-big").exists(),
        "oversized exact push must not publish destination"
    );
}

#[test]
fn pull_handles_trailing_nul_padding_crossing_frame_boundary() {
    // Simulates BSD tar's trailing 10 KiB zero-block padding arriving in a
    // subsequent 32 KiB wire frame after GzDecoder stops at the gzip footer.
    let mut payload = build_hostile_tar_gz("ok.txt", b'0', b"padded\n", None);
    payload.resize(payload.len() + 40 * 1024, 0);
    let bytes = Arc::new(payload);
    let fake = Fake::new(move |_| {
        let p = bytes.clone();
        Action::Accept(Box::new(move |peer| {
            peer.serve_raw_pull("sbx_pad", &p, 0);
        }))
    });

    let dest = tempfile::tempdir().unwrap();
    let out_dir = dest.path().join("out");
    let out = run_wssp(
        &fake.url,
        &[
            "sandbox",
            "pull",
            "sbx_pad",
            "~/art",
            out_dir.to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success(),
        "padded pull failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(out_dir.join("ok.txt")).unwrap(),
        "padded\n"
    );
}

/// A pull whose archive and `exit 0` are followed at once by a dropped
/// connection still succeeds: the exit waits for the extractor thread to
/// deliver the archive frames, and the loss must not overtake it.
#[test]
fn pull_succeeds_when_the_connection_drops_right_after_the_exit() {
    let mut payload = build_hostile_tar_gz("ok.txt", b'0', b"kept\n", None);
    payload.resize(payload.len() + 40 * 1024, 0);
    let bytes = Arc::new(payload);
    let fake = Fake::new(move |_| {
        let p = bytes.clone();
        Action::Accept(Box::new(move |peer| {
            peer.serve_raw_pull_then("sbx_drop", &p, 0, true);
        }))
    });
    let dest = tempfile::tempdir().unwrap();
    let out_dir = dest.path().join("out");
    let out = run_wssp(
        &fake.url,
        &[
            "sandbox",
            "pull",
            "sbx_drop",
            "~/art",
            out_dir.to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success(),
        "pull failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(out_dir.join("ok.txt")).unwrap(),
        "kept\n"
    );
}

#[test]
fn push_fails_for_tiny_upload_when_guest_exits_zero_before_eof() {
    let fake = Fake::new(move |_| {
        Action::Accept(Box::new(move |peer| {
            // Small window (1 frame of 1 KiB) so a small ~4 KiB upload finishes
            // encoding into the local channel buffer while frames remain queued
            // waiting on credit.
            let mut lim = limits();
            lim.window_frames.exec = 1;
            lim.data_max_bytes.exec = 1024;
            peer.send(&ServerControl::Hello {
                connection_id: "c-tiny0".into(),
                sandbox_id: "sbx_tiny0".into(),
                limits: lim,
            });
            let channel = match peer.recv() {
                Frame::Control(ClientControl::Open { channel, .. }) => channel,
                _ => panic!("expected open"),
            };
            peer.send(&ServerControl::Ready { channel, pty: None });
            // Receive the first 1 KiB frame WITHOUT acking it, so the remaining
            // frames stay queued locally while the encoder already returned Ok.
            let _ = peer.recv();
            let marker = "WSSP_PUSH_OK /home/user/dst\n";
            peer.send_data(channel, DataStream::Stdout, 0, marker.as_bytes());
            peer.send(&ServerControl::Eof {
                channel,
                stream: OutputStream::Stdout,
                frames: 1,
            });
            peer.send(&ServerControl::Eof {
                channel,
                stream: OutputStream::Stderr,
                frames: 0,
            });
            peer.send(&ServerControl::Exit {
                channel,
                exit_code: Some(0),
                signal: None,
                intent: None,
                error: None,
                frames: ExitFrames {
                    stdout: 1,
                    stderr: 0,
                },
            });
            let _ = peer
                .ws
                .get_mut()
                .set_read_timeout(Some(Duration::from_secs(2)));
            while !matches!(peer.recv(), Frame::Closed) {}
        }))
    });

    let src = tempfile::tempdir().unwrap();
    // 4 KiB incompressible fits entirely inside the local channel buffer (8 frames)
    // so the producer finishes with Ok, yet spans > 1 wire frame (1 KiB window).
    fs::write(src.path().join("small.bin"), pseudo_random_bytes(4096)).unwrap();

    let out = run_wssp(
        &fake.url,
        &[
            "sandbox",
            "push",
            "sbx_tiny0",
            src.path().to_str().unwrap(),
            "--to",
            "~/dst",
            "--git",
            "none",
        ],
    );
    assert!(
        !out.status.success(),
        "small incomplete upload with premature exit 0 must fail"
    );
}

#[test]
fn pull_rejects_trailing_corrupt_bytes_and_extra_gzip_member_over_wire() {
    let mut corrupt = build_hostile_tar_gz("ok.txt", b'0', b"good\n", None);
    corrupt.extend_from_slice(b"corrupt-suffix");
    let mut second_member = build_hostile_tar_gz("a.txt", b'0', b"1\n", None);
    second_member.extend_from_slice(&build_hostile_tar_gz("b.txt", b'0', b"2\n", None));

    for (label, payload) in [
        ("corrupt-suffix", corrupt),
        ("second-member", second_member),
    ] {
        let bytes = Arc::new(payload);
        let fake = Fake::new(move |_| {
            let p = bytes.clone();
            Action::Accept(Box::new(move |peer| {
                peer.serve_raw_pull("sbx_trail", &p, 0);
            }))
        });
        let dest = tempfile::tempdir().unwrap();
        let out_dir = dest.path().join("out");
        let out = run_wssp(
            &fake.url,
            &[
                "sandbox",
                "pull",
                "sbx_trail",
                "~/art",
                out_dir.to_str().unwrap(),
            ],
        );
        assert!(
            !out.status.success(),
            "case `{label}` must reject trailing data"
        );
        assert!(
            !out_dir.exists(),
            "case `{label}` must not publish destination"
        );
    }
}
