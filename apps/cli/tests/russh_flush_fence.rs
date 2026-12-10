//! The vendored russh patch (`third_party/russh-*.patch`): the flush fence
//! `server::Handle::flush_fence` resolves only once every message queued
//! before it was written into the transport, also when a key exchange held
//! those messages back. `wssp ssh --stdio` waits on it before it ends the
//! session after a guest's exit (`src/commands/sandbox/ssh/server.rs`).
//!
//! A russh client and server talk in process over a duplex pipe. The
//! client's reads can be held: the client then starts a key exchange that
//! the server answers but that cannot finish, which keeps the server's
//! channel messages queued without producing a byte. Cutting the server's
//! end of the pipe (every later read and write fails; what it wrote stays
//! readable) is what the end of `wssp ssh` amounts to once the fence
//! resolved (the process exits): the client must still get every message
//! queued before the fence. The control cuts without a fence and proves the
//! test can see the loss.

#![cfg(feature = "ssh")]
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::server::{Auth, ChannelOpenHandle, Msg, Session};
use russh::{Channel, ChannelMsg, MethodKind, MethodSet};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// A liveness bound only: every wait here ends in milliseconds when healthy.
const LIVENESS: Duration = Duration::from_secs(30);
/// How long a held key exchange must keep a fence (and the messages before
/// it) back. Only a lower bound is asserted; it cannot cause a flake.
const HELD: Duration = Duration::from_millis(300);
/// "At once": a fence that must fail fails well within this (a hang, the
/// defect, never ends).
const PROMPT: Duration = Duration::from_secs(5);

struct Server {
    opened: mpsc::UnboundedSender<Channel<Msg>>,
    /// Told once the handler disconnected (on the client's data `bye`).
    disconnected: mpsc::UnboundedSender<()>,
}

impl russh::server::Handler for Server {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        let _ = self.opened.send(channel);
        Ok(())
    }

    async fn data(
        &mut self,
        _channel: russh::ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if data == b"bye" {
            session.disconnect(russh::Disconnect::ByApplication, "", "")?;
            let _ = self.disconnected.send(());
        }
        Ok(())
    }
}

struct Client;

impl russh::client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// A switch on one end of the pipe that wakes the read or write it holds
/// when flipped.
#[derive(Default)]
struct Switch {
    on: AtomicBool,
    waiting: Mutex<Option<Waker>>,
}

impl Switch {
    fn is_on(&self) -> bool {
        self.on.load(Ordering::SeqCst)
    }

    fn set(&self, on: bool) {
        self.on.store(on, Ordering::SeqCst);
        if let Some(waker) = self.waiting.lock().unwrap().take() {
            waker.wake();
        }
    }

    /// Pending (woken by the next flip) while on.
    fn holds(&self, cx: &Context<'_>) -> bool {
        if !self.is_on() {
            return false;
        }
        *self.waiting.lock().unwrap() = Some(cx.waker().clone());
        // A flip between the check and the store must not be lost.
        self.is_on()
    }
}

fn cut_off() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "cut")
}

/// One end of the pipe: its reads (`hold`), its writes and flushes
/// (`stall`) and its shutdown (`shut`, which also records that it was
/// reached) can be held, the whole end can be cut (every later read and
/// write fails), and its writes are counted.
struct End<S> {
    inner: S,
    hold: Arc<Switch>,
    stall: Arc<Switch>,
    shut: Arc<Switch>,
    shutting: Arc<AtomicBool>,
    cut: Arc<Switch>,
    written: Arc<AtomicUsize>,
}

impl<S: AsyncRead + Unpin> AsyncRead for End<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // Registered before the check, so a cut after it wakes this read.
        *self.cut.waiting.lock().unwrap() = Some(cx.waker().clone());
        if self.cut.is_on() {
            return Poll::Ready(Err(cut_off()));
        }
        if self.hold.holds(cx) {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for End<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.cut.is_on() {
            return Poll::Ready(Err(cut_off()));
        }
        if self.stall.holds(cx) {
            return Poll::Pending;
        }
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = poll {
            self.written.fetch_add(n, Ordering::SeqCst);
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.cut.is_on() {
            return Poll::Ready(Err(cut_off()));
        }
        if self.stall.holds(cx) {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.shutting.store(true, Ordering::SeqCst);
        if self.shut.holds(cx) {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct Pair {
    server: russh::server::Handle,
    /// The server's session, which ends once its end of the pipe is cut.
    session: JoinHandle<Result<(), russh::Error>>,
    /// Cuts the server's end of the pipe.
    server_cut: Arc<Switch>,
    /// Holds the server's writes and flushes.
    server_writes: Arc<Switch>,
    /// Holds the server's transport shutdown, and tells it was reached.
    server_shutdown: Arc<Switch>,
    server_shutting: Arc<AtomicBool>,
    /// Told once the server's handler disconnected.
    disconnected: mpsc::UnboundedReceiver<()>,
    /// Each channel as the client and as the server sees it.
    channels: Vec<(Channel<russh::client::Msg>, Channel<Msg>)>,
    client: russh::client::Handle<Client>,
    /// Holds the client's reads.
    client_reads: Arc<Switch>,
    /// Bytes the server has written into the pipe.
    server_written: Arc<AtomicUsize>,
}

async fn connect(channels: usize) -> Pair {
    connect_with(channels, russh::client::Config::default()).await
}

async fn connect_with(channels: usize, client: russh::client::Config) -> Pair {
    tokio::time::timeout(LIVENESS, setup(channels, client))
        .await
        .expect("setup finished in time")
}

async fn setup(channels: usize, client_config: russh::client::Config) -> Pair {
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]));
    let config = russh::server::Config {
        methods: MethodSet::from(&[MethodKind::None][..]),
        auth_rejection_time: Duration::ZERO,
        auth_rejection_time_initial: Some(Duration::ZERO),
        keys: vec![key],
        ..Default::default()
    };
    let (client_io, server_io) = tokio::io::duplex(1 << 20);
    let client_reads = Arc::new(Switch::default());
    let client_io = End {
        inner: client_io,
        hold: client_reads.clone(),
        stall: Arc::new(Switch::default()),
        shut: Arc::new(Switch::default()),
        shutting: Arc::new(AtomicBool::new(false)),
        cut: Arc::new(Switch::default()),
        written: Arc::new(AtomicUsize::new(0)),
    };
    let server_written = Arc::new(AtomicUsize::new(0));
    let server_cut = Arc::new(Switch::default());
    let server_writes = Arc::new(Switch::default());
    let server_shutdown = Arc::new(Switch::default());
    let server_shutting = Arc::new(AtomicBool::new(false));
    let server_io = End {
        inner: server_io,
        hold: Arc::new(Switch::default()),
        stall: server_writes.clone(),
        shut: server_shutdown.clone(),
        shutting: server_shutting.clone(),
        cut: server_cut.clone(),
        written: server_written.clone(),
    };
    let (opened, mut open) = mpsc::unbounded_channel();
    let (told, disconnected) = mpsc::unbounded_channel();
    let handler = Server {
        opened,
        disconnected: told,
    };
    let running = russh::server::run_stream(Arc::new(config), server_io, handler);
    let connecting = russh::client::connect_stream(Arc::new(client_config), client_io, Client);
    let (running, client) = tokio::join!(running, connecting);
    let running = running.expect("server handshake");
    let server = running.handle();
    let session = tokio::spawn(running);
    let mut client = client.expect("client handshake");
    let auth = client.authenticate_none("anyone").await.unwrap();
    assert!(auth.success(), "{auth:?}");
    let mut pairs = Vec::new();
    for _ in 0..channels {
        let channel = client.channel_open_session().await.unwrap();
        let server_channel = open.recv().await.unwrap();
        pairs.push((channel, server_channel));
    }
    Pair {
        server,
        session,
        server_cut,
        server_writes,
        server_shutdown,
        server_shutting,
        disconnected,
        channels: pairs,
        client,
        client_reads,
        server_written,
    }
}

impl Pair {
    /// Starts a key exchange that cannot finish: the client asks for it and
    /// the server answers (its own KEXINIT), but the client reads nothing
    /// more until [`Pair::release`]. From then on the server holds every
    /// channel message back.
    async fn hold_a_rekey(&self) {
        self.client_reads.set(true);
        let before = self.server_written.load(Ordering::SeqCst);
        self.client.rekey_soon().await.unwrap();
        tokio::time::timeout(LIVENESS, async {
            while self.server_written.load(Ordering::SeqCst) == before {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the server answered the key exchange");
    }

    /// Queues what sshd sends at a command's end, on every channel (exit
    /// status 10, 11, …). Each call returns once its message is queued.
    async fn queue_the_ends(&self) {
        for (n, (_, server_channel)) in self.channels.iter().enumerate() {
            server_channel.exit_status(10 + n as u32).await.unwrap();
            server_channel.eof().await.unwrap();
            server_channel.close().await.unwrap();
        }
    }

    fn release(&self) {
        self.client_reads.set(false);
    }

    /// Ends the server's session at once (no yield first): its end of the
    /// pipe fails from now on, what it wrote stays readable.
    async fn end_the_server(self) -> Vec<Channel<russh::client::Msg>> {
        self.server_cut.set(true);
        let ended = tokio::time::timeout(LIVENESS, self.session)
            .await
            .expect("the server's session ended once cut")
            .unwrap();
        assert!(ended.is_err(), "a cut session ends with an error");
        drop(self.server);
        self.channels
            .into_iter()
            .map(|(channel, _)| channel)
            .collect()
    }
}

/// What a client channel got until it ended: exit status, eof, close.
async fn ends(channel: &mut Channel<russh::client::Msg>) -> (Option<u32>, bool, bool) {
    let (mut status, mut eof, mut close) = (None, false, false);
    tokio::time::timeout(LIVENESS, async {
        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                ChannelMsg::Eof => eof = true,
                ChannelMsg::Close => close = true,
                _ => {}
            }
        }
    })
    .await
    .expect("the channel ended in time");
    (status, eof, close)
}

/// The fence waits out the key exchange; once it resolved, everything
/// queued before it is in the pipe, so ending the server loses nothing, on
/// every channel.
#[tokio::test]
async fn a_fence_waits_out_a_rekey_and_then_everything_before_it_has_left() {
    let pair = connect(2).await;
    pair.hold_a_rekey().await;
    pair.queue_the_ends().await;
    let server = pair.server.clone();
    let mut fence = tokio::spawn(async move { server.flush_fence().await });
    assert!(
        tokio::time::timeout(HELD, &mut fence).await.is_err(),
        "the fence resolved during the key exchange"
    );
    pair.release();
    tokio::time::timeout(LIVENESS, &mut fence)
        .await
        .expect("the fence resolved after the key exchange")
        .unwrap()
        .expect("the fence was acknowledged");
    for (n, mut channel) in pair.end_the_server().await.into_iter().enumerate() {
        assert_eq!(
            ends(&mut channel).await,
            (Some(10 + n as u32), true, true),
            "channel {n}"
        );
    }
}

/// The control: the same, ended without a fence, loses the exit statuses,
/// so the test above sees a loss when there is one.
#[tokio::test]
async fn without_a_fence_a_session_ended_during_a_rekey_loses_what_was_queued() {
    let pair = connect(2).await;
    pair.hold_a_rekey().await;
    pair.queue_the_ends().await;
    pair.release();
    for mut channel in pair.end_the_server().await {
        assert_eq!(ends(&mut channel).await.0, None);
    }
}

/// A key exchange that never finishes keeps the fence pending (the caller's
/// timeout bounds it), and a session that ends acknowledges nothing: the
/// pending fence and any later one fail.
#[tokio::test]
async fn a_fence_never_resolves_for_a_stalled_rekey_and_fails_when_the_session_ends() {
    let pair = connect(1).await;
    pair.hold_a_rekey().await;
    pair.queue_the_ends().await;
    let server = pair.server.clone();
    let mut fence = tokio::spawn(async move { server.flush_fence().await });
    assert!(tokio::time::timeout(HELD, &mut fence).await.is_err());
    let server = pair.server.clone();
    pair.server_cut.set(true);
    let _ = tokio::time::timeout(LIVENESS, pair.session)
        .await
        .expect("the server's session ended once cut");
    let failed = tokio::time::timeout(LIVENESS, fence)
        .await
        .expect("the fence ended with the session")
        .unwrap();
    assert!(
        failed.is_err(),
        "a fence was acknowledged by an ended session"
    );
    let later = tokio::time::timeout(LIVENESS, server.flush_fence())
        .await
        .expect("a fence on an ended session fails at once");
    assert!(later.is_err());
}

/// Without a key exchange in the way the fence resolves at once.
#[tokio::test]
async fn a_fence_on_an_idle_session_resolves_at_once() {
    let pair = connect(1).await;
    pair.queue_the_ends().await;
    tokio::time::timeout(LIVENESS, pair.server.flush_fence())
        .await
        .expect("the fence resolved")
        .expect("the fence was acknowledged");
    for mut channel in pair.end_the_server().await {
        assert_eq!(ends(&mut channel).await, (Some(10), true, true));
    }
}

/// A fence queued after a disconnect fails at once: nothing after the
/// disconnect is sent, and the session waiting for the client to hang up
/// (it reads nothing here) holds no fence.
#[tokio::test]
async fn a_fence_after_a_disconnect_fails_at_once() {
    let pair = connect(1).await;
    pair.client_reads.set(true);
    pair.server
        .disconnect(
            russh::Disconnect::ByApplication,
            String::new(),
            String::new(),
        )
        .await
        .unwrap();
    let fence = tokio::time::timeout(PROMPT, pair.server.flush_fence())
        .await
        .expect("the fence failed at once");
    assert!(
        fence.is_err(),
        "a fence after a disconnect was acknowledged"
    );
    let later = tokio::time::timeout(PROMPT, pair.server.flush_fence())
        .await
        .expect("a later fence failed at once");
    assert!(later.is_err());
}

/// The fence resolves only once the transport took the bytes, not when it
/// is dispatched: the ends and the fence are queued without a yield, so the
/// server dispatches them in one batch, and its writes are held. The fence
/// stays pending until they go on; then everything before it is in the
/// pipe.
#[tokio::test]
async fn a_fence_waits_until_the_transport_took_the_bytes() {
    let pair = connect(1).await;
    pair.server_writes.set(true);
    pair.queue_the_ends().await;
    {
        let fence = pair.server.flush_fence();
        tokio::pin!(fence);
        assert!(
            tokio::time::timeout(HELD, &mut fence).await.is_err(),
            "the fence resolved before the transport took the bytes"
        );
        pair.server_writes.set(false);
        tokio::time::timeout(LIVENESS, &mut fence)
            .await
            .expect("the fence resolved once the writes went on")
            .expect("the fence was acknowledged");
    }
    for mut channel in pair.end_the_server().await {
        assert_eq!(ends(&mut channel).await, (Some(10), true, true));
    }
}

/// A disconnect the stuck transport cannot take yet still fails a fence
/// queued after it at once, and every later one: the session's disconnect,
/// not the transport, decides.
#[tokio::test]
async fn a_fence_fails_at_once_after_a_disconnect_the_transport_cannot_take() {
    let pair = connect(1).await;
    pair.server_writes.set(true);
    pair.server
        .disconnect(
            russh::Disconnect::ByApplication,
            String::new(),
            String::new(),
        )
        .await
        .unwrap();
    for _ in 0..2 {
        let fence = tokio::time::timeout(PROMPT, pair.server.flush_fence())
            .await
            .expect("the fence failed at once");
        assert!(
            fence.is_err(),
            "a fence after a disconnect was acknowledged"
        );
    }
}

/// The same for a disconnect the handler makes (on the client's `bye`).
#[tokio::test]
async fn a_fence_fails_at_once_after_a_handlers_disconnect_the_transport_cannot_take() {
    let mut pair = connect(1).await;
    pair.server_writes.set(true);
    pair.channels[0].0.data(&b"bye"[..]).await.unwrap();
    tokio::time::timeout(LIVENESS, pair.disconnected.recv())
        .await
        .expect("the handler disconnected")
        .unwrap();
    let fence = tokio::time::timeout(PROMPT, pair.server.flush_fence())
        .await
        .expect("the fence failed at once");
    assert!(
        fence.is_err(),
        "a fence after a disconnect was acknowledged"
    );
}

/// On a multi-threaded runtime a fence races the disconnect (and its queue
/// closing) from another thread: every fence ends, acknowledged or failed,
/// never hangs; the client reads nothing, so the session waits for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fences_racing_a_disconnect_always_end() {
    for _ in 0..20 {
        let pair = connect(1).await;
        pair.client_reads.set(true);
        let server = pair.server.clone();
        let fence = tokio::spawn(async move { server.flush_fence().await });
        let server = pair.server.clone();
        let disconnect = tokio::spawn(async move {
            server
                .disconnect(
                    russh::Disconnect::ByApplication,
                    String::new(),
                    String::new(),
                )
                .await
        });
        tokio::time::timeout(PROMPT, fence)
            .await
            .expect("the fence ended")
            .unwrap()
            .ok();
        tokio::time::timeout(PROMPT, disconnect)
            .await
            .expect("the disconnect was queued")
            .unwrap()
            .unwrap();
        let later = tokio::time::timeout(PROMPT, pair.server.flush_fence())
            .await
            .expect("a later fence ended at once");
        assert!(later.is_err());
    }
}

/// The peer disconnects (input kept open, the server's transport shutdown
/// held): the session stops dispatching, so a fence still queued (behind
/// channel data the client's window cannot take) and every later one fail
/// at once. Before that, data held back by the window keeps the fence
/// pending.
async fn a_peer_disconnect_fails_outstanding_and_later_fences() {
    let client = russh::client::Config {
        window_size: 64 * 1024,
        ..Default::default()
    };
    let pair = connect_with(1, client).await;
    pair.client_reads.set(true);
    pair.server_shutdown.set(true);
    let id = pair.channels[0].1.id();
    pair.server
        .data(id, vec![b'x'; 128 * 1024])
        .await
        .expect("the data was queued");
    let server = pair.server.clone();
    let mut fence = tokio::spawn(async move { server.flush_fence().await });
    assert!(
        tokio::time::timeout(HELD, &mut fence).await.is_err(),
        "the fence resolved while data was held back by the window"
    );
    pair.client
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await
        .unwrap();
    tokio::time::timeout(LIVENESS, async {
        while !pair.server_shutting.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the server left its dispatch loop");
    let outstanding = tokio::time::timeout(PROMPT, fence)
        .await
        .expect("the outstanding fence failed at once")
        .unwrap();
    assert!(
        outstanding.is_err(),
        "a fence was acknowledged after the end"
    );
    let later = tokio::time::timeout(PROMPT, pair.server.flush_fence())
        .await
        .expect("a later fence failed at once");
    assert!(later.is_err());
}

#[tokio::test]
async fn a_peer_disconnect_fails_outstanding_and_later_fences_on_one_thread() {
    a_peer_disconnect_fails_outstanding_and_later_fences().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_disconnect_fails_outstanding_and_later_fences_on_two_threads() {
    a_peer_disconnect_fails_outstanding_and_later_fences().await;
}
