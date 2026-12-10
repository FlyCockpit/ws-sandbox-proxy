//! Streaming `wssp.connect.v1` exec-channel transport for `wssp sandbox push`
//! and `wssp sandbox pull`.
//!
//! Uses `crate::connect_client::Connection` directly (no external `ssh` binary
//! required, works on Linux, macOS and Windows, and with `--no-default-features`).
//! Flow control respects the wire's per-channel frame window and byte budget in
//! both directions so neither side buffers unbounded data in memory.

use std::io::{self, IsTerminal, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use super::archive::format_bytes;
use crate::connect_client::Connection;
use crate::connect_client::mux::{Event, Outcome};
use crate::connect_client::wire::{Kind, OutputStream};
use crate::exit::{CodedError, ExitCode};

/// Maximum stdout/stderr control text retained per streaming command.
const CONTROL_OUTPUT_CAP: usize = 64 * 1024;
/// Maximum stdin frames pushed per event-loop turn (after queueing acks).
const STDIN_FRAMES_PER_TURN: usize = 16;
/// How long an aborted pull waits for the guest channel exit before finishing.
const ABORT_WAIT: Duration = Duration::from_secs(2);
/// Progress redraw interval on interactive stderr.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(200);

/// Throttled stderr progress indicator (TTY-only, silent under `--json` or `-q`).
pub struct Progress {
    label: &'static str,
    enabled: bool,
    started: Instant,
    last_draw: Instant,
    drawn: bool,
}

impl Progress {
    pub fn new(label: &'static str, quiet: bool, json: bool) -> Self {
        let enabled = !quiet && !json && io::stderr().is_terminal();
        let now = Instant::now();
        Self {
            label,
            enabled,
            started: now,
            last_draw: now - PROGRESS_INTERVAL,
            drawn: false,
        }
    }

    pub fn update(&mut self, wire_bytes: u64) {
        if !self.enabled {
            return;
        }
        let now = Instant::now();
        if now.duration_since(self.last_draw) < PROGRESS_INTERVAL {
            return;
        }
        self.last_draw = now;
        let secs = now.duration_since(self.started).as_secs_f64().max(0.001);
        let rate = (wire_bytes as f64 / secs) as u64;
        let mut err = io::stderr().lock();
        let _ = write!(
            err,
            "\r\x1b[2K{}: {} ({}/s)",
            self.label,
            format_bytes(wire_bytes),
            format_bytes(rate)
        );
        let _ = err.flush();
        self.drawn = true;
    }

    pub fn clear(&mut self) {
        if self.drawn {
            let mut err = io::stderr().lock();
            let _ = write!(err, "\r\x1b[2K");
            let _ = err.flush();
            self.drawn = false;
        }
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        self.clear();
    }
}

/// Write adapter that batches bytes into wire-frame-sized chunks (`data_max`)
/// and hands them over a bounded channel to the connection thread.
pub struct ChannelWriter {
    tx: mpsc::SyncSender<Vec<u8>>,
    buf: Vec<u8>,
    chunk_size: usize,
    written: u64,
}

impl ChannelWriter {
    fn new(tx: mpsc::SyncSender<Vec<u8>>, chunk_size: usize) -> Self {
        let chunk_size = chunk_size.max(1);
        Self {
            tx,
            buf: Vec::with_capacity(chunk_size),
            chunk_size,
            written: 0,
        }
    }

    pub fn bytes_written(&self) -> u64 {
        self.written
    }

    fn flush_buf(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = std::mem::replace(&mut self.buf, Vec::with_capacity(self.chunk_size));
        // Use ConnectionReset rather than BrokenPipe so `main.rs`'s global
        // stdout-BrokenPipe suppression can never turn an incomplete upload
        // into exit 0.
        self.tx.send(chunk).map_err(|_| {
            io::Error::new(
                io::ErrorKind::ConnectionReset,
                "remote upload channel closed before transfer completed",
            )
        })
    }
}

impl Write for ChannelWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut rest = data;
        while !rest.is_empty() {
            let room = self.chunk_size - self.buf.len();
            let take = rest.len().min(room);
            self.buf.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
            if self.buf.len() >= self.chunk_size {
                self.flush_buf()?;
            }
        }
        self.written = self.written.saturating_add(data.len() as u64);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_buf()
    }
}

impl Drop for ChannelWriter {
    fn drop(&mut self) {
        let _ = self.flush_buf();
    }
}

pub struct PushStreamResult<T> {
    pub produced: T,
    pub outcome: Outcome,
    pub stdout: String,
    pub stderr: String,
}

/// Stream bytes generated by `producer` into a guest exec channel's stdin,
/// returning the guest's exit outcome and bounded control stdout/stderr.
pub fn run_push_stream<T, F>(
    mut connection: Connection,
    argv: Vec<String>,
    progress: &mut Progress,
    producer: F,
) -> Result<PushStreamResult<T>>
where
    T: Send + 'static,
    F: FnOnce(ChannelWriter) -> Result<T> + Send + 'static,
{
    let interrupted = install_interrupt_flag();
    let data_max = connection.data_max(Kind::Exec);
    let channel = connection.open(Kind::Exec, Some(argv), None, None, None, None)?;

    let (chunk_tx, chunk_rx) = mpsc::sync_channel::<Vec<u8>>(8);
    let (done_tx, done_rx) = mpsc::sync_channel::<Result<T>>(1);
    let writer = ChannelWriter::new(chunk_tx, data_max);
    let handle = std::thread::Builder::new()
        .name("wssp-push-encode".into())
        .spawn(move || {
            let res = producer(writer);
            let _ = done_tx.send(res);
        })
        .context("starting archive encoder thread")?;

    let mut ready = false;
    let mut stdin_done = false;
    let mut pending_chunk: Option<Vec<u8>> = None;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut wire_bytes: u64 = 0;
    let mut exit_outcome: Option<Outcome> = None;
    let mut producer_error: Option<anyhow::Error> = None;
    let mut producer_value: Option<T> = None;

    let loop_result: Result<()> = (|| {
        let mut chunk_rx = Some(chunk_rx);
        while exit_outcome.is_none() {
            if interrupted.load(Ordering::Relaxed) {
                let _ = connection.abort_channel(channel);
                let _ = connection.flush();
                return Err(
                    anyhow::anyhow!("interrupted").context(CodedError::new(ExitCode::Interrupted))
                );
            }

            let mut active = false;
            let mut need_flush = false;

            let events = connection.poll()?;
            if !events.is_empty() {
                active = true;
            }
            for event in events {
                match event {
                    Event::Ready { channel: ch, .. } if ch == channel => {
                        ready = true;
                    }
                    Event::Output {
                        channel: ch,
                        stream,
                        seq,
                        body,
                    } if ch == channel => {
                        let target = match stream {
                            OutputStream::Stdout => &mut stdout,
                            OutputStream::Stderr => &mut stderr,
                        };
                        append_bounded(target, &body, CONTROL_OUTPUT_CAP);
                        let released = connection.delivered(channel, stream, seq);
                        need_flush = true;
                        for rel in released {
                            if let Event::Exit {
                                channel: ech,
                                outcome,
                            } = rel
                                && ech == channel
                            {
                                exit_outcome = Some(outcome);
                            }
                        }
                    }
                    Event::Exit {
                        channel: ch,
                        outcome,
                    } if ch == channel => {
                        exit_outcome = Some(outcome);
                    }
                    Event::Ready { .. }
                    | Event::Output { .. }
                    | Event::Eof { .. }
                    | Event::Exit { .. }
                    | Event::Notice { .. } => {}
                }
            }

            if exit_outcome.is_some() {
                if need_flush {
                    let _ = connection.flush();
                }
                break;
            }

            // Check if the producer already finished with an error.
            if producer_value.is_none()
                && producer_error.is_none()
                && let Ok(res) = done_rx.try_recv()
            {
                match res {
                    Ok(v) => producer_value = Some(v),
                    Err(err) => {
                        producer_error = Some(err);
                        let _ = connection.abort_channel(channel);
                        let _ = connection.flush();
                        break;
                    }
                }
            }

            if ready && !stdin_done {
                if need_flush {
                    connection.queue_acks()?;
                    need_flush = false;
                }
                let mut sent_this_turn = 0;
                while sent_this_turn < STDIN_FRAMES_PER_TURN && connection.stdin_credit(channel) {
                    let next = if let Some(chunk) = pending_chunk.take() {
                        Some(chunk)
                    } else if let Some(rx) = chunk_rx.as_ref() {
                        match rx.try_recv() {
                            Ok(chunk) => Some(chunk),
                            Err(mpsc::TryRecvError::Empty) => None,
                            Err(mpsc::TryRecvError::Disconnected) => {
                                chunk_rx = None;
                                connection.stdin_eof(channel)?;
                                stdin_done = true;
                                need_flush = true;
                                active = true;
                                None
                            }
                        }
                    } else {
                        None
                    };
                    let Some(chunk) = next else {
                        break;
                    };
                    if chunk.is_empty() {
                        continue;
                    }
                    if chunk.len() > data_max {
                        let (head, tail) = chunk.split_at(data_max);
                        pending_chunk = Some(tail.to_vec());
                        connection.send_stdin(channel, head)?;
                        wire_bytes = wire_bytes.saturating_add(head.len() as u64);
                    } else {
                        connection.send_stdin(channel, &chunk)?;
                        wire_bytes = wire_bytes.saturating_add(chunk.len() as u64);
                    }
                    sent_this_turn += 1;
                    need_flush = true;
                    active = true;
                }
                if sent_this_turn > 0 {
                    progress.update(wire_bytes);
                }
            }

            if need_flush {
                connection.flush()?;
            }
            connection.set_busy(active)?;
        }
        // Drop receiver before joining encoder so any blocked write unblocks immediately.
        drop(chunk_rx);
        Ok(())
    })();

    progress.clear();
    connection.finish();

    let _ = handle.join();
    if producer_value.is_none()
        && producer_error.is_none()
        && let Ok(res) = done_rx.try_recv()
    {
        match res {
            Ok(v) => producer_value = Some(v),
            Err(err) => producer_error = Some(err),
        }
    }

    loop_result?;
    if let Some(err) = producer_error {
        // Prefer reporting a non-zero remote exit (preserving exit 9 limits)
        // over a downstream channel-closed error.
        if let Some(outcome) = exit_outcome
            && outcome != Outcome::Code(0)
        {
            return Err(remote_push_error(outcome, &stderr));
        }
        return Err(err.context(CodedError::new(ExitCode::Failure)));
    }
    let outcome = exit_outcome
        .ok_or_else(|| anyhow::anyhow!("remote push channel ended without an exit status"))?;
    if outcome == Outcome::Code(0) && !stdin_done {
        return Err(
            anyhow::anyhow!("remote push exited 0 before receiving the complete upload")
                .context(CodedError::new(ExitCode::Failure)),
        );
    }
    let produced = producer_value.ok_or_else(|| {
        if outcome != Outcome::Code(0) {
            remote_push_error(outcome.clone(), &stderr)
        } else {
            anyhow::anyhow!("archive encoder stopped without a result")
                .context(CodedError::new(ExitCode::Failure))
        }
    })?;

    Ok(PushStreamResult {
        produced,
        outcome,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    })
}

// --------------------------------------------------------- pull stream ----

struct PullChunk {
    seq: u64,
    body: Vec<u8>,
}

enum PullEvent<T> {
    Delivered(u64),
    Done(Result<T>),
}

/// Read adapter fed from the guest exec channel's stdout stream. Acknowledges
/// each frame once consumed so the server's credit window bounds memory use.
pub struct ChannelReader<T> {
    rx: mpsc::Receiver<PullChunk>,
    ack_tx: mpsc::Sender<PullEvent<T>>,
    current: Option<(u64, Vec<u8>, usize)>,
}

impl<T> Read for ChannelReader<T> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some((seq, ref body, ref mut pos)) = self.current {
                let avail = body.len() - *pos;
                let take = avail.min(out.len());
                out[..take].copy_from_slice(&body[*pos..*pos + take]);
                *pos += take;
                if *pos >= body.len() {
                    let _ = self.ack_tx.send(PullEvent::Delivered(seq));
                    self.current = None;
                }
                return Ok(take);
            }
            match self.rx.recv() {
                Ok(chunk) => {
                    if chunk.body.is_empty() {
                        let _ = self.ack_tx.send(PullEvent::Delivered(chunk.seq));
                        continue;
                    }
                    self.current = Some((chunk.seq, chunk.body, 0));
                }
                Err(_) => return Ok(0),
            }
        }
    }
}

impl<T> Drop for ChannelReader<T> {
    fn drop(&mut self) {
        // Acknowledge any frame already popped or queued when the consumer
        // stops reading (for example, after verifying a gzip trailer ahead of
        // BSD tar's trailing NUL block padding) so the mux never withholds
        // `Event::Exit` waiting on a dropped unread frame.
        if let Some((seq, _, _)) = self.current.take() {
            let _ = self.ack_tx.send(PullEvent::Delivered(seq));
        }
        while let Ok(chunk) = self.rx.try_recv() {
            let _ = self.ack_tx.send(PullEvent::Delivered(chunk.seq));
        }
    }
}

pub struct PullStreamResult<T> {
    pub consumed: T,
}

/// Stream a guest exec channel's stdout into `consumer` with end-to-end
/// backpressure and clean abort on local extraction failure.
pub fn run_pull_stream<T, F>(
    mut connection: Connection,
    argv: Vec<String>,
    progress: &mut Progress,
    consumer: F,
) -> Result<PullStreamResult<T>>
where
    T: Send + 'static,
    F: FnOnce(ChannelReader<T>) -> Result<T> + Send + 'static,
{
    let interrupted = install_interrupt_flag();
    let channel = connection.open(Kind::Exec, Some(argv), None, None, None, None)?;

    let (chunk_tx, chunk_rx) = mpsc::channel::<PullChunk>();
    let (ack_tx, ack_rx) = mpsc::channel::<PullEvent<T>>();
    let reader = ChannelReader {
        rx: chunk_rx,
        ack_tx: ack_tx.clone(),
        current: None,
    };
    let handle = std::thread::Builder::new()
        .name("wssp-pull-extract".into())
        .spawn(move || {
            let res = consumer(reader);
            let _ = ack_tx.send(PullEvent::Done(res));
        })
        .context("starting archive extractor thread")?;

    let mut chunk_tx = Some(chunk_tx);
    let mut stderr = Vec::new();
    let mut wire_bytes: u64 = 0;
    let mut exit_outcome: Option<Outcome> = None;
    let mut consumer_done: Option<Result<T>> = None;
    let mut abort_deadline: Option<Instant> = None;
    // The guest's stdout ended and the extractor saw all of it.
    let mut stdout_ended = false;
    // This client closed the channel (its extractor failed): the exit that
    // follows is the answer to that close, not the guest's result.
    let mut local_abort = false;

    let loop_result: Result<()> = (|| {
        while exit_outcome.is_none() {
            if interrupted.load(Ordering::Relaxed) {
                let _ = connection.abort_channel(channel);
                let _ = connection.flush();
                return Err(
                    anyhow::anyhow!("interrupted").context(CodedError::new(ExitCode::Interrupted))
                );
            }
            if abort_deadline.is_some_and(|d| Instant::now() >= d) {
                break;
            }

            let mut active = false;
            let mut need_flush = false;

            // Drain consumer acknowledgements and completion first.
            while let Ok(evt) = ack_rx.try_recv() {
                active = true;
                match evt {
                    PullEvent::Delivered(seq) => {
                        let released = connection.delivered(channel, OutputStream::Stdout, seq);
                        need_flush = true;
                        for rel in released {
                            match rel {
                                Event::Eof {
                                    channel: ch,
                                    stream: OutputStream::Stdout,
                                } if ch == channel => {
                                    stdout_ended = true;
                                    chunk_tx = None;
                                }
                                Event::Exit {
                                    channel: ch,
                                    outcome,
                                } if ch == channel => {
                                    exit_outcome = Some(outcome);
                                }
                                _ => {}
                            }
                        }
                    }
                    PullEvent::Done(res) => {
                        let failed = res.is_err();
                        consumer_done = Some(res);
                        chunk_tx = None;
                        if failed && exit_outcome.is_none() && stdout_ended && wire_bytes == 0 {
                            // Nothing is left to stop: the guest closed its
                            // stdout (a missing path sends no archive at
                            // all) and its exit is coming, with the stderr
                            // that says why. Wait for it (bounded) instead
                            // of closing the channel, which would discard
                            // that stderr.
                            abort_deadline = Some(Instant::now() + ABORT_WAIT);
                        } else if failed && exit_outcome.is_none() {
                            local_abort = true;
                            let released = connection.abort_channel(channel)?;
                            need_flush = true;
                            abort_deadline = Some(Instant::now() + ABORT_WAIT);
                            for rel in released {
                                if let Event::Exit {
                                    channel: ch,
                                    outcome,
                                } = rel
                                    && ch == channel
                                {
                                    exit_outcome = Some(outcome);
                                }
                            }
                        }
                    }
                }
            }

            if need_flush {
                connection.flush()?;
                need_flush = false;
            }
            if exit_outcome.is_some() {
                break;
            }

            let events = connection.poll()?;
            if !events.is_empty() {
                active = true;
            }
            for event in events {
                match event {
                    Event::Ready { channel: ch, .. } if ch == channel => {
                        connection.stdin_eof(channel)?;
                        need_flush = true;
                    }
                    Event::Output {
                        channel: ch,
                        stream: OutputStream::Stdout,
                        seq,
                        body,
                    } if ch == channel => {
                        wire_bytes = wire_bytes.saturating_add(body.len() as u64);
                        progress.update(wire_bytes);
                        let forwarded = chunk_tx
                            .as_ref()
                            .is_some_and(|tx| tx.send(PullChunk { seq, body }).is_ok());
                        if !forwarded {
                            let released = connection.delivered(channel, OutputStream::Stdout, seq);
                            need_flush = true;
                            for rel in released {
                                if let Event::Exit {
                                    channel: ech,
                                    outcome,
                                } = rel
                                    && ech == channel
                                {
                                    exit_outcome = Some(outcome);
                                }
                            }
                        }
                    }
                    Event::Output {
                        channel: ch,
                        stream: OutputStream::Stderr,
                        seq,
                        body,
                    } if ch == channel => {
                        append_bounded(&mut stderr, &body, CONTROL_OUTPUT_CAP);
                        let released = connection.delivered(channel, OutputStream::Stderr, seq);
                        need_flush = true;
                        for rel in released {
                            if let Event::Exit {
                                channel: ech,
                                outcome,
                            } = rel
                                && ech == channel
                            {
                                exit_outcome = Some(outcome);
                            }
                        }
                    }
                    Event::Eof {
                        channel: ch,
                        stream: OutputStream::Stdout,
                    } if ch == channel => {
                        stdout_ended = true;
                        chunk_tx = None;
                    }
                    Event::Exit {
                        channel: ch,
                        outcome,
                    } if ch == channel => {
                        exit_outcome = Some(outcome);
                    }
                    Event::Ready { .. }
                    | Event::Output { .. }
                    | Event::Eof { .. }
                    | Event::Exit { .. }
                    | Event::Notice { .. } => {}
                }
            }

            if need_flush {
                connection.flush()?;
            }
            connection.set_busy(active)?;
        }
        Ok(())
    })();

    // Signal EOF to the consumer thread before joining.
    drop(chunk_tx);
    progress.clear();
    connection.finish();

    let _ = handle.join();
    while consumer_done.is_none() {
        match ack_rx.try_recv() {
            Ok(PullEvent::Done(res)) => consumer_done = Some(res),
            Ok(PullEvent::Delivered(_)) => {}
            Err(_) => break,
        }
    }

    loop_result?;

    let stderr_str = String::from_utf8_lossy(&stderr).into_owned();

    // If the guest failed BEFORE sending any archive bytes (e.g. path not
    // found), report the guest's error rather than an empty-archive EOF error.
    if let Some(ref outcome) = exit_outcome
        && *outcome != Outcome::Code(0)
        && wire_bytes == 0
        && !local_abort
    {
        return Err(remote_pull_error(outcome.clone(), &stderr_str));
    }

    // Otherwise, surface any local extraction refusal (hostile tar, size cap,
    // corrupt gzip) first so security refusals are never masked.
    let consumed = match consumer_done {
        Some(Ok(val)) => val,
        Some(Err(err)) => return Err(err),
        None => anyhow::bail!("archive extractor stopped without a result"),
    };

    let outcome = exit_outcome
        .ok_or_else(|| anyhow::anyhow!("remote pull channel ended without an exit status"))?;
    if outcome != Outcome::Code(0) {
        return Err(remote_pull_error(outcome, &stderr_str));
    }

    Ok(PullStreamResult { consumed })
}

fn append_bounded(dst: &mut Vec<u8>, src: &[u8], cap: usize) {
    let room = cap.saturating_sub(dst.len());
    if room > 0 {
        dst.extend_from_slice(&src[..src.len().min(room)]);
    }
}

fn install_interrupt_flag() -> Arc<AtomicBool> {
    let flag = Arc::new(AtomicBool::new(false));
    #[cfg(unix)]
    {
        let _ = signal_hook::flag::register(signal_hook::consts::SIGINT, flag.clone());
    }
    // Note: workspace forbids `unsafe_code` and intentionally carries no
    // Windows console-handler crate; non-Unix matches `exec.rs`/`shell/mod.rs`
    // and relies on OS process termination (which tears down the socket and
    // triggers guest cleanup).
    flag
}

pub fn remote_push_error(outcome: Outcome, stderr: &[u8]) -> anyhow::Error {
    if outcome == Outcome::Code(9) {
        let detail = crate::output::remote_message(String::from_utf8_lossy(stderr).trim());
        let msg = if detail.is_empty() {
            "pushed archive exceeded guest size or entry limit".to_owned()
        } else {
            detail
        };
        return anyhow::Error::msg(msg).context(CodedError::new(ExitCode::LimitReached));
    }
    remote_channel_error("push", outcome, stderr)
}

pub fn remote_channel_error(verb: &str, outcome: Outcome, stderr: &[u8]) -> anyhow::Error {
    let detail = crate::output::remote_message(String::from_utf8_lossy(stderr).trim());
    match outcome {
        Outcome::Code(code) => {
            if detail.is_empty() {
                anyhow::anyhow!("remote {verb} failed with exit code {code}")
            } else {
                anyhow::anyhow!("remote {verb} failed (exit {code}): {detail}")
            }
        }
        Outcome::Signal(sig) => {
            anyhow::anyhow!("remote {verb} was killed by signal {sig}")
        }
        Outcome::Closed { intent, error } => {
            anyhow::Error::new(crate::connect_client::SessionEnded {
                intent: Some(intent),
                error,
                detail: None,
            })
            .context(CodedError::new(ExitCode::ExecFailure))
        }
        Outcome::Failed { error } => {
            let code = match error.code.as_str() {
                "rate_limited" | "host_capacity" | "disconnected" => ExitCode::Retryable,
                _ => ExitCode::ExecFailure,
            };
            anyhow::anyhow!(
                "sandbox refused {verb} channel (`{}`: {})",
                crate::output::remote_message(&error.code),
                crate::output::remote_message(&error.message)
            )
            .context(CodedError::new(code))
        }
        Outcome::Unknown => anyhow::anyhow!("remote {verb} ended without an exit status")
            .context(CodedError::new(ExitCode::ExecFailure)),
    }
}

fn remote_pull_error(outcome: Outcome, stderr: &str) -> anyhow::Error {
    let detail = crate::output::remote_message(stderr.trim());
    if outcome == Outcome::Code(3) {
        let msg = if detail.is_empty() {
            "guest path not found".to_owned()
        } else {
            detail
        };
        return anyhow::Error::msg(msg).context(CodedError::new(ExitCode::NotFound));
    }
    remote_channel_error("pull", outcome, stderr.as_bytes())
}
