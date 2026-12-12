//! Pipe producers never wait for a network consumer. One aggregate byte cursor
//! covers both streams; the oldest unacknowledged bytes are evicted first.
use crate::CommandStream;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
const OUTPUT_CAPACITY: usize = 1024 * 1024;
pub const OUTPUT_CHUNK: usize = 8192;
#[derive(Debug, Default)]
struct Bytes {
    lane: Lane,
    total: u64,
    closed: bool,
}

/// Retained bytes plus their stream as run lengths. Adjacent runs always name
/// different streams: pushes merge at the back, pops and eviction only remove
/// from the front.
#[derive(Debug, Default)]
struct Lane {
    bytes: VecDeque<u8>,
    runs: VecDeque<(CommandStream, usize)>,
}

impl Lane {
    fn len(&self) -> usize {
        self.bytes.len()
    }
    fn push(&mut self, stream: CommandStream, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.bytes.extend(bytes.iter().copied());
        match self.runs.back_mut() {
            Some((last, len)) if *last == stream => *len += bytes.len(),
            _ => self.runs.push_back((stream, bytes.len())),
        }
    }
    /// Drop the `count` oldest bytes.
    fn evict(&mut self, count: usize) {
        let count = count.min(self.bytes.len());
        self.bytes.drain(..count);
        let mut left = count;
        while left > 0 {
            let Some(front) = self.runs.front_mut() else {
                break;
            };
            if front.1 > left {
                front.1 -= left;
                break;
            }
            left -= front.1;
            self.runs.pop_front();
        }
    }
    fn read(&self, mut skip: usize, max: usize) -> Option<(CommandStream, Vec<u8>)> {
        let start = skip;
        for &(stream, len) in &self.runs {
            if skip < len {
                let bytes = self.bytes.iter().skip(start).take((len - skip).min(max));
                return Some((stream, bytes.copied().collect()));
            }
            skip -= len;
        }
        None
    }
}
#[derive(Debug, Clone, Default)]
pub struct CommandOutput(Arc<Mutex<Bytes>>, Arc<Mutex<StartSlot>>);

/// One immutable start binding per command attempt (4a). The first valid
/// record binds; an identical repeat is idempotent; a conflicting record is
/// refused and can never replace the identity.
#[derive(Debug, Default)]
struct StartSlot {
    birth: Option<crate::CommandBirth>,
    published: bool,
    sink: Option<StartSink>,
}

/// Where a bound start is journaled (decision 2). Called at most once per
/// output window, on the command's own wait loop, never under a runtime lock.
#[derive(Clone)]
struct StartSink(Arc<dyn Fn(&crate::CommandStart) + Send + Sync>);
impl std::fmt::Debug for StartSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StartSink")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartBinding {
    Bound,
    Duplicate,
    Conflict,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputChunk {
    pub stream: CommandStream,
    pub offset: u64,
    pub bytes: Vec<u8>,
}
impl CommandOutput {
    /// This window journals its bound start through `sink` (decision 2).
    #[must_use]
    pub fn with_start_sink(
        self,
        sink: impl Fn(&crate::CommandStart) + Send + Sync + 'static,
    ) -> Self {
        self.1.lock().unwrap_or_else(|e| e.into_inner()).sink = Some(StartSink(Arc::new(sink)));
        self
    }
    /// Hand the start that [`Self::bind_start`] just bound to the sink, once.
    /// A start whose birth is not the bound one is ignored.
    pub fn record_start(&self, start: &crate::CommandStart) {
        let sink = {
            let mut slot = self.1.lock().unwrap_or_else(|e| e.into_inner());
            if slot.birth.as_ref() != Some(&start.birth) {
                return;
            }
            slot.sink.take()
        };
        if let Some(sink) = sink {
            (sink.0)(start);
        }
    }
    pub fn bind_start(&self, birth: &crate::CommandBirth) -> StartBinding {
        let mut slot = self.1.lock().unwrap_or_else(|e| e.into_inner());
        match &slot.birth {
            None => {
                slot.birth = Some(birth.clone());
                StartBinding::Bound
            }
            Some(existing) if existing == birth => StartBinding::Duplicate,
            Some(_) => StartBinding::Conflict,
        }
    }
    pub fn start(&self) -> Option<crate::CommandBirth> {
        self.1
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .birth
            .clone()
    }
    /// Best-effort publication: yields the bound identity at most once.
    pub fn take_unpublished_start(&self) -> Option<crate::CommandBirth> {
        let mut slot = self.1.lock().unwrap_or_else(|e| e.into_inner());
        if slot.published {
            return None;
        }
        let birth = slot.birth.clone()?;
        slot.published = true;
        Some(birth)
    }
    pub fn push(&self, stream: CommandStream, bytes: &[u8]) {
        // Bound lock hold time even for a runtime submitting one large slice.
        for part in bytes.chunks(OUTPUT_CHUNK) {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            if state.closed {
                return;
            }
            let excess = (state.lane.len() + part.len()).saturating_sub(OUTPUT_CAPACITY);
            state.lane.evict(excess);
            state.lane.push(stream, part);
            state.total += part.len() as u64;
        }
    }
    /// Freeze the observation boundary; late detached pipe readers still drain
    /// their OS pipes but cannot append bytes after the result watermark.
    pub fn close(&self) -> u64 {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.closed = true;
        state.total
    }
    pub fn total(&self) -> u64 {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).total
    }
    pub fn retained(&self) -> usize {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).lane.len()
    }

    pub fn closed_total(&self) -> Option<u64> {
        let state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.closed.then_some(state.total)
    }

    pub fn lost(total: u64) -> Self {
        Self(
            Arc::new(Mutex::new(Bytes {
                total,
                closed: true,
                ..Bytes::default()
            })),
            Arc::default(),
        )
    }

    /// Read at or after the requested offset. An empty chunk represents a lost suffix.
    pub fn read_at(&self, offset: u64, max: usize) -> Option<OutputChunk> {
        let state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let base = state.total - state.lane.len() as u64;
        let start = offset.max(base);
        let skip = usize::try_from(start - base).ok()?;
        let (stream, bytes) = match state.lane.read(skip, max.max(1)) {
            Some(chunk) => chunk,
            None if state.closed && offset < state.total => (CommandStream::Stdout, Vec::new()),
            None => return None,
        };
        Some(OutputChunk {
            stream,
            offset: start,
            bytes,
        })
    }

    pub fn discard_through(&self, offset: u64) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let base = state.total - state.lane.len() as u64;
        let discard = offset.min(state.total).saturating_sub(base) as usize;
        state.lane.evict(discard);
    }

    pub fn pop(&self) -> Option<OutputChunk> {
        self.pop_max(OUTPUT_CHUNK)
    }

    pub fn pop_max(&self, max: usize) -> Option<OutputChunk> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let offset = state.total - state.lane.len() as u64;
        let (stream, bytes) = state.lane.read(0, max.max(1))?;
        state.lane.evict(bytes.len());
        Some(OutputChunk {
            stream,
            offset,
            bytes,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    /// Decision 2: the bound start reaches the sink exactly once; a start
    /// for any other birth never does.
    #[test]
    fn the_start_sink_sees_only_the_bound_start_once() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = seen.clone();
        let out = CommandOutput::default().with_start_sink(move |start: &crate::CommandStart| {
            sink.lock().unwrap().push(start.clone());
        });
        let birth = crate::CommandBirth {
            pid: 42,
            boot_id: "00000000-0000-4000-8000-000000000001".into(),
            start_ticks: 7,
            started_at_ms: 1,
        };
        let start = crate::CommandStart {
            birth: birth.clone(),
            uid: 1000,
            budget_ms: 5000,
            qemu: None,
        };
        out.record_start(&start);
        assert!(seen.lock().unwrap().is_empty(), "nothing bound yet");
        assert_eq!(out.bind_start(&birth), StartBinding::Bound);
        let mut other = start.clone();
        other.birth.pid = 43;
        out.record_start(&other);
        out.record_start(&start);
        out.record_start(&start);
        assert_eq!(*seen.lock().unwrap(), [start]);
    }
    #[test]
    fn overflow_evicts_oldest_and_read_keeps_bytes_until_discard() {
        let out = CommandOutput::default();
        out.push(CommandStream::Stdout, &vec![1; OUTPUT_CAPACITY]);
        out.push(CommandStream::Stderr, &[2; 12]);
        let first = out.read_at(0, 64).unwrap();
        assert_eq!(first.offset, 12);
        assert_eq!(first.bytes, vec![1; 64]);
        assert_eq!(out.read_at(0, 64), Some(first));
        out.discard_through(76);
        assert_eq!(out.retained(), OUTPUT_CAPACITY + 12 - 76);
        out.close();
        out.push(CommandStream::Stdout, b"late");
        assert_eq!(out.closed_total(), Some(OUTPUT_CAPACITY as u64 + 12));
        assert_eq!(
            out.read_at(OUTPUT_CAPACITY as u64, 64).unwrap().bytes,
            vec![2; 12]
        );
    }

    /// A per-byte FIFO oracle independent of the run-length representation.
    #[derive(Debug, Default)]
    struct OldBytes {
        fifo: VecDeque<(CommandStream, u8)>,
        total: u64,
        closed: bool,
    }
    #[derive(Debug, Default)]
    struct OldOutput(Mutex<OldBytes>);
    impl OldOutput {
        fn push(&self, stream: CommandStream, bytes: &[u8]) {
            for part in bytes.chunks(OUTPUT_CHUNK) {
                let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
                if state.closed {
                    return;
                }
                for &byte in part {
                    if state.fifo.len() == OUTPUT_CAPACITY {
                        state.fifo.pop_front();
                    }
                    state.fifo.push_back((stream, byte));
                    state.total += 1;
                }
            }
        }
        fn close(&self) -> u64 {
            let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            state.closed = true;
            state.total
        }
        fn total(&self) -> u64 {
            self.0.lock().unwrap_or_else(|e| e.into_inner()).total
        }
        fn retained(&self) -> usize {
            let s = self.0.lock().unwrap_or_else(|e| e.into_inner());
            s.fifo.len()
        }
        fn pop(&self) -> Option<OutputChunk> {
            let mut s = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let offset = s.total - s.fifo.len() as u64;
            let queue = &mut s.fifo;
            let stream = queue.front()?.0;
            let mut bytes = Vec::new();
            while bytes.len() < OUTPUT_CHUNK && queue.front().is_some_and(|v| v.0 == stream) {
                if let Some((_, byte)) = queue.pop_front() {
                    bytes.push(byte);
                }
            }
            Some(OutputChunk {
                stream,
                offset,
                bytes,
            })
        }
    }

    /// xorshift64*: deterministic, dependency-free.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    fn random_len(rng: &mut Rng) -> usize {
        let len = match rng.below(10) {
            0 => 0,
            1..=4 => rng.below(64),
            5..=7 => rng.below(3 * OUTPUT_CHUNK as u64),
            8 => OUTPUT_CHUNK as u64 + rng.below(3) - 1,
            _ => rng.below(OUTPUT_CAPACITY as u64 / 2),
        };
        usize::try_from(len).unwrap()
    }

    #[test]
    fn run_length_buffer_matches_per_byte_oracle_on_random_interleavings() {
        for seed in 1..=60u64 {
            let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
            let new = CommandOutput::default();
            let old = OldOutput::default();
            let mut counter = 0u8;
            // Every seed pushes well past the 1 MiB limit.
            let target = OUTPUT_CAPACITY as u64 + rng.below(2 * 1024 * 1024);
            let mut pushed = 0u64;
            let mut closed = false;
            while pushed < target {
                match rng.below(8) {
                    0..=3 => {
                        let stream = if rng.below(2) == 0 {
                            CommandStream::Stdout
                        } else {
                            CommandStream::Stderr
                        };
                        let len = random_len(&mut rng);
                        let bytes: Vec<u8> = (0..len)
                            .map(|_| {
                                counter = counter.wrapping_add(1);
                                counter
                            })
                            .collect();
                        new.push(stream, &bytes);
                        old.push(stream, &bytes);
                        pushed += len as u64;
                    }
                    4..=6 => {
                        for _ in 0..rng.below(6) {
                            let (a, b) = (new.pop(), old.pop());
                            assert_eq!(a, b, "seed {seed}");
                        }
                    }
                    _ => {
                        // Close late in a minority of runs.
                        if !closed && pushed > target / 2 && rng.below(4) == 0 {
                            assert_eq!(new.close(), old.close(), "seed {seed}");
                            closed = true;
                        }
                    }
                }
                assert_eq!(new.total(), old.total(), "seed {seed}");
                assert_eq!(new.retained(), old.retained(), "seed {seed}");
            }
            loop {
                let (a, b) = (new.pop(), old.pop());
                assert_eq!(a, b, "seed {seed}");
                if a.is_none() {
                    break;
                }
            }
            assert_eq!(new.retained(), 0);
        }
    }

    /// Micro benchmark: `cargo nextest run -p sandbox-runtime --run-ignored
    /// ignored-only output_throughput --no-capture` (use --release for numbers).
    #[test]
    #[ignore = "benchmark; prints timings"]
    fn output_throughput_old_vs_new() {
        const TOTAL: usize = 64 * 1024 * 1024;
        let slice = vec![b'x'; 64 * 1024];
        let start = std::time::Instant::now();
        let old = OldOutput::default();
        for i in 0..TOTAL / slice.len() {
            let stream = if i % 3 == 0 {
                CommandStream::Stderr
            } else {
                CommandStream::Stdout
            };
            old.push(stream, &slice);
            for _ in 0..4 {
                let _ = old.pop();
            }
        }
        while old.pop().is_some() {}
        let old_time = start.elapsed();
        let start = std::time::Instant::now();
        let new = CommandOutput::default();
        for i in 0..TOTAL / slice.len() {
            let stream = if i % 3 == 0 {
                CommandStream::Stderr
            } else {
                CommandStream::Stdout
            };
            new.push(stream, &slice);
            for _ in 0..4 {
                let _ = new.pop();
            }
        }
        while new.pop().is_some() {}
        let new_time = start.elapsed();
        println!("64 MiB push/pop: old {old_time:?}, new {new_time:?}");
        assert!(new_time < old_time);
    }
}
