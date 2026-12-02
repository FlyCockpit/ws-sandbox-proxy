//! The relay's TCP stream.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::ops::{Deref, DerefMut};
use std::time::{Duration, Instant};

/// A stream whose reads and writes start again after a signal. A socket call
/// with a timeout fails with EINTR when the process takes a signal, even one
/// whose handler is SA_RESTART (signal(7)), and the WebSocket and TLS layers
/// return that as an error, which would end the session. Nothing was
/// transferred, so the call is repeated for the rest of its timeout.
#[derive(Debug)]
pub(crate) struct RelayStream<S = TcpStream>(S);

pub(crate) type RelaySocket =
    tungstenite::WebSocket<tungstenite::stream::MaybeTlsStream<RelayStream>>;

impl<S> From<S> for RelayStream<S> {
    fn from(stream: S) -> Self {
        Self(stream)
    }
}

impl<S> Deref for RelayStream<S> {
    type Target = S;
    fn deref(&self) -> &S {
        &self.0
    }
}

impl<S> DerefMut for RelayStream<S> {
    fn deref_mut(&mut self) -> &mut S {
        &mut self.0
    }
}

/// The socket timeouts an interrupted call must keep.
pub(crate) trait Timeouts {
    fn read_limit(&self) -> std::io::Result<Option<Duration>>;
    fn limit_read(&self, limit: Option<Duration>) -> std::io::Result<()>;
    fn write_limit(&self) -> std::io::Result<Option<Duration>>;
    fn limit_write(&self, limit: Option<Duration>) -> std::io::Result<()>;
}

impl Timeouts for TcpStream {
    fn read_limit(&self) -> std::io::Result<Option<Duration>> {
        self.read_timeout()
    }
    fn limit_read(&self, limit: Option<Duration>) -> std::io::Result<()> {
        self.set_read_timeout(limit)
    }
    fn write_limit(&self) -> std::io::Result<Option<Duration>> {
        self.write_timeout()
    }
    fn limit_write(&self, limit: Option<Duration>) -> std::io::Result<()> {
        self.set_write_timeout(limit)
    }
}

/// Runs `call` until no signal interrupts it, within the timeout `limit`
/// reports: a repeat only gets what is left of it (`set_limit`, put back
/// afterwards), so signals never lengthen the call.
fn uninterrupted<S, T>(
    stream: &mut S,
    limit: impl Fn(&S) -> std::io::Result<Option<Duration>>,
    set_limit: impl Fn(&S, Option<Duration>) -> std::io::Result<()>,
    mut call: impl FnMut(&mut S) -> std::io::Result<T>,
) -> std::io::Result<T> {
    let started = Instant::now();
    let mut result = call(stream);
    if !interrupted(&result) {
        return result;
    }
    let Some(whole) = limit(stream)? else {
        while interrupted(&result) {
            result = call(stream);
        }
        return result;
    };
    while interrupted(&result) {
        let left = whole.saturating_sub(started.elapsed());
        if left.is_zero() {
            // What the socket reports when its timeout passes.
            result = Err(ErrorKind::WouldBlock.into());
            break;
        }
        set_limit(stream, Some(left))?;
        result = call(stream);
    }
    set_limit(stream, Some(whole))?;
    result
}

fn interrupted<T>(result: &std::io::Result<T>) -> bool {
    matches!(result, Err(error) if error.kind() == ErrorKind::Interrupted)
}

impl<S: Read + Timeouts> Read for RelayStream<S> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        uninterrupted(&mut self.0, S::read_limit, S::limit_read, |s| {
            s.read(buffer)
        })
    }
}

impl<S: Write + Timeouts> Write for RelayStream<S> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        uninterrupted(&mut self.0, S::write_limit, S::limit_write, |s| {
            s.write(buffer)
        })
    }

    fn flush(&mut self) -> std::io::Result<()> {
        uninterrupted(&mut self.0, S::write_limit, S::limit_write, S::flush)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use tungstenite::{Message, WebSocket, protocol::Role};

    /// Every call first fails with EINTR once, then moves one byte.
    #[derive(Default)]
    struct Signalled {
        input: VecDeque<u8>,
        output: Vec<u8>,
        calls: usize,
    }

    impl Signalled {
        fn interrupt(&mut self) -> std::io::Result<()> {
            self.calls += 1;
            if self.calls % 2 == 1 {
                return Err(ErrorKind::Interrupted.into());
            }
            Ok(())
        }
    }

    impl Read for Signalled {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.interrupt()?;
            Ok(self.input.pop_front().map_or(0, |byte| {
                buffer[0] = byte;
                1
            }))
        }
    }

    impl Write for Signalled {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.interrupt()?;
            self.output.push(buffer[0]);
            Ok(1)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.interrupt()
        }
    }

    #[test]
    fn interrupted_calls_lose_no_frame_either_way() {
        let mut sender =
            WebSocket::from_raw_socket(RelayStream::from(Signalled::default()), Role::Client, None);
        sender.send(Message::Text("one".into())).expect("send");
        sender.send(Message::Text("two".into())).expect("send");
        let wire = std::mem::take(&mut sender.get_mut().output);
        let mut receiver = WebSocket::from_raw_socket(
            RelayStream::from(Signalled {
                input: wire.into(),
                ..Default::default()
            }),
            Role::Server,
            None,
        );
        for expected in ["one", "two"] {
            assert_eq!(
                receiver.read().expect("read"),
                Message::Text(expected.into())
            );
        }
    }

    impl Timeouts for Signalled {
        fn read_limit(&self) -> std::io::Result<Option<Duration>> {
            Ok(None)
        }
        fn limit_read(&self, _: Option<Duration>) -> std::io::Result<()> {
            unreachable!("no timeout to keep")
        }
        fn write_limit(&self) -> std::io::Result<Option<Duration>> {
            Ok(None)
        }
        fn limit_write(&self, _: Option<Duration>) -> std::io::Result<()> {
            unreachable!("no timeout to keep")
        }
    }

    /// A socket that a signal interrupts `interrupts` times, 20 ms into each
    /// call, and that records the timeouts set on it.
    struct Slow {
        limit: Duration,
        interrupts: usize,
        set: std::cell::RefCell<Vec<Duration>>,
        then: ErrorKind,
        calls: usize,
    }

    impl Slow {
        fn new(limit: Duration, interrupts: usize, then: ErrorKind) -> Self {
            Self {
                limit,
                interrupts,
                set: Default::default(),
                then,
                calls: 0,
            }
        }
        fn call(&mut self) -> std::io::Error {
            self.calls += 1;
            if self.calls > self.interrupts {
                return self.then.into();
            }
            std::thread::sleep(Duration::from_millis(20));
            ErrorKind::Interrupted.into()
        }
        fn record(&self, limit: Option<Duration>) -> std::io::Result<()> {
            self.set.borrow_mut().push(limit.expect("a timeout"));
            Ok(())
        }
    }

    impl Read for Slow {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(self.call())
        }
    }

    impl Write for Slow {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(self.call())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(self.call())
        }
    }

    impl Timeouts for Slow {
        fn read_limit(&self) -> std::io::Result<Option<Duration>> {
            Ok(Some(self.limit))
        }
        fn limit_read(&self, limit: Option<Duration>) -> std::io::Result<()> {
            self.record(limit)
        }
        fn write_limit(&self) -> std::io::Result<Option<Duration>> {
            Ok(Some(self.limit))
        }
        fn limit_write(&self, limit: Option<Duration>) -> std::io::Result<()> {
            self.record(limit)
        }
    }

    #[test]
    fn repeats_only_get_the_rest_of_the_timeout_and_the_whole_is_put_back() {
        let whole = Duration::from_secs(30);
        let mut stream = RelayStream::from(Slow::new(whole, 2, ErrorKind::ConnectionReset));
        let error = stream.write(&[0]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionReset);
        let set = stream.set.borrow();
        let [first, second, last] = set[..] else {
            panic!("{set:?}")
        };
        assert!(first <= whole - Duration::from_millis(20), "{first:?}");
        assert!(second <= first - Duration::from_millis(20), "{second:?}");
        assert_eq!(last, whole);
    }

    #[test]
    fn constant_signals_end_as_the_timeout_does() {
        let whole = Duration::from_millis(50);
        let mut reader = RelayStream::from(Slow::new(whole, usize::MAX, ErrorKind::Other));
        let error = reader.read(&mut [0]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::WouldBlock);
        assert_eq!(reader.set.borrow().last(), Some(&whole));
        let mut writer = RelayStream::from(Slow::new(whole, usize::MAX, ErrorKind::Other));
        let error = writer.write(&[0]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::WouldBlock);
    }

    #[test]
    fn other_errors_and_timeouts_are_returned() {
        for kind in [
            ErrorKind::WouldBlock,
            ErrorKind::TimedOut,
            ErrorKind::ConnectionReset,
        ] {
            let mut stream = RelayStream::from(Slow::new(Duration::from_secs(1), 0, kind));
            assert_eq!(stream.read(&mut [0]).unwrap_err().kind(), kind);
            assert!(stream.set.borrow().is_empty());
        }
    }
}
