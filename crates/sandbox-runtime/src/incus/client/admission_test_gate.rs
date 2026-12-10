//! One-shot rendezvous before the real registry lock, local to the test worker.
//! It neither admits nor replaces IO: tests hold the actual runtime mutexes.
use std::cell::RefCell;
use std::process::Command;
use std::sync::mpsc::{Receiver, Sender};
use std::time::{Duration, Instant};

struct Gate {
    needle: String,
    skip: usize,
    entered: Sender<Option<Instant>>,
    resume: Receiver<()>,
}

thread_local! {
    static GATE: RefCell<Option<Gate>> = const { RefCell::new(None) };
}

pub(in super::super) fn arm(
    needle: &str,
    skip: usize,
    entered: Sender<Option<Instant>>,
    resume: Receiver<()>,
) {
    GATE.with(|slot| {
        assert!(slot.borrow().is_none());
        *slot.borrow_mut() = Some(Gate {
            needle: needle.to_owned(),
            skip,
            entered,
            resume,
        });
    });
}

pub(super) fn before_registry(command: &Command, deadline: Option<Instant>) {
    rendezvous(
        |needle| {
            command
                .get_args()
                .any(|arg| arg.to_string_lossy().contains(needle))
        },
        deadline,
    );
}

pub(super) fn before_sandbox_lock(deadline: Option<Instant>) {
    rendezvous(|needle| needle == "sandbox-lock", deadline);
}

fn rendezvous(matches: impl FnOnce(&str) -> bool, deadline: Option<Instant>) {
    let gate = GATE.with(|slot| {
        let mut slot = slot.borrow_mut();
        let gate = slot.as_mut()?;
        if !matches(&gate.needle) {
            return None;
        }
        if gate.skip != 0 {
            gate.skip -= 1;
            return None;
        }
        slot.take()
    });
    if let Some(gate) = gate {
        gate.entered.send(deadline).unwrap();
        gate.resume.recv_timeout(Duration::from_secs(10)).unwrap();
    }
}
