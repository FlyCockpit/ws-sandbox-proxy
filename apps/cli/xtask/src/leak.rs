//! `cargo xtask leak-check -- <command…>`: run a test command and fail when a
//! process it started outlives it. CI also runs every Rust test binary under
//! it, as Cargo's target runner (`target/debug/xtask leak-check --`), so a
//! leak is caught when its own binary ends and the report names that binary.
//!
//! INVARIANT: no test-spawned process (daemon, ssh, tunnel client, helper)
//! outlives the test run. This process becomes a child subreaper, so every
//! orphan of the command's process tree (double-forked, `setsid`, its parent
//! killed) is re-parented here instead of to init. It reaps those orphans
//! while the command runs; once the command has exited and a short grace has
//! passed, every process still re-parented here is a leak: it is listed
//! (pid and command line), killed, and the check fails. Only processes that
//! are this process's own unreaped children are ever signalled, so a
//! recycled pid is never hit. Not seen: processes a test starts through
//! another service (systemd, Incus, Docker), which are not descendants.
use std::ffi::OsString;
use std::time::Duration;

use anyhow::Result;
use clap::Parser;

#[derive(Parser)]
pub struct Args {
    /// Seconds to wait after the command exits for its descendants to end
    /// on their own (a parent-death signal, a closed pipe) before any left
    /// count as leaked.
    #[arg(long, default_value_t = 5)]
    grace: u64,
    /// The command to run, after `--`.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
    command: Vec<OsString>,
}

pub fn run(args: Args) -> Result<()> {
    imp::run(&args.command, Duration::from_secs(args.grace))
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;
    pub fn run(_: &[OsString], _: Duration) -> Result<()> {
        anyhow::bail!("`leak-check` needs Linux (a child subreaper and /proc)")
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use anyhow::Context;
    use rustix::process::{Pid, Signal, WaitOptions, WaitStatus};
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    /// How long an interrupted check, or one whose leaked processes resist
    /// SIGKILL, keeps killing and reaping before it gives up.
    const KILL_BOUND: Duration = Duration::from_secs(10);

    pub fn run(command: &[OsString], grace: Duration) -> Result<()> {
        // A shutdown signal is recorded, never default-handled: the check
        // must still kill and reap the tree it started.
        let interrupted = Arc::new(AtomicUsize::new(0));
        for signal in [
            signal_hook::consts::SIGINT,
            signal_hook::consts::SIGTERM,
            signal_hook::consts::SIGHUP,
        ] {
            signal_hook::flag::register_usize(signal, interrupted.clone(), signal as usize)
                .context("handle shutdown signals")?;
        }
        rustix::process::set_child_subreaper(Some(rustix::process::getpid()))
            .context("become a child subreaper")?;
        let (program, rest) = command.split_first().context("no command given")?;
        let direct = std::process::Command::new(program)
            .args(rest)
            .spawn()
            .with_context(|| format!("run `{}`", program.to_string_lossy()))?;
        let direct = Pid::from_child(&direct);
        let name = program.to_string_lossy().into_owned();
        // This loop is the only reaper of the command and of every orphan
        // re-parented here, so a child seen unreaped stays pinned until this
        // same thread reaps it: signalling it can never hit a recycled pid.
        let outcome = loop {
            let signal = interrupted.load(Ordering::Acquire);
            if signal != 0 {
                // Our unreaped child: pinned.
                let _ = rustix::process::kill_process(direct, Signal::KILL);
                break Outcome::Interrupted(signal as i32);
            }
            match rustix::process::wait(WaitOptions::NOHANG) {
                Ok(Some((pid, status))) if pid == direct => break Outcome::Exited(status),
                Ok(Some(_)) | Err(rustix::io::Errno::INTR) => {}
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(error) => {
                    let _ = rustix::process::kill_process(direct, Signal::KILL);
                    eprintln!("leak-check: waiting for `{name}` failed: {error}");
                    break Outcome::Failed;
                }
            }
        };
        // After an interruption or a failure, nothing waits for the grace:
        // everything left is killed at once.
        let grace = match outcome {
            Outcome::Exited(_) => grace,
            _ => Duration::ZERO,
        };
        let settled = settle(grace, &interrupted);
        if !settled.leaked.is_empty() {
            eprintln!(
                "leak-check: {} process(es) outlived `{name}` (killed now):",
                settled.leaked.len()
            );
            for (pid, line) in &settled.leaked {
                eprintln!("  {pid}: {line}");
            }
        }
        if let Some(problem) = &settled.problem {
            eprintln!("leak-check: {problem}");
        }
        let clean = settled.leaked.is_empty() && settled.problem.is_none();
        // One shutdown state spans the run, the grace and the cleanup: a
        // signal at any point ends the check as interrupted by it.
        let signal = interrupted.load(Ordering::Acquire);
        std::process::exit(match outcome {
            _ if signal != 0 => 128 + signal as i32,
            Outcome::Exited(status) => match (exit_code(status), clean) {
                (0, false) => 1,
                (code, _) => code,
            },
            Outcome::Interrupted(signal) => 128 + signal,
            Outcome::Failed => 1,
        })
    }

    enum Outcome {
        Exited(WaitStatus),
        Interrupted(i32),
        Failed,
    }

    /// The shell convention: the exit code, or 128 + the killing signal.
    fn exit_code(status: WaitStatus) -> i32 {
        status
            .exit_status()
            .or_else(|| status.terminating_signal().map(|signal| 128 + signal))
            .unwrap_or(1)
    }

    struct Settled {
        /// Every process found alive after the grace, with its command line.
        leaked: BTreeMap<i32, String>,
        /// Why the result proves nothing (a child that could not be
        /// identified, or that survived SIGKILL).
        problem: Option<String>,
    }

    /// Wait out `grace` for the adopted orphans to end, reaping them; then
    /// kill what is left, round by round (a killed process's own children
    /// are re-parented here in turn), until the kernel reports no child at
    /// all (`ECHILD`): only that proves nothing is left.
    fn settle(grace: Duration, interrupted: &AtomicUsize) -> Settled {
        let mut until = Instant::now() + grace;
        let mut give_up = until + KILL_BOUND;
        let mut leaked = BTreeMap::new();
        loop {
            if no_children_left() {
                return Settled {
                    leaked,
                    problem: None,
                };
            }
            let now = Instant::now();
            // Interrupted during the grace: kill now, not when it ends.
            if now < until && interrupted.load(Ordering::Acquire) != 0 {
                until = now;
                give_up = now + KILL_BOUND;
            }
            if now >= until {
                let alive = children();
                for &pid in &alive {
                    leaked.entry(pid).or_insert_with(|| describe(pid));
                    if let Some(pid) = Pid::from_raw(pid) {
                        let _ = rustix::process::kill_process(pid, Signal::KILL);
                    }
                }
                if now >= give_up {
                    let problem = if alive.is_empty() {
                        "children this check could not identify are still alive".to_owned()
                    } else {
                        format!("{} process(es) survived SIGKILL", alive.len())
                    };
                    return Settled {
                        leaked,
                        problem: Some(problem),
                    };
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Reap every exited child; true once the kernel says no child (live,
    /// zombie or a zombie leader whose threads still run) is left.
    fn no_children_left() -> bool {
        loop {
            match rustix::process::wait(WaitOptions::NOHANG) {
                Ok(Some(_)) | Err(rustix::io::Errno::INTR) => {}
                Ok(None) => return false,
                Err(rustix::io::Errno::CHILD) => return true,
                Err(_) => return false,
            }
        }
    }

    /// Every child of this process that is still running: the kernel's own
    /// list (`/proc/self/task/*/children`; an orphan is re-parented to any
    /// thread), whatever its name. A child whose state cannot be read counts
    /// as running.
    fn children() -> Vec<i32> {
        let mut pids = Vec::new();
        let mut listed = false;
        if let Ok(tasks) = std::fs::read_dir("/proc/self/task") {
            for task in tasks.flatten() {
                if let Ok(list) = std::fs::read_to_string(task.path().join("children")) {
                    listed = true;
                    pids.extend(
                        list.split_ascii_whitespace()
                            .filter_map(|p| p.parse::<i32>().ok()),
                    );
                }
            }
        }
        if !listed {
            // A kernel without `children` (CONFIG_PROC_CHILDREN): every
            // process whose parent is this one.
            pids = by_parent(std::process::id());
        }
        pids.sort_unstable();
        pids.dedup();
        pids.retain(|&pid| !finished(pid));
        pids
    }

    fn by_parent(me: u32) -> Vec<i32> {
        let me = me.to_string();
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
            .filter(|pid| {
                std::fs::read(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
                    stat.iter().rposition(|&b| b == b')').is_some_and(|close| {
                        String::from_utf8_lossy(&stat[close + 1..])
                            .split_ascii_whitespace()
                            .nth(1)
                            == Some(me.as_str())
                    })
                })
            })
            .collect()
    }

    /// Whether `pid` is a zombie whose whole thread group has exited. A `Z`
    /// leader is gone only with its thread group: one that called
    /// `pthread_exit` while another thread runs is still live (`num_threads`,
    /// field 20, still counts that thread). The fields are read after the
    /// last `)`, so the process name may hold any bytes.
    fn finished(pid: i32) -> bool {
        let Ok(stat) = std::fs::read(format!("/proc/{pid}/stat")) else {
            // Gone between the list and this read, or unreadable: a child
            // that still exists is confirmed by `no_children_left`.
            return !std::path::Path::new(&format!("/proc/{pid}")).exists();
        };
        let Some(close) = stat.iter().rposition(|&b| b == b')') else {
            return false;
        };
        let tail = String::from_utf8_lossy(&stat[close + 1..]).into_owned();
        let fields: Vec<_> = tail.split_ascii_whitespace().collect();
        match fields.first() {
            Some(&"X") => true,
            Some(&"Z") => fields
                .get(17)
                .and_then(|n| n.parse::<u32>().ok())
                .is_some_and(|n| n <= 1),
            _ => false,
        }
    }

    /// The command line, for the report (bounded; arguments joined by spaces).
    fn describe(pid: i32) -> String {
        let line = std::fs::read(format!("/proc/{pid}/cmdline"))
            .map(|bytes| {
                bytes
                    .split(|&b| b == 0)
                    .filter(|arg| !arg.is_empty())
                    .map(String::from_utf8_lossy)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        let mut line: String = line.chars().take(300).collect();
        if line.is_empty() {
            line = std::fs::read(format!("/proc/{pid}/comm"))
                .map(|comm| format!("[{}]", String::from_utf8_lossy(&comm).trim()))
                .unwrap_or_else(|_| "[exited]".into());
        }
        line
    }
}
