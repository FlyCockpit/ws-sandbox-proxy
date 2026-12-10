//! Pid-reuse policy: every raw signal or wait primitive in the daemon and CLI
//! production sources is a reviewed site. Host children are signalled only
//! while known unreaped, through `sandbox_runtime::HostChild` / `GroupHandle`
//! (the reap and every signal share one slot lock), by a single `&mut` owner
//! that has not observed the reap yet. Processes that are not our children
//! are signalled through a pidfd pinned before the identity check, with one
//! listed, pre-existing exception (the tunnel startup sweep, marked KNOWN
//! RESIDUAL below and tracked as a separate follow-up). Nothing reaps by
//! wildcard. A new raw site (or one more call at a listed site) fails here
//! until it is reviewed against that rule and added below with its reason.
//!
//! This is a lexical tripwire over production code (comments and inline
//! `#[cfg(test)]` modules are removed first; string literals stay, so helper
//! commands such as `"kill"` are seen). Method calls on an owned
//! `std::process::Child` (`kill`, `wait`, `try_wait`) are not matched here:
//! std never signals a child it has reaped, and their single-owner sites are
//! classified in the change's invariants.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Needles; one ending in an identifier character must not be followed by
/// another (so `signal::kill` does not count `signal::killpg`).
const PATTERNS: &[&str] = &[
    "killpg(",
    "signal::kill",
    "kill_process(",
    "kill_process_group(",
    "kill_current_process_group(",
    "pidfd_send_signal(",
    "Command::new(\"kill\")",
    "command(\"kill\"",
    "\"/bin/kill\"",
    "\"/usr/bin/kill\"",
    "clone_killer()",
    "waitpid(",
    "waitid(",
    "wait::wait(",
    "process::wait(",
    "waitpgid(",
    "Id::All",
    "SIGCHLD",
    "SigIgn",
    "SA_NOCLDWAIT",
    "kill_unreaped_pty_group(",
];

/// A `use` declaration of the `nix` or `rustix` crate that could bring a
/// raw signal or wait primitive in under any name (`kill as send`,
/// `wait as w`, grouped or glob imports, parent-module or crate-root
/// aliases such as `use nix::sys as s;`, `use nix as n;`) is itself a site,
/// keyed by its whole whitespace-normalized text: adding a primitive or an
/// alias to an already reviewed declaration changes its key and fails.
/// Ordinary filesystem/terminal/net imports (`rustix::fs::{…}`) are not.
const USE_TRIGGERS: &[&str] = &[
    "signal",
    "wait",
    "process",
    " as ",
    "nix::sys::{",
    "nix::sys::*",
    "nix::{",
    "nix::*",
    "rustix::{",
    "rustix::*",
];

/// The (normalized) declaration names the `nix` or `rustix` crate itself:
/// a `nix`/`rustix` token at an identifier boundary followed by `::`, `as`,
/// `,`, `}` or the end of the declaration.
fn names_syscall_crate(item: &str) -> bool {
    ["nix", "rustix"].iter().any(|root| {
        item.match_indices(root).any(|(at, _)| {
            let before = item[..at].chars().next_back();
            let after = &item[at + root.len()..];
            !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                && (after.is_empty()
                    || after.starts_with("::")
                    || after.starts_with(" as ")
                    || after.starts_with(',')
                    || after.starts_with('}'))
        })
    })
}

/// A declaration that must be reviewed (see `USE_TRIGGERS`), including the
/// bare parent-module or crate imports (`use nix::sys`, `use nix`).
fn reviewed_import(item: &str) -> bool {
    names_syscall_crate(item)
        && (USE_TRIGGERS.iter().any(|t| item.contains(t))
            || item.ends_with("nix::sys")
            || item == "use nix"
            || item == "use rustix")
}

/// (file, pattern, count, why the site keeps the invariant).
const ALLOWED: &[(&str, &str, usize, &str)] = &[
    (
        "apps/cli/src/sandbox_relay/tunnel.rs",
        "killpg(",
        1,
        "KNOWN RESIDUAL (pre-existing): startup sweep of a crashed daemon's non-child leftover clients signals by number after a /proc identity read; pidfd redesign is a separate follow-up",
    ),
    (
        "apps/cli/src/sandbox_relay/tunnel.rs",
        "signal::kill",
        1,
        "KNOWN RESIDUAL (pre-existing): same startup sweep, leader kill",
    ),
    (
        "crates/sandbox-runtime/src/owned_child.rs",
        "use nix::sys::signal::{Signal, killpg}",
        1,
        "the slot-checked group kill",
    ),
    (
        "crates/sandbox-runtime/src/owned_child.rs",
        "use nix::sys::wait::{Id, WaitPidFlag, WaitStatus, waitid}",
        1,
        "WNOWAIT exit observation",
    ),
    (
        "apps/cli/src/commands/guard/tools.rs",
        "use nix::sys::wait::{Id, WaitPidFlag, WaitStatus, waitid}",
        1,
        "WNOWAIT exit observation of the guard's own tools",
    ),
    (
        "apps/cli/src/sandbox_relay/tunnel.rs",
        "use nix::sys::signal::Signal",
        1,
        "Signal constants for HostChild::signal_group",
    ),
    (
        "apps/cli/src/sandbox_relay/host_exec.rs",
        "use nix::sys::signal::Signal::SIGTERM",
        1,
        "SIGTERM for HostChild::signal_group",
    ),
    (
        "crates/sandbox-runtime/src/owned_child.rs",
        "killpg(",
        1,
        "signal_group_of: behind the slot check, or the pinned PTY helper",
    ),
    (
        "crates/sandbox-runtime/src/owned_child.rs",
        "waitid(",
        1,
        "WNOWAIT exit observation, never a reap",
    ),
    (
        "crates/sandbox-runtime/src/owned_child.rs",
        "kill_unreaped_pty_group(",
        1,
        "definition",
    ),
    (
        "crates/sandbox-runtime/src/incus/pty.rs",
        "kill_unreaped_pty_group(",
        1,
        "IncusPtyChild::kill_group: sole owner; reap mark and WNOWAIT leader state checked first",
    ),
    (
        "crates/sandbox-runtime/src/incus/pty.rs",
        "clone_killer()",
        1,
        "terminate_and_reap: SIGHUP only while WNOWAIT reports the unreaped leader running, same owner",
    ),
    (
        "apps/cli/src/host_process.rs",
        "pidfd_send_signal(",
        1,
        "Tree::signal: pidfd opened before the start-time check",
    ),
    (
        "apps/cli/src/host_process.rs",
        "waitpid(",
        1,
        "the supervisor reaps only its own adopted zombies, by pid, in its own process",
    ),
    (
        "apps/cli/src/commands/daemon.rs",
        "pidfd_send_signal(",
        1,
        "CLI signalling the running daemon through a pidfd",
    ),
    (
        "apps/cli/src/commands/daemon.rs",
        "kill_process(",
        1,
        "no-pidfd fallback that `decide` allows only for a verified daemon",
    ),
    (
        "apps/cli/src/commands/guard/tools.rs",
        "killpg(",
        1,
        "kill_and_reap_with: the unreaped leader pins the group, reaped after",
    ),
    (
        "apps/cli/src/commands/guard/tools.rs",
        "waitid(",
        1,
        "WNOWAIT exit observation",
    ),
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name == "tests") {
                continue;
            }
            sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !name.ends_with("_tests.rs") && name != "tests.rs" {
                out.push(path);
            }
        }
    }
}

#[test]
fn every_raw_signal_or_wait_site_is_a_reviewed_pid_reuse_site() {
    let root = root();
    let mut dirs = vec![root.join("apps/cli/src")];
    for crate_dir in std::fs::read_dir(root.join("crates"))
        .expect("crates")
        .flatten()
    {
        dirs.push(crate_dir.path().join("src"));
    }
    let mut files = Vec::new();
    for dir in &dirs {
        sources(dir, &mut files);
    }
    assert!(
        files
            .iter()
            .any(|f| f.ends_with("crates/sandbox-runtime/src/owned_child.rs")),
        "scan found the sources"
    );
    let mut found = BTreeMap::new();
    for file in &files {
        let text = std::fs::read_to_string(file).expect("source");
        let relative = file
            .strip_prefix(&root)
            .expect("under root")
            .to_string_lossy()
            .replace('\\', "/");
        for (pattern, count) in raw_sites(&text) {
            found.insert((relative.clone(), pattern), count);
        }
    }
    let allowed: BTreeMap<_, _> = ALLOWED
        .iter()
        .map(|(file, pattern, count, _)| (((*file).to_string(), (*pattern).to_string()), *count))
        .collect();
    assert_eq!(
        found, allowed,
        "raw signal/wait sites changed: review each against the pid-reuse rule \
         (signal only while known unreaped) and update ALLOWED"
    );
}

/// Remove comments (line, nested block) outside string and char literals.
fn strip_comments(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && next == Some('*') {
            let mut depth = 0;
            while i < chars.len() {
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            out.push(' ');
            continue;
        }
        let literal_end = literal_end(&chars, i);
        if let Some(end) = literal_end {
            out.extend(&chars[i..end]);
            i = end;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// If a string, raw string or char literal starts at `i`, its end (exclusive).
fn literal_end(chars: &[char], i: usize) -> Option<usize> {
    let ident_before = i > 0 && (chars[i - 1].is_alphanumeric() || chars[i - 1] == '_');
    // r"…", r#"…"#, br"…"
    let raw_start = match (chars[i], chars.get(i + 1)) {
        ('r', Some('"' | '#')) if !ident_before => Some(i + 1),
        ('b', Some('r')) if !ident_before && matches!(chars.get(i + 2), Some('"' | '#')) => {
            Some(i + 2)
        }
        _ => None,
    };
    if let Some(mut j) = raw_start {
        let mut hashes = 0;
        while chars.get(j) == Some(&'#') {
            hashes += 1;
            j += 1;
        }
        if chars.get(j) != Some(&'"') {
            return None;
        }
        j += 1;
        while j < chars.len() {
            if chars[j] == '"' && (0..hashes).all(|h| chars.get(j + 1 + h) == Some(&'#')) {
                return Some(j + 1 + hashes);
            }
            j += 1;
        }
        return Some(chars.len());
    }
    if chars[i] == '"' {
        let mut j = i + 1;
        while j < chars.len() {
            match chars[j] {
                '\\' => j += 2,
                '"' => return Some(j + 1),
                _ => j += 1,
            }
        }
        return Some(chars.len());
    }
    // 'x', '\n', '\'', '{' — but not a lifetime ('a).
    if chars[i] == '\'' {
        if chars.get(i + 1) == Some(&'\\') {
            let mut j = i + 2;
            while j < chars.len() && chars[j] != '\'' {
                j += 1;
            }
            return Some((j + 1).min(chars.len()));
        }
        if chars.get(i + 2) == Some(&'\'') {
            return Some(i + 3);
        }
    }
    None
}

/// Remove inline `#[cfg(test)]` / `#[cfg(all(test, …))]` modules (comments
/// already stripped); braces inside literals do not count.
fn strip_test_modules(code: &str) -> String {
    let chars: Vec<char> = code.chars().collect();
    let mut out = String::with_capacity(code.len());
    let mut i = 0;
    while i < chars.len() {
        let rest: String = chars[i..chars.len().min(i + 24)].iter().collect();
        if rest.starts_with("#[cfg(test)]") || rest.starts_with("#[cfg(all(test") {
            // The attribute's end, then the item it guards.
            let close = (i..chars.len()).find(|&k| chars[k] == ']');
            if let Some(close) = close {
                let mut j = close + 1;
                // Skip whitespace and further attributes.
                loop {
                    while j < chars.len() && chars[j].is_whitespace() {
                        j += 1;
                    }
                    if chars.get(j) == Some(&'#') {
                        while j < chars.len() && chars[j] != ']' {
                            j += 1;
                        }
                        j += 1;
                        continue;
                    }
                    break;
                }
                let item: String = chars[j..chars.len().min(j + 200)].iter().collect();
                let item = item
                    .trim_start_matches("pub(crate) ")
                    .trim_start_matches("pub(super) ")
                    .trim_start_matches("pub ");
                let header = item.split('{').next().unwrap_or("");
                if item.starts_with("mod ") && !header.contains(';') && item.contains('{') {
                    // Skip to the module's closing brace.
                    let mut k = j;
                    while k < chars.len() && chars[k] != '{' {
                        k += 1;
                    }
                    let mut depth = 0;
                    while k < chars.len() {
                        if let Some(end) = literal_end(&chars, k) {
                            k = end;
                            continue;
                        }
                        match chars[k] {
                            '{' => depth += 1,
                            '}' => {
                                depth -= 1;
                                if depth == 0 {
                                    k += 1;
                                    break;
                                }
                            }
                            _ => {}
                        }
                        k += 1;
                    }
                    i = k;
                    continue;
                }
            }
        }
        if let Some(end) = literal_end(&chars, i) {
            out.extend(&chars[i..end]);
            i = end;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Occurrences of each pattern in production code.
fn raw_sites(text: &str) -> BTreeMap<String, usize> {
    let code = strip_test_modules(&strip_comments(text));
    let mut found = BTreeMap::new();
    for (at, _) in code.match_indices("use ") {
        let start_of_item = code[..at]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
        if !start_of_item {
            continue;
        }
        let item = code[at..].split(';').next().unwrap_or("");
        // Normalize first, so line breaks and spacing cannot hide a form.
        let normalized = item.split_whitespace().collect::<Vec<_>>().join(" ");
        if reviewed_import(&normalized) {
            *found.entry(normalized).or_insert(0) += 1;
        }
    }
    for pattern in PATTERNS {
        let bounded = pattern
            .chars()
            .last()
            .is_some_and(|c| c.is_alphanumeric() || c == '_');
        let count = code
            .match_indices(pattern)
            .filter(|(at, _)| {
                !bounded
                    || !code[at + pattern.len()..]
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_alphanumeric() || c == '_')
            })
            .count();
        if count > 0 {
            found.insert((*pattern).to_string(), count);
        }
    }
    found
}

#[test]
fn the_scanner_sees_code_and_skips_comments_and_inline_test_modules() {
    let text = r##"
use nix::sys::signal::kill; // a direct import is a site
use nix::sys::{signal::kill as send, wait as w}; // so are grouped aliases
use rustix::process::kill_process as k;
use nix::sys as s2; // a parent-module alias
use nix::sys
    as s3; // the same across a line break
use nix as n; // a crate-root alias
use nix::sys; // a bare parent-module import
use rustix::fs::{CWD, Mode, OFlags, openat}; // an ordinary fs import: not a site
use rustix::termios::{self, Termios}; // nor a terminal one
use std::os::unix::process::CommandExt; // not the nix crate
// killpg( in a line comment
/* killpg( in a /* nested */ block */
fn a() { let _ = Command::new("/bin/kill"); nix::sys::wait::wait(); } // killpg(
fn b() { let s = "{"; let c = '{'; let r = r#"}"#; nix::sys::signal::killpg(p, s); }
#[cfg(test)]
mod tests {
    fn t() { killpg(p, s); let x = "}"; waitpid(p); }
}
fn c<'a>(x: &'a str) { waitid(i, f); }
"##;
    let found = raw_sites(text);
    let expected: BTreeMap<String, usize> = [
        ("use nix::sys::signal::kill", 1),
        ("use nix::sys::{signal::kill as send, wait as w}", 1),
        ("use rustix::process::kill_process as k", 1),
        ("use nix::sys as s2", 1),
        ("use nix::sys as s3", 1),
        ("use nix as n", 1),
        ("use nix::sys", 1),
        ("signal::kill", 2),
        ("\"/bin/kill\"", 1),
        ("wait::wait(", 1),
        ("killpg(", 1),
        ("waitid(", 1),
    ]
    .into_iter()
    .map(|(pattern, count)| (pattern.to_string(), count))
    .collect();
    assert_eq!(found, expected);
}
