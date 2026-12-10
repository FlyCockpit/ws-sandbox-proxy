//! `wssp sandbox push` and `wssp sandbox pull`: fast, streaming working-tree
//! and artifact transfers over the existing `wssp.connect.v1` channel
//! (`GET /v1/sandboxes/{id}/connect`, `Kind::Exec`).
//!
//! Transport justification:
//! - Streams gzipped POSIX USTAR+PAX tar directly over binary WebSocket frames
//!   (32 KiB chunks, 1 MiB credit window) with zero local/server/host disk
//!   spooling and no external `ssh` binary dependency.
//! - Reuses `sandboxes:connect` (already granted to every write `wssp login`)
//!   with zero new server or daemon authority — never escalating files-only
//!   grants to guest command execution.

pub mod archive;
mod chains;
pub mod git;
pub mod ignore;
pub mod links;
mod stream;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde::Serialize;

use self::archive::{
    DEFAULT_PULL_MAX_BYTES, DEFAULT_PULL_MAX_ENTRIES, ExtractLimits, TarWriter, format_bytes,
};
use self::ignore::IgnoreStack;
use self::stream::{Progress, remote_push_error, run_pull_stream, run_push_stream};
use super::segment;
use super::shell::{Purpose, connect};
use crate::connect_client::mux::Outcome;
use crate::exit::{CodedError, ExitCode};
use crate::output;

/// How `wssp sandbox push` treats git repositories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum GitMode {
    /// Ship history and verify in-guest `git write-tree` equals the local tree id.
    Exact,
    /// Ship the working tree as git sees it (tracked + untracked non-ignored, uncommitted included).
    Worktree,
    /// Plain directory tar honoring `.wsspignore` if present.
    None,
}

impl GitMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Worktree => "worktree",
            Self::None => "none",
        }
    }
}

#[derive(Debug, clap::Args)]
pub struct PushArgs {
    /// Sandbox id or exact name.
    pub sandbox: String,

    /// Local directory to push (default: current directory).
    #[arg(value_name = "LOCAL-DIR")]
    pub local_dir: Option<PathBuf>,

    /// Destination directory in the guest (absolute `/…` or `~/…`; default: `~/<local-dir-name>`).
    #[arg(long, value_name = "GUEST-DIR")]
    pub to: Option<String>,

    /// Git handling: `worktree` (default in a git repo), `exact` (full git checkout with `git write-tree` verification), or `none` (plain directory honoring `.wsspignore`, default outside git).
    #[arg(long, value_enum, value_name = "MODE")]
    pub git: Option<GitMode>,

    /// With `--git exact`: base ref whose history is bundled (e.g. `origin/main`; default: `HEAD`).
    #[arg(long, value_name = "REF")]
    pub base: Option<String>,

    /// Maximum uncompressed archive size accepted by the guest unpacker (e.g. `100M`, `2GiB`, or bytes; default `1GiB`).
    #[arg(long, value_name = "SIZE", value_parser = parse_byte_size)]
    pub max_size: Option<u64>,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, clap::Args)]
pub struct PullArgs {
    /// Sandbox id or exact name.
    pub sandbox: String,

    /// Guest file or directory path to pull (absolute `/…` or `~/…`).
    #[arg(value_name = "GUEST-PATH")]
    pub guest_path: String,

    /// Local destination directory (default: current directory).
    #[arg(value_name = "LOCAL-DIR")]
    pub local_dir: Option<PathBuf>,

    /// Maximum extracted byte size (e.g. `100M`, `2GiB`, or bytes; default `1GiB`).
    #[arg(long, value_name = "SIZE", value_parser = parse_byte_size)]
    pub max_size: Option<u64>,

    /// Exclude paths matching PATTERN while archiving in the guest (repeatable).
    #[arg(long = "exclude", value_name = "PATTERN")]
    pub exclude: Vec<String>,

    /// What to do with a symlink this OS account may not create (Windows without Developer Mode or admin rights): `skip` (default; listed in one warning) or `copy-target` (write the content of the file it points to inside the pulled tree). Symlinks are created wherever the OS allows; links leaving the pulled directory are always refused.
    #[arg(long, value_enum, value_name = "MODE", default_value_t = links::SymlinkFallback::Skip)]
    pub symlinks: links::SymlinkFallback,

    /// Emit JSON instead of human-readable text.
    #[arg(long)]
    pub json: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PushReport {
    sandbox: String,
    local_dir: PathBuf,
    guest_dir: String,
    mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    files: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    directories: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    symlinks: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    raw_bytes: Option<u64>,
    compressed_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    tree_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    commit: Option<String>,
    elapsed_ms: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PullReport {
    sandbox: String,
    guest_path: String,
    local_dir: PathBuf,
    files: u64,
    directories: u64,
    /// Symlinks created on disk.
    symlinks: u64,
    /// Symlinks written as a copy of their target file (`--symlinks copy-target`).
    copied_symlinks: u64,
    /// Symlinks not written because the OS account may not create them.
    skipped_symlink_count: u64,
    /// The first skipped symlinks (at most `links::JSON_LIST_CAP`).
    skipped_symlinks: Vec<links::SkippedSymlink>,
    extracted_bytes: u64,
    compressed_bytes: u64,
    elapsed_ms: u64,
}

/// What `pull` prints: the JSON report, the human summary and the single
/// skipped-symlink warning, built from one commit report.
struct PullOutput {
    report: PullReport,
    warning: Option<output::Listing>,
}

impl PullOutput {
    /// Skipped links are sorted by path; JSON lists the first
    /// [`links::JSON_LIST_CAP`] with the full count.
    fn new(
        sandbox: String,
        guest_path: String,
        local_dir: PathBuf,
        report: archive::ExtractReport,
        mode: links::SymlinkFallback,
        elapsed_ms: u64,
    ) -> Self {
        let stats = report.stats;
        let mut skipped = report.skipped_symlinks;
        skipped.sort_by(|a, b| a.path.cmp(&b.path));
        let warning = links::skipped_warning(&skipped, mode);
        Self {
            report: PullReport {
                sandbox,
                guest_path,
                local_dir,
                files: stats.files,
                directories: stats.directories,
                symlinks: stats.symlinks,
                copied_symlinks: stats.copied_symlinks,
                skipped_symlink_count: u64::try_from(skipped.len()).unwrap_or(u64::MAX),
                skipped_symlinks: skipped.into_iter().take(links::JSON_LIST_CAP).collect(),
                extracted_bytes: stats.extracted_bytes,
                compressed_bytes: stats.compressed_bytes,
                elapsed_ms,
            },
            warning,
        }
    }

    fn summary_line(&self) -> String {
        let r = &self.report;
        let plural =
            |n: u64, one: &'static str, many: &'static str| if n == 1 { one } else { many };
        let mut links_note = String::new();
        if r.copied_symlinks > 0 {
            links_note.push_str(&format!(
                ", {} {} copied as {}",
                r.copied_symlinks,
                plural(r.copied_symlinks, "symlink target", "symlink targets"),
                plural(r.copied_symlinks, "a file", "files"),
            ));
        }
        if r.skipped_symlink_count > 0 {
            links_note.push_str(&format!(
                ", {} {} skipped",
                r.skipped_symlink_count,
                plural(r.skipped_symlink_count, "symlink", "symlinks"),
            ));
        }
        format!(
            "pulled {} {}{links_note} ({} compressed, {} extracted) from {} to {}",
            r.files,
            plural(r.files, "file", "files"),
            format_bytes(r.compressed_bytes),
            format_bytes(r.extracted_bytes),
            r.guest_path,
            r.local_dir.display()
        )
    }
}

/// The guest path-alias check and symlink-chain verifier shared by both push
/// unpackers (one definition, so the two cannot drift). Python inside a single-quoted shell
/// word: no `'` characters.
macro_rules! guest_namespace_checks_py {
    () => {
        r#"import collections, re

ignorable_ranges = ((0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF))
drop_ignorable = {cp: None for lo, hi in ignorable_ranges for cp in range(lo, hi + 1)}

def fold_key(s):
    # How Linux casefolding directories compare names (NFDICF): drop default
    # ignorables, then canonical caseless matching, NFD(casefold(NFD(s))).
    s = s.translate(drop_ignorable)
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", s).casefold())

def fold_seg(s):
    # ASCII has no ignorables and needs no normalization.
    return s.lower() if s.isascii() else fold_key(s)

fold_budget = [0]
fold_cache = {}
# What is being checked, for the folding budget error: (path or segments, phase).
fold_at = ["", ""]

scalar_facts = {}
non_ascii = re.compile("[^\x00-\x7f]+")

def mark_runs(stream):
    # (leading marks, has a starter, marks after the last starter, run
    # positions summed over marks after the first starter) of one stream.
    flags = [unicodedata.combining(x) != 0 for x in stream]
    lead = 0
    while lead < len(flags) and flags[lead]:
        lead += 1
    if lead == len(flags):
        return (lead, False, 0, 0)
    run = 0
    inner = 0
    for flag in flags[lead:]:
        if flag:
            run += 1
            inner += run
        else:
            run = 0
    return (lead, True, run, inner)

def scalar_fact(ch):
    # Per scalar, once (paid when first seen): the length of the two
    # decomposed streams fold_key orders and their combining-mark runs.
    fact = scalar_facts.get(ch)
    if fact is None:
        fold_budget[0] += 64
        first = unicodedata.normalize("NFD", ch)
        second = unicodedata.normalize("NFD", first.casefold())
        fact = (len(first) + len(second), mark_runs(first), mark_runs(second))
        scalar_facts[ch] = fact
    return fact

def fold_cost(s):
    # Characters to reserve before folding `s`: an upper bound on the work of
    # fold_key as executed. Linear part: the decomposed streams it builds.
    # Quadratic part: each pass orders a stream with an insertion sort, so
    # every combining mark may move past the marks before it in its run. Runs
    # are measured on the per-scalar decomposed stream of each pass (ordering
    # only permutes marks inside a run, so run boundaries are the same as in
    # the real stream); removed ignorables do not end a run; ASCII characters
    # are starters in both streams.
    if s.isascii():
        return len(s)
    cost = 2 * len(s)
    # Common case: every non-ASCII scalar starts with a starter in both
    # streams, so its runs never join the previous scalar and its cost does
    # not depend on its neighbours: sum per distinct scalar.
    simple = 0
    for ch, count in collections.Counter(s).items():
        if ch < "\x80" or ord(ch) in drop_ignorable:
            continue
        length, first, second = scalar_fact(ch)
        if first[0] or second[0] or not first[1] or not second[1]:
            simple = -1
            break
        simple += count * (length + first[3] + second[3])
    if simple >= 0:
        return cost + simple
    run0 = 0
    run1 = 0
    last = 0
    for m in non_ascii.finditer(s):
        if m.start() > last:
            run0 = 0
            run1 = 0
        last = m.end()
        for ch in m.group():
            if ord(ch) in drop_ignorable:
                continue
            length, first, second = scalar_fact(ch)
            cost += length
            lead, starter, trail, inner = first
            cost += lead * run0 + lead * (lead + 1) // 2
            run0 = trail if starter else run0 + lead
            if starter:
                cost += inner
            lead, starter, trail, inner = second
            cost += lead * run1 + lead * (lead + 1) // 2
            run1 = trail if starter else run1 + lead
            if starter:
                cost += inner
    return cost

def fold_cached(s):
    # Invariant: every fold in this unpacker goes through here. Each distinct
    # segment is folded once, paid before folding (and before estimating its
    # cost) from one per-process budget, so no name shape or repetition can
    # make folding work exceed it.
    key = fold_cache.get(s)
    if key is None:
        fold_budget[0] += len(s)
        if fold_budget[0] <= 268435456:
            fold_budget[0] += fold_cost(s)
        if fold_budget[0] > 268435456:
            path, phase = fold_at
            if not isinstance(path, str):
                path = "/".join(path)
            bad(f"name folding{phase} exceeded its work budget (268435456 characters) at {path[:400]!r}, segment {s[:200]!r}")
        key = fold_seg(s)
        fold_cache[s] = key
    return key

def alias_check(root, segs, msg):
    # Invariant: two distinct path prefixes never share a caseless key. A trie
    # of folded segments (folding per segment equals folding the path: nothing
    # composes or folds across "/"), so a path costs O(its length). Returns
    # how many directory prefixes this path saw first.
    fold_at[0] = segs
    fold_at[1] = ""
    node = root
    new_dirs = 0
    last = len(segs) - 1
    for i, seg in enumerate(segs):
        kk = fold_cached(seg)
        nxt = node.get(kk)
        if nxt is None:
            nxt = [seg, {}, False]
            node[kk] = nxt
        elif nxt[0] != seg:
            bad(msg)
        if i < last and not nxt[2]:
            nxt[2] = True
            new_dirs += 1
        node = nxt[1]
    return new_dirs

def verify_chains(symlinks, where):
    # Invariant: no symlink chain resolves above the root, on a filesystem
    # that matches names exactly or caselessly, in at most 40 hops. One walk
    # per link with an exact and a caseless trie cursor: an exact link is
    # followed (with its aliases); a caseless-only match may be the aliased
    # link or a plain directory, so both are walked, the directory after the
    # alias branches (live walks stay within hops x branches). Indexing and
    # walking share one work budget (components and code points), charged
    # before the work, that no target length, hop count, depth or alias
    # branching can exceed.
    max_components = 4194304
    max_chars = 268435456
    work = [0, 0]
    at = [""]
    def charge(components, chars):
        work[0] += components
        work[1] += chars
        if work[0] > max_components or work[1] > max_chars:
            bad(f"symlink chain verification{where} exceeded its work budget ({max_components} path components or {max_chars} characters) at {at[0]!r}")
    keyfs = (lambda s: s, fold_cached)
    tries = (({}, set()), ({}, set()))
    fold_at[1] = where
    for k, v in symlinks.items():
        at[0] = k
        fold_at[0] = k
        charge(1, len(k) + len(v))
        segs = k.split("/")
        # Hashing exact and folded keys; folding is paid in fold_cached.
        charge(2 * len(segs), 2 * len(k))
        for trie, keyf in zip(tries, keyfs):
            node = trie
            for seg in segs:
                kk = keyf(seg)
                nxt = node[0].get(kk)
                if nxt is None:
                    nxt = ({}, set())
                    node[0][kk] = nxt
                node = nxt
            node[1].add(v)
    def push(cur, keyf, seg):
        if cur[1]:
            cur[1] += 1
            return None
        charge(0, len(seg))
        nxt = cur[0][-1][0].get(keyf(seg))
        if nxt is None:
            cur[1] = 1
            return None
        cur[0].append(nxt)
        return nxt[1] or None
    def pop(cur):
        if cur[1]:
            cur[1] -= 1
            return True
        if len(cur[0]) > 1:
            cur[0].pop()
            return True
        return False
    for rel, target in symlinks.items():
        at[0] = rel
        fold_at[0] = rel
        curs = [[[tries[0]], 0], [[tries[1]], 0]]
        charge(1, len(rel))
        for seg in rel.split("/")[:-1]:
            charge(1, 0)
            push(curs[0], keyfs[0], seg)
            push(curs[1], keyfs[1], seg)
        # Scanning a target is paid when it becomes pending.
        charge(1, len(target))
        stack = [(curs, [(target, 0)], 0)]
        while stack:
            curs, frames, hops = stack.pop()
            while frames:
                text, pos = frames[-1]
                cut = text.find("/", pos)
                if cut < 0:
                    seg = text[pos:]
                    frames.pop()
                else:
                    seg = text[pos:cut]
                    if cut + 1 >= len(text):
                        frames.pop()
                    else:
                        frames[-1] = (text, cut + 1)
                charge(1, 0)
                if seg in ("", "."):
                    continue
                if seg == "..":
                    if not (pop(curs[0]) and pop(curs[1])):
                        bad(f"hostile symlink chain{where} escapes destination")
                    continue
                exact = push(curs[0], keyfs[0], seg)
                folded = push(curs[1], keyfs[1], seg)
                if not exact and not folded:
                    continue
                if hops + 1 > 40:
                    bad(f"hostile symlink chain{where} exceeds 40 hops")
                charge(len(exact or ()) + len(folded or ()), 0)
                found = (exact or set()) | (folded or set())
                below = len(stack)
                for t in found:
                    size = len(curs[0][0]) + len(curs[1][0]) + len(frames) + 1
                    charge(size, 8 * size + len(t))
                    branch = [[list(c[0]), c[1]] for c in curs]
                    pop(branch[0])
                    pop(branch[1])
                    stack.append((branch, frames + [(t, 0)], hops + 1))
                if not exact:
                    charge(len(found) + 1, 0)
                    stack.insert(below, (curs, frames, hops))
                break
"#
    };
}

/// Hardened guest unpacker & atomic publisher for `worktree` and `none` pushes.
///
/// Security properties:
/// - Bounds total decompressed gzip input BEFORE `tarfile` parses metadata.
/// - Drains and verifies the complete gzip CRC32/ISIZE footer and transport EOF.
/// - Rejects absolute paths, `..`, backslashes, colons/drive prefixes, NULs,
///   case-insensitive collisions, hard links, devices, FIFOs, and direct or
///   chained symlink escapes (exact-case and case-folded).
/// - Streams directly through a bounded single-member `zlib` gzip decoder
///   (`wbits = 16 + MAX_WBITS`) and a pure-Python USTAR/PAX/GNU tar reader
///   (capping PAX/GNU metadata BEFORE reading it, enforcing strict 2-zero-block
///   EOF + zero-only padding, verifying single-member CRC32/ISIZE with zero
///   trailing bytes, counting synthesized parent directories against the entry
///   cap, and checking Unicode NFC+casefold component aliases).
/// - Publishes via `parent_fd` + `renameat2(..., RENAME_EXCHANGE)` on Linux
///   (kill-safe atomic swap with zero gap) with signal-protected rollback fallback.
const PUSH_TAR_SCRIPT: &str = concat!(
    r#"exec python3 -I -c '
import ctypes, errno, os, shutil, signal, stat, sys, tempfile, unicodedata, zlib

raw_dest = sys.argv[1]
max_bytes = int(sys.argv[2])
max_entries = 200000
max_ext_hdr = 65536
max_path_len = 4096
max_depth = 64
non_payload_cap = min(max(16 * 1024 * 1024, max_entries * 1024), 256 * 1024 * 1024)
decompressed_cap = max_bytes + non_payload_cap
max_trailing = 65536

def bad(msg, code=1):
    sys.stderr.write("wssp-push: " + msg + "\n")
    sys.exit(code)

home = os.environ.get("HOME", "")
if raw_dest.startswith("~/"):
    if not home:
        bad("HOME is not set", 2)
    rest = raw_dest[2:]
    if not rest or rest.startswith("/"):
        bad("invalid destination path after ~/", 2)
    dest = os.path.join(home, rest)
elif raw_dest.startswith("/"):
    dest = raw_dest
else:
    bad("destination must be an absolute path or start with ~/", 2)

dest = os.path.normpath(dest)
if not dest or dest == "/" or (home and dest == os.path.normpath(home)):
    bad("refusing to replace root or HOME", 2)

parent = os.path.dirname(dest)
dest_name = os.path.basename(dest)
if not dest_name or dest_name in (".", ".."):
    bad("invalid destination path", 2)

os.makedirs(parent, exist_ok=True)
real_parent = os.path.realpath(parent)
real_dest = os.path.normpath(os.path.join(real_parent, dest_name))
real_home = os.path.realpath(home) if home and os.path.exists(home) else (os.path.normpath(home) if home else "")
if real_dest == "/" or (real_home and real_dest == real_home):
    bad("refusing to replace root or HOME", 2)
root_st = os.stat("/")
home_st = os.stat(home) if home and os.path.exists(home) else None
parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
stage = None
stage_name = None

def cleanup():
    if stage is not None and os.path.exists(stage):
        shutil.rmtree(stage, ignore_errors=True)

def on_sig(signum, _frame):
    cleanup()
    sys.exit(128 + signum)

for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
    signal.signal(sig, on_sig)

def check_dest_slot():
    try:
        st = os.stat(dest_name, dir_fd=parent_fd, follow_symlinks=False)
        if os.path.samestat(st, root_st) or (home_st is not None and os.path.samestat(st, home_st)):
            bad("refusing to replace root or HOME", 2)
        if stat.S_ISLNK(st.st_mode):
            bad(f"refusing to replace symlink {dest}")
        if not stat.S_ISDIR(st.st_mode):
            bad(f"destination {dest} exists and is not a directory")
        return True
    except FileNotFoundError:
        return False

check_dest_slot()
stage = tempfile.mkdtemp(prefix=".wssp-push-", dir=parent)
stage_name = os.path.basename(stage)

class SingleMemberGzipReader:
    def __init__(self, raw, limit):
        self.raw = raw
        self.limit = limit
        self.total = 0
        self.dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        self.buf = bytearray()
    def read(self, n=65536):
        while not self.buf:
            if self.dec.eof:
                return b""
            if self.dec.unconsumed_tail:
                out = self.dec.decompress(self.dec.unconsumed_tail, max(n, 1))
            else:
                chunk = self.raw.read(65536)
                if not chunk:
                    out = self.dec.flush()
                    if not self.dec.eof:
                        bad("truncated gzip stream")
                else:
                    out = self.dec.decompress(chunk, max(n, 1))
            if out:
                self.total += len(out)
                if self.total > self.limit:
                    bad(f"archive exceeds decompressed safety limit ({self.limit} bytes)", 9)
                self.buf.extend(out)
        take = min(n, len(self.buf))
        res = bytes(self.buf[:take])
        del self.buf[:take]
        return res
    def finish(self, max_zero_pad):
        trailing = 0
        while True:
            chunk = self.read(65536)
            if not chunk:
                break
            if any(chunk):
                bad("archive contains non-zero trailing data after tar EOF")
            trailing += len(chunk)
            if trailing > max_zero_pad:
                bad("archive contains excessive trailing data after EOF", 9)
        if not self.dec.eof:
            bad("truncated gzip stream (missing trailer)")
        if self.dec.unused_data or self.raw.read(1):
            bad("trailing data or extra gzip member after single gzip stream")

def read_exact(r, n):
    out = bytearray()
    while len(out) < n:
        chunk = r.read(n - len(out))
        if not chunk:
            bad("unexpected EOF in tar stream")
        out.extend(chunk)
    return bytes(out)

def read_block(r):
    out = bytearray()
    while len(out) < 512:
        chunk = r.read(512 - len(out))
        if not chunk:
            if not out:
                return None
            bad("truncated tar header block")
        out.extend(chunk)
    return bytes(out)

def parse_num(field):
    if field and (field[0] & 0x80):
        if field[0] & 0x40:
            bad("negative binary tar field")
        val = field[0] & 0x7F
        for b in field[1:]:
            val = (val << 8) | b
        if val > (1 << 63) - 1:
            bad("tar numeric field overflow")
        return val
    s = field.split(b"\0", 1)[0].strip()
    if not s:
        return 0
    try:
        return int(s, 8)
    except ValueError:
        bad("invalid octal tar field")

def verify_csum(hdr):
    exp = parse_num(hdr[148:156])
    unsigned = 0
    signed = 0
    for i, b in enumerate(hdr):
        v = 32 if 148 <= i < 156 else b
        unsigned += v
        signed += v - 256 if v >= 128 else v
    if exp != unsigned and exp != signed:
        bad("corrupt tar header checksum")

def parse_pax(data, target):
    pos = 0
    n = len(data)
    while pos < n:
        sp = data.find(b" ", pos)
        if sp < 0:
            bad("malformed PAX record")
        try:
            rec_len = int(data[pos:sp].decode("ascii"))
        except Exception:
            bad("invalid PAX record length")
        if rec_len < (sp - pos) + 2 or pos + rec_len > n:
            bad("truncated PAX record")
        rec = data[sp + 1 : pos + rec_len]
        if not rec.endswith(b"\n"):
            bad("PAX record missing newline")
        rec = rec[:-1]
        eq = rec.find(b"=")
        if eq >= 0:
            k = rec[:eq].decode("utf-8", "strict")
            v = rec[eq + 1 :].decode("utf-8", "strict")
            if k in ("path", "linkpath"):
                target[k] = v
            elif k == "size":
                target["size"] = int(v)
        pos += rec_len

def skip_pad(r, size):
    rem = size % 512
    if rem:
        read_exact(r, 512 - rem)


def clean_rel(raw, allow_root=False):
    if len(raw) > max_path_len:
        bad("hostile archive path exceeds length limit")
    if "\0" in raw or "\\" in raw:
        bad("hostile archive path")
    if raw.startswith("/"):
        bad("hostile archive path (absolute)")
    parts = []
    for seg in raw.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            bad("hostile archive path (.. traversal)")
        if ":" in seg:
            bad("hostile archive path (colon/drive prefix)")
        parts.append(seg)
        if len(parts) > max_depth:
            bad("hostile archive path exceeds depth limit")
    if not parts:
        if allow_root:
            return ""
        bad("hostile archive path (empty)")
    return "/".join(parts)

def check_aliases(folded, rel):
    alias_check(folded, rel.split("/"), "hostile archive path collides case-insensitively or by Unicode normalization")

def check_symlink_target(rel, target):
    if not target or len(target) > max_path_len or "\0" in target or "\\" in target:
        bad("hostile symlink target")
    if target.startswith("/") or ":" in target:
        bad("hostile symlink (absolute or drive-prefixed target)")
    depth = rel.count("/")
    for seg in target.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if depth == 0:
                bad("hostile symlink escapes destination")
            depth -= 1
        else:
            depth += 1

"#,
    guest_namespace_checks_py!(),
    r#"
def try_renameat2_exchange(pfd, a_name, b_name):
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        fn = libc.renameat2
    except AttributeError:
        return None
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    rc = fn(pfd, os.fsencode(a_name), pfd, os.fsencode(b_name), 2)
    if rc == 0:
        return True
    err = ctypes.get_errno()
    if err in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP):
        return None
    raise OSError(err, os.strerror(err))

def publish_atomic():
    global stage
    exists = check_dest_slot()
    if not exists:
        try:
            os.rename(stage_name, dest_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            stage = None
            return
        except OSError as e:
            if e.errno not in (errno.EEXIST, errno.ENOTEMPTY):
                raise
            exists = check_dest_slot()
    if try_renameat2_exchange(parent_fd, stage_name, dest_name) is True:
        old_dir = stage
        stage = None
        shutil.rmtree(old_dir, ignore_errors=True)
        return
    bak_dir = tempfile.mkdtemp(prefix=".wssp-push-old-", dir=parent)
    bak_name = os.path.basename(bak_dir)
    bak_fd = os.open(bak_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    masked = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}
    moved_old = False
    try:
        if hasattr(signal, "pthread_sigmask"):
            signal.pthread_sigmask(signal.SIG_BLOCK, masked)
        os.rename(dest_name, "prev", src_dir_fd=parent_fd, dst_dir_fd=bak_fd)
        moved_old = True
        os.rename(stage_name, dest_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        stage = None
        moved_old = False
    except BaseException:
        if moved_old:
            try:
                os.rename("prev", dest_name, src_dir_fd=bak_fd, dst_dir_fd=parent_fd)
            except BaseException:
                pass
        raise
    finally:
        os.close(bak_fd)
        if hasattr(signal, "pthread_sigmask"):
            signal.pthread_sigmask(signal.SIG_UNBLOCK, masked)
        if not moved_old:
            shutil.rmtree(bak_dir, ignore_errors=True)

total_bytes = 0
entries = 0
symlinks = {}
folded_paths = {}
created_dirs = set()
staged_entries = set()
dir_modes = []

def safe_path(rel):
    global entries
    cur = stage
    prefix = ""
    parts = rel.split("/")
    for i, part in enumerate(parts):
        cur = os.path.join(cur, part)
        prefix = part if not prefix else prefix + "/" + part
        if i + 1 < len(parts):
            try:
                st = os.lstat(cur)
                if stat.S_ISLNK(st.st_mode):
                    bad("hostile archive path traverses symlink")
                if not stat.S_ISDIR(st.st_mode):
                    bad("archive path crosses non-directory")
                if prefix not in created_dirs:
                    bad("hostile archive path collides with aliased directory")
            except FileNotFoundError:
                entries += 1
                if entries > max_entries:
                    bad(f"archive exceeds {max_entries}-entry limit", 9)
                os.mkdir(cur, 0o755)
                created_dirs.add(prefix)
    return cur

try:
    bounded = SingleMemberGzipReader(sys.stdin.buffer, decompressed_cap)
    non_payload = 0
    global_pax = {}
    next_pax = {}
    gnu_name = None
    gnu_link = None
    saw_any = False
    zero_blocks = 0
    try:
        while True:
            hdr = read_block(bounded)
            if hdr is None:
                if not saw_any:
                    bad("empty tar stream")
                if zero_blocks < 2:
                    bad("unexpected EOF in tar stream (missing zero blocks)")
                break
            saw_any = True
            non_payload += 512
            if non_payload > non_payload_cap:
                bad("archive metadata exceeds safety limit", 9)
            if hdr == b"\0" * 512:
                zero_blocks += 1
                if zero_blocks >= 2:
                    break
                continue
            if zero_blocks > 0:
                bad("corrupt tar stream: single zero block before header")
            verify_csum(hdr)
            tf = hdr[156:157]
            usize = parse_num(hdr[124:136])
            if tf in (b"x", b"g", b"L", b"K"):
                if usize > max_ext_hdr:
                    bad("extended tar header exceeds 64 KiB safety limit", 9)
                non_payload += usize
                if non_payload > non_payload_cap:
                    bad("archive metadata exceeds safety limit", 9)
                payload = read_exact(bounded, usize)
                skip_pad(bounded, usize)
                if tf == b"x":
                    parse_pax(payload, next_pax)
                elif tf == b"g":
                    parse_pax(payload, global_pax)
                elif tf == b"L":
                    raw = payload[:-1] if payload.endswith(b"\0") else payload
                    if b"\0" in raw:
                        bad("NUL in GNU longname")
                    gnu_name = raw.decode("utf-8", "strict")
                elif tf == b"K":
                    raw = payload[:-1] if payload.endswith(b"\0") else payload
                    if b"\0" in raw:
                        bad("NUL in GNU longlink")
                    gnu_link = raw.decode("utf-8", "strict")
                continue

            entries += 1
            if entries > max_entries:
                bad(f"archive exceeds {max_entries}-entry limit", 9)
            mode = parse_num(hdr[100:108])
            size = next_pax.get("size", global_pax.get("size", usize))
            # Global PAX values reused by every later entry count against the
            # metadata cap each time, as the client counts them on pull.
            inherited = 0
            if "path" in next_pax:
                raw_name = next_pax["path"]
            elif gnu_name is not None:
                raw_name = gnu_name
            elif "path" in global_pax:
                raw_name = global_pax["path"]
                inherited += len(raw_name.encode("utf-8"))
            else:
                npart = hdr[0:100].split(b"\0", 1)[0].decode("utf-8", "strict")
                ppart = hdr[345:500].split(b"\0", 1)[0].decode("utf-8", "strict") if hdr[257:263] == b"ustar\0" else ""
                raw_name = f"{ppart}/{npart}" if ppart and npart else (ppart or npart)
            if "linkpath" in next_pax:
                raw_link = next_pax["linkpath"]
            elif gnu_link is not None:
                raw_link = gnu_link
            elif "linkpath" in global_pax:
                raw_link = global_pax["linkpath"]
                inherited += len(raw_link.encode("utf-8"))
            else:
                raw_link = hdr[157:257].split(b"\0", 1)[0].decode("utf-8", "strict")
            next_pax = {}
            gnu_name = None
            gnu_link = None
            non_payload += inherited
            if non_payload > non_payload_cap:
                bad("archive metadata exceeds safety limit (global PAX values repeated across entries)", 9)

            if tf in (b"0", b"\0"):
                rel = clean_rel(raw_name, False)
                check_aliases(folded_paths, rel)
                if size < 0 or total_bytes + size > max_bytes:
                    bad(f"archive exceeds {max_bytes}-byte limit", 9)
                dst = safe_path(rel)
                try:
                    st = os.lstat(dst)
                    if stat.S_ISLNK(st.st_mode) or stat.S_ISDIR(st.st_mode) or rel not in staged_entries:
                        bad("hostile archive entry collides with existing entry")
                    os.unlink(dst)
                except FileNotFoundError:
                    pass
                fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "wb") as out:
                    rem = size
                    while rem > 0:
                        chunk = bounded.read(min(65536, rem))
                        if not chunk:
                            bad("unexpected EOF in file entry")
                        total_bytes += len(chunk)
                        if total_bytes > max_bytes:
                            bad(f"archive exceeds {max_bytes}-byte limit", 9)
                        out.write(chunk)
                        rem -= len(chunk)
                os.chmod(dst, mode & 0o777)
                skip_pad(bounded, size)
                staged_entries.add(rel)
            elif tf == b"5":
                if size != 0:
                    bad("hostile directory with payload")
                rel = clean_rel(raw_name, True)
                if rel:
                    check_aliases(folded_paths, rel)
                    dst = safe_path(rel)
                    try:
                        st = os.lstat(dst)
                        if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode) or rel not in created_dirs:
                            bad("hostile directory collides with existing entry")
                    except FileNotFoundError:
                        os.mkdir(dst, 0o755)
                        created_dirs.add(rel)
                    dir_modes.append((dst, (mode & 0o777) | 0o700))
                    staged_entries.add(rel)
            elif tf == b"2":
                if size != 0:
                    bad("hostile symlink with payload")
                rel = clean_rel(raw_name, False)
                check_aliases(folded_paths, rel)
                check_symlink_target(rel, raw_link)
                dst = safe_path(rel)
                try:
                    os.lstat(dst)
                    bad("hostile symlink collides with existing entry")
                except FileNotFoundError:
                    pass
                os.symlink(raw_link, dst)
                symlinks[rel] = raw_link
                staged_entries.add(rel)
            elif tf == b"1":
                bad("hostile archive entry (hard link)")
            elif tf in (b"3", b"4"):
                bad("hostile archive entry (device file)")
            elif tf == b"6":
                bad("hostile archive entry (FIFO)")
            else:
                bad("unsupported archive entry type")

        bounded.finish(max_trailing)
    except (EOFError, UnicodeDecodeError, ValueError, zlib.error, OSError) as e:
        bad(f"invalid archive: {e}")

    verify_chains(symlinks, "")
    for dst_dir, mode in reversed(dir_modes):
        os.chmod(dst_dir, mode)

    publish_atomic()
    sys.stdout.write(f"WSSP_PUSH_OK {dest}\n")
    sys.stdout.flush()
finally:
    cleanup()
    os.close(parent_fd)
' "$1" "$2"
"#
);

/// Hardened guest unpacker, streaming git import (`index-pack --max-input-size`,
/// `fetch.unpackLimit=1`), pre-checkout git tree validator, and atomic
/// publisher for `--git exact` pushes.
const PUSH_EXACT_SCRIPT: &str = concat!(
    r#"exec python3 -I -c '
import ctypes, errno, os, resource, shutil, signal, stat, subprocess, sys, tempfile, unicodedata, zlib

raw_dest, expected_tree, has_bundle, base_ref, branch, obj_fmt, origin_ref, max_bytes_s = sys.argv[1:9]
max_bytes = int(max_bytes_s)
max_entries = 200000
max_ext_hdr = 65536
max_path_len = 4096
max_depth = 64
max_trailing = 65536
decompressed_cap = max_bytes + 4 * 1024 * 1024
object_store_cap = max(max_bytes * 2 + 16 * 1024 * 1024, 64 * 1024 * 1024)
fsize_cap = max(max_bytes, 16 * 1024 * 1024)

def bad(msg, code=1):
    sys.stderr.write("wssp-push: " + msg + "\n")
    sys.exit(code)

home = os.environ.get("HOME", "")
if raw_dest.startswith("~/"):
    if not home:
        bad("HOME is not set", 2)
    rest = raw_dest[2:]
    if not rest or rest.startswith("/"):
        bad("invalid destination path after ~/", 2)
    dest = os.path.join(home, rest)
elif raw_dest.startswith("/"):
    dest = raw_dest
else:
    bad("destination must be an absolute path or start with ~/", 2)

dest = os.path.normpath(dest)
if not dest or dest == "/" or (home and dest == os.path.normpath(home)):
    bad("refusing to replace root or HOME", 2)

parent = os.path.dirname(dest)
dest_name = os.path.basename(dest)
if not dest_name or dest_name in (".", ".."):
    bad("invalid destination path", 2)

if not shutil.which("git"):
    bad("git is not installed in the sandbox")

os.makedirs(parent, exist_ok=True)
real_parent = os.path.realpath(parent)
real_dest = os.path.normpath(os.path.join(real_parent, dest_name))
real_home = os.path.realpath(home) if home and os.path.exists(home) else (os.path.normpath(home) if home else "")
if real_dest == "/" or (real_home and real_dest == real_home):
    bad("refusing to replace root or HOME", 2)
root_st = os.stat("/")
home_st = os.stat(home) if home and os.path.exists(home) else None
parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
xfer = None
stage = None
stage_name = None

def cleanup():
    for d in (xfer, stage):
        if d is not None and os.path.exists(d):
            shutil.rmtree(d, ignore_errors=True)

def on_sig(signum, _frame):
    cleanup()
    sys.exit(128 + signum)

for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
    signal.signal(sig, on_sig)

def check_dest_slot():
    try:
        st = os.stat(dest_name, dir_fd=parent_fd, follow_symlinks=False)
        if os.path.samestat(st, root_st) or (home_st is not None and os.path.samestat(st, home_st)):
            bad("refusing to replace root or HOME", 2)
        if stat.S_ISLNK(st.st_mode):
            bad(f"refusing to replace symlink {dest}")
        if not stat.S_ISDIR(st.st_mode):
            bad(f"destination {dest} exists and is not a directory")
        return True
    except FileNotFoundError:
        return False

check_dest_slot()
xfer = tempfile.mkdtemp(prefix=".wssp-push-xfer-", dir=parent)
stage = tempfile.mkdtemp(prefix=".wssp-push-", dir=parent)
stage_name = os.path.basename(stage)

class SingleMemberGzipReader:
    def __init__(self, raw, limit):
        self.raw = raw
        self.limit = limit
        self.total = 0
        self.dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        self.buf = bytearray()
    def read(self, n=65536):
        while not self.buf:
            if self.dec.eof:
                return b""
            if self.dec.unconsumed_tail:
                out = self.dec.decompress(self.dec.unconsumed_tail, max(n, 1))
            else:
                chunk = self.raw.read(65536)
                if not chunk:
                    out = self.dec.flush()
                    if not self.dec.eof:
                        bad("truncated gzip stream")
                else:
                    out = self.dec.decompress(chunk, max(n, 1))
            if out:
                self.total += len(out)
                if self.total > self.limit:
                    bad(f"archive exceeds decompressed safety limit ({self.limit} bytes)", 9)
                self.buf.extend(out)
        take = min(n, len(self.buf))
        res = bytes(self.buf[:take])
        del self.buf[:take]
        return res
    def finish(self, max_zero_pad):
        trailing = 0
        while True:
            chunk = self.read(65536)
            if not chunk:
                break
            if any(chunk):
                bad("archive contains non-zero trailing data after tar EOF")
            trailing += len(chunk)
            if trailing > max_zero_pad:
                bad("archive contains excessive trailing data after EOF", 9)
        if not self.dec.eof:
            bad("truncated gzip stream (missing trailer)")
        if self.dec.unused_data or self.raw.read(1):
            bad("trailing data or extra gzip member after single gzip stream")

def read_exact(r, n):
    out = bytearray()
    while len(out) < n:
        chunk = r.read(n - len(out))
        if not chunk:
            bad("unexpected EOF in tar stream")
        out.extend(chunk)
    return bytes(out)

def read_block(r):
    out = bytearray()
    while len(out) < 512:
        chunk = r.read(512 - len(out))
        if not chunk:
            if not out:
                return None
            bad("truncated tar header block")
        out.extend(chunk)
    return bytes(out)

def parse_num(field):
    if field and (field[0] & 0x80):
        if field[0] & 0x40:
            bad("negative binary tar field")
        val = field[0] & 0x7F
        for b in field[1:]:
            val = (val << 8) | b
        if val > (1 << 63) - 1:
            bad("tar numeric field overflow")
        return val
    s = field.split(b"\0", 1)[0].strip()
    if not s:
        return 0
    try:
        return int(s, 8)
    except ValueError:
        bad("invalid octal tar field")

def verify_csum(hdr):
    exp = parse_num(hdr[148:156])
    unsigned = 0
    signed = 0
    for i, b in enumerate(hdr):
        v = 32 if 148 <= i < 156 else b
        unsigned += v
        signed += v - 256 if v >= 128 else v
    if exp != unsigned and exp != signed:
        bad("corrupt tar header checksum")

def parse_pax(data, target):
    pos = 0
    n = len(data)
    while pos < n:
        sp = data.find(b" ", pos)
        if sp < 0:
            bad("malformed PAX record")
        rec_len = int(data[pos:sp].decode("ascii"))
        if rec_len < (sp - pos) + 2 or pos + rec_len > n:
            bad("truncated PAX record")
        rec = data[sp + 1 : pos + rec_len]
        if not rec.endswith(b"\n"):
            bad("PAX record missing newline")
        rec = rec[:-1]
        eq = rec.find(b"=")
        if eq >= 0:
            k = rec[:eq].decode("utf-8", "strict")
            v = rec[eq + 1 :].decode("utf-8", "strict")
            if k == "path":
                target["path"] = v
            elif k == "size":
                target["size"] = int(v)
        pos += rec_len

def skip_pad(r, size):
    rem = size % 512
    if rem:
        read_exact(r, 512 - rem)


def limit_fsize():
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
        lim = fsize_cap if hard == resource.RLIM_INFINITY else min(fsize_cap, hard)
        resource.setrlimit(resource.RLIMIT_FSIZE, (lim, hard))
    except Exception:
        pass

def git_base_cmd(args):
    return [
        "git",
        "-c", "core.autocrlf=false",
        "-c", "core.hooksPath=/dev/null",
        "-c", "fetch.unpackLimit=1",
        "-c", "transfer.unpackLimit=1",
        "-C", stage,
    ] + args

def git_env(env_extra=None):
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    if env_extra:
        env.update(env_extra)
    return env

def git_run(args, stdin_file=None, check=True, env_extra=None):
    p = subprocess.run(git_base_cmd(args), stdin=stdin_file, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=git_env(env_extra), preexec_fn=limit_fsize)
    if check and p.returncode != 0:
        msg = p.stderr.decode("utf-8", "replace").strip()
        code = 9 if ("max-input-size" in msg or "exceeds" in msg or p.returncode == -signal.SIGXFSZ) else 1
        bad(f"git {args[0]} failed: {msg}", code)
    return p

def read_bounded_blob(oid, cap):
    proc = subprocess.Popen(git_base_cmd(["cat-file", "blob", oid]), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=git_env(), preexec_fn=limit_fsize)
    try:
        data = proc.stdout.read(cap + 1)
        if len(data) > cap:
            proc.kill()
            proc.wait()
            bad("symlink target too long in git tree")
        rest = proc.stderr.read(4096)
        rc = proc.wait()
        if rc != 0:
            msg = rest.decode("utf-8", "replace").strip()
            bad(f"git cat-file failed: {msg}")
        return data
    except BaseException:
        proc.kill()
        proc.wait()
        raise

"#,
    guest_namespace_checks_py!(),
    r#"
def validate_tree_before_checkout():
    # Stream git ls-tree incrementally BEFORE checking out any file so huge
    # object graphs cannot exhaust guest RAM before entry/depth/size limits fire.
    proc = subprocess.Popen(git_base_cmd(["ls-tree", "-r", "-z", "-l", expected_tree]), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=git_env(), preexec_fn=limit_fsize)
    checkout_bytes = 0
    entry_count = 0
    symlinks = {}
    folded = {}
    max_rec_len = max_path_len + 256
    buf = bytearray()
    try:
        while True:
            chunk = proc.stdout.read(65536)
            if not chunk:
                break
            buf.extend(chunk)
            while True:
                nul = buf.find(b"\0")
                if nul < 0:
                    if len(buf) > max_rec_len:
                        proc.kill()
                        bad("git ls-tree record exceeds path length limit")
                    break
                rec = bytes(buf[:nul])
                del buf[: nul + 1]
                if not rec:
                    continue
                if len(rec) > max_rec_len:
                    proc.kill()
                    bad("git ls-tree record exceeds path length limit")
                entry_count += 1
                if entry_count > max_entries:
                    proc.kill()
                    bad(f"git tree exceeds {max_entries}-entry limit", 9)
                tab = rec.find(b"\t")
                if tab < 0:
                    proc.kill()
                    bad("malformed git ls-tree output")
                meta = rec[:tab].decode("ascii", errors="strict").split()
                if len(meta) < 4:
                    proc.kill()
                    bad("malformed git ls-tree metadata")
                mode, obj_type, oid, size_s = meta[0], meta[1], meta[2], meta[3]
                try:
                    rel = rec[tab + 1 :].decode("utf-8", errors="strict")
                except UnicodeDecodeError:
                    proc.kill()
                    bad("non-UTF-8 path in git tree")
                if len(rel) > max_path_len or "\0" in rel or "\\" in rel or rel.startswith("/"):
                    proc.kill()
                    bad("hostile path in git tree")
                segs = rel.split("/")
                if len(segs) > max_depth:
                    proc.kill()
                    bad("git tree path exceeds depth limit")
                for seg in segs:
                    if seg in ("", ".", "..") or ":" in seg:
                        proc.kill()
                        bad("hostile path component in git tree")
                entry_count += alias_check(folded, segs, "git tree contains case-colliding or normalization-colliding paths")
                if entry_count > max_entries:
                    proc.kill()
                    bad(f"git tree exceeds {max_entries}-entry limit (including directories)", 9)
                sz = 0
                if obj_type == "blob" and size_s != "-":
                    sz = int(size_s)
                    checkout_bytes += sz
                    if checkout_bytes > max_bytes:
                        proc.kill()
                        bad(f"git checkout size exceeds {max_bytes}-byte limit", 9)
                if mode == "120000":
                    if sz > max_path_len:
                        proc.kill()
                        bad("symlink target exceeds length limit in git tree")
                    blob = read_bounded_blob(oid, max_path_len)
                    try:
                        target = blob.decode("utf-8", errors="strict")
                    except UnicodeDecodeError:
                        proc.kill()
                        bad("non-UTF-8 symlink target in git tree")
                    if not target or "\0" in target or "\\" in target or target.startswith("/") or ":" in target:
                        proc.kill()
                        bad("hostile symlink target in git tree")
                    depth = rel.count("/")
                    for seg in target.split("/"):
                        if seg in ("", "."):
                            continue
                        if seg == "..":
                            if depth == 0:
                                proc.kill()
                                bad("hostile symlink in git tree escapes destination")
                            depth -= 1
                        else:
                            depth += 1
                    symlinks[rel] = target
        if buf:
            proc.kill()
            bad("truncated git ls-tree record")
        err_msg = proc.stderr.read(4096)
        rc = proc.wait()
        if rc != 0:
            msg = err_msg.decode("utf-8", "replace").strip()
            bad(f"git ls-tree failed: {msg}")
    except BaseException:
        proc.kill()
        proc.wait()
        raise

    verify_chains(symlinks, " in git tree")

def check_object_store_budget():
    proc = subprocess.Popen(git_base_cmd(["cat-file", "--batch-check=%(objectsize)", "--batch-all-objects"]), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=git_env(), preexec_fn=limit_fsize)
    total_obj = 0
    try:
        for line in proc.stdout:
            line = line.strip()
            if line:
                total_obj += int(line)
                if total_obj > object_store_cap:
                    proc.kill()
                    bad(f"expanded git object store exceeds safety limit ({object_store_cap} bytes)", 9)
        err_msg = proc.stderr.read(4096)
        rc = proc.wait()
        if rc != 0:
            msg = err_msg.decode("utf-8", "replace").strip()
            bad(f"git cat-file failed: {msg}")
    except BaseException:
        proc.kill()
        proc.wait()
        raise

def try_renameat2_exchange(pfd, a_name, b_name):
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        fn = libc.renameat2
    except AttributeError:
        return None
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    rc = fn(pfd, os.fsencode(a_name), pfd, os.fsencode(b_name), 2)
    if rc == 0:
        return True
    err = ctypes.get_errno()
    if err in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP):
        return None
    raise OSError(err, os.strerror(err))

def publish_atomic():
    global stage
    exists = check_dest_slot()
    if not exists:
        try:
            os.rename(stage_name, dest_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            stage = None
            return
        except OSError as e:
            if e.errno not in (errno.EEXIST, errno.ENOTEMPTY):
                raise
            exists = check_dest_slot()
    if try_renameat2_exchange(parent_fd, stage_name, dest_name) is True:
        old_dir = stage
        stage = None
        shutil.rmtree(old_dir, ignore_errors=True)
        return
    bak_dir = tempfile.mkdtemp(prefix=".wssp-push-old-", dir=parent)
    bak_name = os.path.basename(bak_dir)
    bak_fd = os.open(bak_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    masked = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}
    moved_old = False
    try:
        if hasattr(signal, "pthread_sigmask"):
            signal.pthread_sigmask(signal.SIG_BLOCK, masked)
        os.rename(dest_name, "prev", src_dir_fd=parent_fd, dst_dir_fd=bak_fd)
        moved_old = True
        os.rename(stage_name, dest_name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        stage = None
        moved_old = False
    except BaseException:
        if moved_old:
            try:
                os.rename("prev", dest_name, src_dir_fd=bak_fd, dst_dir_fd=parent_fd)
            except BaseException:
                pass
        raise
    finally:
        os.close(bak_fd)
        if hasattr(signal, "pthread_sigmask"):
            signal.pthread_sigmask(signal.SIG_UNBLOCK, masked)
        if not moved_old:
            shutil.rmtree(bak_dir, ignore_errors=True)

try:
    allowed = {"history.bundle", "tree.pack"}
    seen = set()
    total = 0
    bounded = SingleMemberGzipReader(sys.stdin.buffer, decompressed_cap)
    next_pax = {}
    saw_any = False
    zero_blocks = 0
    try:
        while True:
            hdr = read_block(bounded)
            if hdr is None:
                if not saw_any:
                    bad("empty exact-push archive")
                if zero_blocks < 2:
                    bad("unexpected EOF in exact-push archive")
                break
            saw_any = True
            if hdr == b"\0" * 512:
                zero_blocks += 1
                if zero_blocks >= 2:
                    break
                continue
            if zero_blocks > 0:
                bad("corrupt exact-push tar stream")
            verify_csum(hdr)
            tf = hdr[156:157]
            usize = parse_num(hdr[124:136])
            if tf in (b"x", b"g"):
                if usize > max_ext_hdr:
                    bad("extended tar header exceeds 64 KiB safety limit", 9)
                payload = read_exact(bounded, usize)
                skip_pad(bounded, usize)
                parse_pax(payload, next_pax)
                continue
            size = next_pax.get("size", usize)
            raw_name = next_pax.get("path", hdr[0:100].split(b"\0", 1)[0].decode("utf-8", "strict"))
            next_pax = {}
            name = raw_name.lstrip("./")
            if tf not in (b"0", b"\0") or name not in allowed or name in seen:
                bad("unexpected exact-push archive entry")
            if size < 0 or total + size > max_bytes:
                bad(f"archive exceeds {max_bytes}-byte limit", 9)
            seen.add(name)
            dst = os.path.join(xfer, name)
            fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as out:
                rem = size
                while rem > 0:
                    chunk = bounded.read(min(65536, rem))
                    if not chunk:
                        bad("unexpected EOF in exact-push entry")
                    total += len(chunk)
                    if total > max_bytes:
                        bad(f"archive exceeds {max_bytes}-byte limit", 9)
                    out.write(chunk)
                    rem -= len(chunk)
            skip_pad(bounded, size)
        bounded.finish(max_trailing)
    except (EOFError, UnicodeDecodeError, ValueError, zlib.error, OSError) as e:
        bad(f"invalid archive: {e}")

    init_args = ["init", "-q", f"--object-format={obj_fmt}"]
    git_run(init_args)

    base_commit = ""
    bundle_file = os.path.join(xfer, "history.bundle")
    if has_bundle == "1" and os.path.isfile(bundle_file):
        if base_ref:
            git_run(["fetch", "-q", bundle_file, f"+{base_ref}:refs/wssp/base"])
            base_commit = git_run(["rev-parse", "--verify", "-q", "refs/wssp/base^{commit}"]).stdout.decode().strip()
        if origin_ref:
            git_run(["fetch", "-q", bundle_file, f"+{origin_ref}:{origin_ref}"], check=False)
        git_run(["fetch", "-q", bundle_file, "+refs/tags/*:refs/tags/*"], check=False)

    pack_file = os.path.join(xfer, "tree.pack")
    if os.path.isfile(pack_file) and os.path.getsize(pack_file) > 0:
        with open(pack_file, "rb") as pf:
            git_run(["index-pack", "--strict", "--stdin", f"--max-input-size={max_bytes}"], stdin_file=pf)

    # Enforce expanded object-store budget before inspecting/checking out the tree.
    check_object_store_budget()

    cat_t = git_run(["cat-file", "-t", expected_tree], check=False)
    if cat_t.returncode != 0 or cat_t.stdout.decode().strip() != "tree":
        bad(f"tree {expected_tree} missing after unpack", 92)

    # Enforce symlink/path hardening and checkout-byte/entry budgets BEFORE checkout.
    validate_tree_before_checkout()

    commit_env = {
        "GIT_AUTHOR_NAME": "wssp",
        "GIT_AUTHOR_EMAIL": "wssp@local",
        "GIT_COMMITTER_NAME": "wssp",
        "GIT_COMMITTER_EMAIL": "wssp@local",
        "GIT_AUTHOR_DATE": "2000-01-01T00:00:00Z",
        "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z",
    }
    base_tree = ""
    if base_commit:
        base_tree = git_run(["rev-parse", f"{base_commit}^{{tree}}"]).stdout.decode().strip()
    if base_commit and expected_tree == base_tree:
        target_commit = base_commit
    elif base_commit:
        target_commit = git_run(
            ["commit-tree", expected_tree, "-p", base_commit, "-m", f"wssp push {expected_tree}"],
            env_extra=commit_env,
        ).stdout.decode().strip()
    else:
        target_commit = git_run(
            ["commit-tree", expected_tree, "-m", f"wssp push {expected_tree}"],
            env_extra=commit_env,
        ).stdout.decode().strip()

    git_run(["update-ref", f"refs/heads/{branch}", target_commit])
    git_run(["symbolic-ref", "HEAD", f"refs/heads/{branch}"])
    git_run(["update-ref", "-d", "refs/wssp/base"], check=False)
    git_run(["reset", "-q", "--hard", target_commit])
    git_run(["clean", "-ffdxq"])

    actual_tree = git_run(["write-tree"]).stdout.decode().strip()
    head_tree = git_run(["rev-parse", "HEAD^{tree}"]).stdout.decode().strip()
    if actual_tree != expected_tree or head_tree != expected_tree:
        bad(f"tree mismatch: guest {actual_tree} != local {expected_tree}", 92)

    shutil.rmtree(xfer, ignore_errors=True)
    xfer = None

    publish_atomic()
    sys.stdout.write(f"WSSP_PUSH_OK {dest} {actual_tree} {target_commit}\n")
    sys.stdout.flush()
finally:
    cleanup()
    os.close(parent_fd)
' "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$8"
"#
);

const PULL_SCRIPT: &str = r#"set -eu
raw=$1
shift
case "$raw" in
  '~') src="$HOME" ;;
  '~//'*) echo "wssp-pull: invalid path after ~/" >&2; exit 2 ;;
  '~/'*) src="$HOME/${raw#\~/}" ;;
  /*) src="$raw" ;;
  *) echo "wssp-pull: source must be an absolute path or start with ~/" >&2; exit 2 ;;
esac
if [ ! -e "$src" ] && [ ! -L "$src" ]; then
  echo "wssp-pull: path not found: $src" >&2
  exit 3
fi
if [ -d "$src" ]; then
  exec tar -czf - "$@" -C "$src" .
else
  parent=$(dirname "$src")
  base=$(basename "$src")
  exec tar -czf - "$@" -C "$parent" -- "$base"
fi
"#;

pub fn push(args: &PushArgs, quiet: bool) -> Result<()> {
    output::set_json_errors(args.json);
    let started = Instant::now();
    let sandbox = segment(&args.sandbox)?.to_owned();

    let local_dir = resolve_local_source(args.local_dir.as_deref())?;
    let guest_dir = match &args.to {
        Some(to) => validate_guest_dest(to)?,
        None => default_guest_dest(&local_dir),
    };

    let max_bytes = args.max_size.unwrap_or(DEFAULT_PULL_MAX_BYTES);
    let mode = resolve_git_mode(&local_dir, args.git, args.base.as_deref())?;
    let credential = crate::user_state::require_credential()?;

    if mode == GitMode::Exact {
        return push_exact(
            &credential,
            &sandbox,
            &local_dir,
            &guest_dir,
            args.base.as_deref(),
            max_bytes,
            quiet,
            args.json,
            started,
        );
    }

    let worktree_paths = if mode == GitMode::Worktree {
        Some(git::list_worktree_paths(&local_dir)?)
    } else {
        None
    };

    let connection = connect(&credential, &sandbox, Purpose::Push)?;
    let argv = vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        PUSH_TAR_SCRIPT.to_owned(),
        "wssp-push".to_owned(),
        guest_dir.clone(),
        max_bytes.to_string(),
    ];

    let src_dir = local_dir.clone();
    let mut progress = Progress::new("pushing", quiet, args.json);
    let streamed = run_push_stream(connection, argv, &mut progress, move |writer| {
        let enc = GzEncoder::new(writer, Compression::fast());
        let mut tar = TarWriter::new(enc);
        match worktree_paths {
            Some(paths) => archive_git_worktree(&src_dir, &paths, &mut tar)?,
            None => archive_plain_dir(&src_dir, &mut tar)?,
        }
        let (enc, stats) = tar.finish()?;
        let writer = enc.finish().context("finishing gzip stream")?;
        Ok((stats, writer.bytes_written()))
    })?;

    if streamed.outcome != Outcome::Code(0) {
        return Err(remote_push_error(
            streamed.outcome,
            streamed.stderr.as_bytes(),
        ));
    }

    let resolved_dest = parse_push_tar_ok(&streamed.stdout)
        .ok_or_else(|| anyhow::anyhow!("remote push completed without confirmation marker"))?;
    let (stats, compressed_bytes) = streamed.produced;
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    if args.json {
        output::json(&PushReport {
            sandbox,
            local_dir,
            guest_dir: resolved_dest,
            mode: mode.as_str(),
            files: Some(stats.files),
            directories: Some(stats.directories),
            symlinks: Some(stats.symlinks),
            raw_bytes: Some(stats.raw_bytes),
            compressed_bytes,
            tree_id: None,
            commit: None,
            elapsed_ms,
        })
    } else {
        output::line(format!(
            "pushed {} {} ({} compressed, {} raw) to {}",
            stats.files,
            if stats.files == 1 { "file" } else { "files" },
            format_bytes(compressed_bytes),
            format_bytes(stats.raw_bytes),
            output::remote_text(&resolved_dest)
        ))
    }
}

#[allow(clippy::too_many_arguments)]
fn push_exact(
    credential: &crate::user_state::UserCredential,
    sandbox: &str,
    local_dir: &Path,
    guest_dir: &str,
    base: Option<&str>,
    max_bytes: u64,
    quiet: bool,
    json: bool,
    started: Instant,
) -> Result<()> {
    let exact = git::prepare_exact(local_dir, base)?;
    let expected_tree = exact.tree_id.clone();
    let has_bundle = if exact.bundle_path.is_some() {
        "1"
    } else {
        "0"
    };

    let connection = connect(credential, sandbox, Purpose::Push)?;
    let argv = vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        PUSH_EXACT_SCRIPT.to_owned(),
        "wssp-push".to_owned(),
        guest_dir.to_owned(),
        exact.tree_id.clone(),
        has_bundle.to_owned(),
        exact.base_ref.clone(),
        exact.branch.clone(),
        exact.object_format.clone(),
        exact.origin_ref.clone(),
        max_bytes.to_string(),
    ];

    let mut progress = Progress::new("pushing git checkout", quiet, json);
    let streamed = run_push_stream(connection, argv, &mut progress, move |writer| {
        let enc = GzEncoder::new(writer, Compression::fast());
        let mut tar = TarWriter::new(enc);
        if let Some(ref bundle) = exact.bundle_path {
            tar.add_file("history.bundle", bundle, 0o644)?;
        }
        if let Some(ref pack) = exact.pack_path {
            tar.add_file("tree.pack", pack, 0o644)?;
        }
        let (enc, _stats) = tar.finish()?;
        let writer = enc.finish().context("finishing gzip stream")?;
        // Keep `exact` alive until archive streaming finishes so temp files exist.
        let _keep = exact;
        Ok(writer.bytes_written())
    })?;

    if streamed.outcome != Outcome::Code(0) {
        return Err(remote_push_error(
            streamed.outcome,
            streamed.stderr.as_bytes(),
        ));
    }

    let (resolved_dest, guest_tree, commit) =
        parse_push_exact_ok(&streamed.stdout).ok_or_else(|| {
            anyhow::anyhow!("remote exact push completed without verification marker")
        })?;
    if guest_tree != expected_tree {
        bail!(
            "tree id mismatch after unpack: guest reported `{guest_tree}`, expected `{expected_tree}`"
        );
    }

    let compressed_bytes = streamed.produced;
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    if json {
        output::json(&PushReport {
            sandbox: sandbox.to_owned(),
            local_dir: local_dir.to_path_buf(),
            guest_dir: resolved_dest,
            mode: GitMode::Exact.as_str(),
            files: None,
            directories: None,
            symlinks: None,
            raw_bytes: None,
            compressed_bytes,
            tree_id: Some(guest_tree),
            commit: Some(commit),
            elapsed_ms,
        })
    } else {
        output::line(format!(
            "pushed git checkout (tree {}, {} compressed) to {}",
            guest_tree,
            format_bytes(compressed_bytes),
            output::remote_text(&resolved_dest)
        ))
    }
}

pub fn pull(args: &PullArgs, quiet: bool) -> Result<()> {
    output::set_json_errors(args.json);
    let started = Instant::now();
    let sandbox = segment(&args.sandbox)?.to_owned();
    let guest_path = validate_guest_source(&args.guest_path)?;

    let mut exclude_args = Vec::with_capacity(args.exclude.len());
    for pat in &args.exclude {
        if pat.is_empty() || pat.contains('\0') || pat.chars().any(char::is_control) {
            return Err(anyhow::anyhow!(
                "invalid `--exclude` pattern `{}`",
                output::remote_text(pat)
            )
            .context(CodedError::new(ExitCode::Usage)));
        }
        exclude_args.push(format!("--exclude={pat}"));
    }

    let local_dir = args.local_dir.clone().unwrap_or_else(|| PathBuf::from("."));
    // Validate local destination up front before opening a network connection.
    match fs::symlink_metadata(&local_dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err(anyhow::anyhow!(
                "destination `{}` exists and is not a directory",
                local_dir.display()
            )
            .context(CodedError::new(ExitCode::Usage)));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err)
                .with_context(|| format!("inspecting destination `{}`", local_dir.display()));
        }
    }

    let limits = ExtractLimits {
        max_bytes: args.max_size.unwrap_or(DEFAULT_PULL_MAX_BYTES),
        max_entries: DEFAULT_PULL_MAX_ENTRIES,
    };

    let credential = crate::user_state::require_credential()?;
    let connection = connect(&credential, &sandbox, Purpose::Pull)?;
    let mut argv = vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        PULL_SCRIPT.to_owned(),
        "wssp-pull".to_owned(),
        guest_path.clone(),
    ];
    argv.extend(exclude_args);

    let dest_for_thread = local_dir.clone();
    let symlink_fallback = args.symlinks;
    let mut progress = Progress::new("pulling", quiet, args.json);
    let streamed = run_pull_stream(connection, argv, &mut progress, move |reader| {
        let options = archive::ExtractOptions {
            fallback: symlink_fallback,
            ..archive::ExtractOptions::default()
        };
        archive::extract_tar_gz_staged_with(reader, &dest_for_thread, limits, options, |_| {})
    })?;

    // Commit staged files only after the remote command confirmed exit 0.
    let report = streamed.consumed.commit_report()?;
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let resolved_local = fs::canonicalize(&local_dir).unwrap_or(local_dir);
    let out = PullOutput::new(
        sandbox,
        guest_path,
        resolved_local,
        report,
        args.symlinks,
        elapsed_ms,
    );
    // One warning per pull, always on stderr (stdout stays the JSON document).
    if let Some(warning) = &out.warning {
        output::warning_listing(warning)?;
    }
    if args.json {
        output::json(&out.report)
    } else {
        output::line(out.summary_line())
    }
}

// ------------------------------------------------------------ helpers ----

fn resolve_local_source(arg: Option<&Path>) -> Result<PathBuf> {
    let raw = match arg {
        Some(p) => p.to_path_buf(),
        None => std::env::current_dir().context("reading current directory")?,
    };
    let meta = fs::metadata(&raw).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            anyhow::anyhow!("local directory `{}` does not exist", raw.display())
                .context(CodedError::new(ExitCode::Usage))
        } else {
            anyhow::Error::new(err).context(format!("inspecting `{}`", raw.display()))
        }
    })?;
    if !meta.is_dir() {
        return Err(anyhow::anyhow!("`{}` is not a directory", raw.display())
            .context(CodedError::new(ExitCode::Usage)));
    }
    Ok(fs::canonicalize(&raw).unwrap_or(raw))
}

fn resolve_git_mode(
    local_dir: &Path,
    explicit: Option<GitMode>,
    base: Option<&str>,
) -> Result<GitMode> {
    if base.is_some() && explicit != Some(GitMode::Exact) {
        return Err(
            anyhow::anyhow!("`--base` can only be used with `--git exact`")
                .context(CodedError::new(ExitCode::Usage)),
        );
    }
    match explicit {
        Some(GitMode::None) => Ok(GitMode::None),
        Some(GitMode::Worktree) => {
            if git::detect_repo(local_dir, true)?.is_none() {
                return Err(anyhow::anyhow!(
                    "`{}` is not inside a git repository; pass `--git none` to push a plain directory",
                    local_dir.display()
                )
                .context(CodedError::new(ExitCode::Usage)));
            }
            Ok(GitMode::Worktree)
        }
        Some(GitMode::Exact) => {
            let Some(info) = git::detect_repo(local_dir, true)? else {
                return Err(anyhow::anyhow!(
                    "`{}` is not inside a git repository (`--git exact` requires a git repo)",
                    local_dir.display()
                )
                .context(CodedError::new(ExitCode::Usage)));
            };
            if !info.is_root {
                return Err(anyhow::anyhow!(
                    "`--git exact` requires the repository root (`{}`), not a subdirectory",
                    info.toplevel.display()
                )
                .context(CodedError::new(ExitCode::Usage)));
            }
            Ok(GitMode::Exact)
        }
        None => {
            if git::detect_repo(local_dir, false)?.is_some() {
                Ok(GitMode::Worktree)
            } else {
                Ok(GitMode::None)
            }
        }
    }
}

fn default_guest_dest(local_dir: &Path) -> String {
    let name = local_dir
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| {
            !s.is_empty()
                && *s != "."
                && *s != ".."
                && !s.contains('/')
                && !s.contains('\0')
                && !s.chars().any(char::is_control)
        })
        .unwrap_or("workspace");
    format!("~/{name}")
}

/// Validate a guest destination path for `push --to`: must start with `/` or
/// `~/`, contain no NUL/control characters or `..` segments, and not target `/`
/// or `$HOME` itself.
pub fn validate_guest_dest(path: &str) -> Result<String> {
    let cleaned = validate_guest_common(path, false)?;
    if cleaned == "/" || cleaned == "~" || cleaned == "~/" {
        return Err(anyhow::anyhow!(
            "refusing to replace `{}` with `sandbox push`; specify a subdirectory (for example `'~/app'`)",
            output::remote_text(path)
        )
        .context(CodedError::new(ExitCode::Usage)));
    }
    Ok(cleaned)
}

/// Validate a guest source path for `pull`: must start with `/`, `~/`, or be `~`,
/// contain no NUL/control characters or `..` segments, and not be `/`.
pub fn validate_guest_source(path: &str) -> Result<String> {
    let cleaned = validate_guest_common(path, true)?;
    if cleaned == "/" {
        return Err(
            anyhow::anyhow!("refusing to pull `/`; specify a file or subdirectory")
                .context(CodedError::new(ExitCode::Usage)),
        );
    }
    Ok(cleaned)
}

fn validate_guest_common(path: &str, allow_tilde_alone: bool) -> Result<String> {
    if path.is_empty() || path.contains('\0') || path.chars().any(char::is_control) {
        return Err(
            anyhow::anyhow!("invalid guest path `{}`", output::remote_text(path))
                .context(CodedError::new(ExitCode::Usage)),
        );
    }
    let valid_prefix =
        path.starts_with('/') || path.starts_with("~/") || (allow_tilde_alone && path == "~");
    if !valid_prefix || path.starts_with("~//") {
        return Err(anyhow::anyhow!(
            "guest path `{}` must be absolute (`/...`) or start with `~/` (without repeated slashes)",
            output::remote_text(path)
        )
        .context(CodedError::new(ExitCode::Usage)));
    }
    let body = path.strip_prefix("~/").unwrap_or(path);
    if body.split('/').any(|seg| seg == "..") {
        return Err(anyhow::anyhow!(
            "guest path `{}` must not contain `..`",
            output::remote_text(path)
        )
        .context(CodedError::new(ExitCode::Usage)));
    }
    let trimmed = if path == "/" || path == "~" {
        path.to_owned()
    } else {
        path.trim_end_matches('/').to_owned()
    };
    Ok(trimmed)
}

/// Parse a byte size such as `1024`, `50M`, `256MiB`, `2G`, `1GiB`.
/// Validator reasons never repeat the value: clap already quotes it, and the
/// JSON usage error bounds it (`json_usage_message` in `main.rs`).
const NOT_A_SIZE: &str = "is not a valid size: a whole number and an optional unit, e.g. `25M`";

pub fn parse_byte_size(text: &str) -> Result<u64, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("size must not be empty".to_owned());
    }
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (num_str, unit) = text.split_at(split);
    if num_str.is_empty() {
        return Err(NOT_A_SIZE.to_owned());
    }
    let num: u64 = num_str.parse().map_err(|_| NOT_A_SIZE.to_owned())?;
    if num == 0 {
        return Err("size limit must be greater than 0".to_owned());
    }
    let mult: u64 = match unit.to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        _ => {
            return Err("unsupported unit (use B, K/KiB, M/MiB, or G/GiB)".to_owned());
        }
    };
    num.checked_mul(mult)
        .ok_or_else(|| "overflows the maximum byte size".to_owned())
}

fn entry_mode(meta: &fs::Metadata, default_mode: u32) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = default_mode;
        meta.permissions().mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        default_mode
    }
}

fn archive_git_worktree<W: std::io::Write>(
    root: &Path,
    paths: &[String],
    tar: &mut TarWriter<W>,
) -> Result<()> {
    let pinned = archive::SourceRoot::open(root)?;
    for rel in paths {
        let full = root.join(rel);
        let meta = match fs::symlink_metadata(&full) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(err).with_context(|| format!("reading `{}`", full.display()));
            }
        };
        if meta.file_type().is_symlink() {
            let target = pinned.read_symlink(rel)?;
            tar.add_symlink(rel, &target)?;
        } else if meta.is_file() {
            tar.add_file_under(&pinned, rel, entry_mode(&meta, 0o644))?;
        } else if meta.is_dir() {
            tar.add_dir(rel, entry_mode(&meta, 0o755))?;
        }
    }
    Ok(())
}

fn archive_plain_dir<W: std::io::Write>(root: &Path, tar: &mut TarWriter<W>) -> Result<()> {
    let pinned = archive::SourceRoot::open(root)?;
    let mut stack = IgnoreStack::new();
    let pushed = stack
        .push_dir(root, "")
        .with_context(|| format!("reading `{}`", root.join(ignore::IGNORE_FILE).display()))?;
    walk_plain_dir(&pinned, root, "", &mut stack, tar)?;
    if pushed {
        stack.pop();
    }
    Ok(())
}

fn walk_plain_dir<W: std::io::Write>(
    pinned: &archive::SourceRoot,
    dir: &Path,
    prefix: &str,
    stack: &mut IgnoreStack,
    tar: &mut TarWriter<W>,
) -> Result<()> {
    let mut entries = Vec::new();
    for item in
        fs::read_dir(dir).with_context(|| format!("reading directory `{}`", dir.display()))?
    {
        let item = item?;
        entries.push(item.file_name());
    }
    entries.sort();

    for name in entries {
        let Some(name_str) = name.to_str() else {
            bail!("non-UTF-8 file name in `{}`", dir.display());
        };
        let rel = if prefix.is_empty() {
            name_str.to_owned()
        } else {
            format!("{prefix}/{name_str}")
        };
        let full = dir.join(&name);
        let meta = match fs::symlink_metadata(&full) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err).with_context(|| format!("reading `{}`", full.display())),
        };
        let is_dir = meta.is_dir() && !meta.file_type().is_symlink();
        if stack.is_ignored(&rel, is_dir) {
            continue;
        }
        if meta.file_type().is_symlink() {
            let target = pinned.read_symlink(&rel)?;
            tar.add_symlink(&rel, &target)?;
        } else if is_dir {
            tar.add_dir(&rel, entry_mode(&meta, 0o755))?;
            let pushed = stack
                .push_dir(&full, &rel)
                .with_context(|| format!("reading `{}/{}`", rel, ignore::IGNORE_FILE))?;
            walk_plain_dir(pinned, &full, &rel, stack, tar)?;
            if pushed {
                stack.pop();
            }
        } else if meta.is_file() {
            tar.add_file_under(pinned, &rel, entry_mode(&meta, 0o644))?;
        }
    }
    Ok(())
}

fn parse_push_tar_ok(stdout: &str) -> Option<String> {
    stdout.lines().rev().find_map(|line| {
        let dest = line
            .strip_suffix('\r')
            .unwrap_or(line)
            .strip_prefix("WSSP_PUSH_OK ")?;
        (!dest.is_empty() && !dest.chars().any(char::is_control)).then(|| dest.to_owned())
    })
}

fn parse_push_exact_ok(stdout: &str) -> Option<(String, String, String)> {
    stdout.lines().rev().find_map(|line| {
        let rest = line
            .strip_suffix('\r')
            .unwrap_or(line)
            .strip_prefix("WSSP_PUSH_OK ")?;
        let mut parts = rest.rsplitn(3, ' ');
        let commit = parts.next()?;
        let tree = parts.next()?;
        let dest = parts.next()?;
        if dest.is_empty()
            || dest.chars().any(char::is_control)
            || git::validate_object_id(tree).is_err()
            || git::validate_object_id(commit).is_err()
        {
            return None;
        }
        Some((dest.to_owned(), tree.to_owned(), commit.to_owned()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_guest_paths() {
        assert_eq!(
            validate_guest_dest("/home/user/app/").unwrap(),
            "/home/user/app"
        );
        assert_eq!(validate_guest_dest("~/app").unwrap(), "~/app");
        for bad in [
            "", "/", "~", "~/", "~//etc", "~///tmp", "relative", "/a/../b", "~/../x", "/a\nb",
        ] {
            assert!(validate_guest_dest(bad).is_err(), "{bad}");
        }
        assert!(validate_guest_source("~//etc").is_err());
        assert_eq!(validate_guest_source("~").unwrap(), "~");
        assert_eq!(
            validate_guest_source("/var/tmp/out/").unwrap(),
            "/var/tmp/out"
        );
        assert!(validate_guest_source("/").is_err());
        assert!(validate_guest_source("relative/path").is_err());
    }

    #[test]
    fn parses_byte_sizes() {
        assert_eq!(parse_byte_size("512"), Ok(512));
        assert_eq!(parse_byte_size("10K"), Ok(10 * 1024));
        assert_eq!(parse_byte_size("10KiB"), Ok(10 * 1024));
        assert_eq!(parse_byte_size("25M"), Ok(25 * 1024 * 1024));
        assert_eq!(parse_byte_size("2GiB"), Ok(2 * 1024 * 1024 * 1024));
        for bad in ["", "0", "-5M", "10T", "abc"] {
            assert!(parse_byte_size(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parses_push_markers_with_spaces_in_dest() {
        assert_eq!(
            parse_push_tar_ok("WSSP_PUSH_OK /home/user/my app \n"),
            Some("/home/user/my app ".to_owned())
        );
        let tree = "a".repeat(40);
        let commit = "b".repeat(40);
        let line = format!("WSSP_PUSH_OK /home/user/my app  {tree} {commit}\n");
        assert_eq!(
            parse_push_exact_ok(&line),
            Some(("/home/user/my app ".to_owned(), tree, commit))
        );
    }

    #[test]
    fn plain_dir_archive_honors_wsspignore_including_descendant_negation() {
        let src = tempfile::tempdir().unwrap();
        fs::write(
            src.path().join(".wsspignore"),
            "*.log\ndist/\nbuild/**\n!build/keep.txt\n",
        )
        .unwrap();
        fs::write(src.path().join("keep.txt"), "hello").unwrap();
        fs::write(src.path().join("drop.log"), "secret").unwrap();
        fs::create_dir(src.path().join("dist")).unwrap();
        fs::write(src.path().join("dist/bundle.js"), "big").unwrap();
        fs::create_dir(src.path().join("build")).unwrap();
        fs::write(src.path().join("build/drop.o"), "obj").unwrap();
        fs::write(src.path().join("build/keep.txt"), "kept").unwrap();
        fs::create_dir(src.path().join("sub")).unwrap();
        fs::write(src.path().join("sub/nested.txt"), "ok").unwrap();

        let mut buf = Vec::new();
        {
            let enc = GzEncoder::new(&mut buf, Compression::fast());
            let mut tar = TarWriter::new(enc);
            archive_plain_dir(src.path(), &mut tar).unwrap();
            let (enc, _stats) = tar.finish().unwrap();
            enc.finish().unwrap();
        }

        let dst = tempfile::tempdir().unwrap();
        let out = dst.path().join("unpacked");
        archive::extract_tar_gz(&buf[..], &out, ExtractLimits::default(), |_| {}).unwrap();
        assert!(out.join("keep.txt").is_file());
        assert!(out.join("sub/nested.txt").is_file());
        assert!(out.join("build/keep.txt").is_file());
        assert!(!out.join("build/drop.o").exists());
        assert!(!out.join("drop.log").exists());
        assert!(!out.join("dist").exists());
    }

    #[test]
    #[cfg(unix)]
    fn guest_push_script_rejects_hostile_tarballs_corrupt_gzip_and_size_caps() {
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        fn raw_ustar(name: &str, flag: u8, body: &[u8], link: Option<&str>) -> Vec<u8> {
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
            h[156] = flag;
            if let Some(l) = link {
                let ln = l.len().min(100);
                h[157..157 + ln].copy_from_slice(&l.as_bytes()[..ln]);
            }
            h[257..263].copy_from_slice(b"ustar\0");
            h[263..265].copy_from_slice(b"00");
            let cs: u64 = h.iter().map(|&b| u64::from(b)).sum();
            h[148..156].copy_from_slice(format!("{cs:06o}\0 ").as_bytes());
            let mut out = Vec::new();
            out.extend_from_slice(&h);
            out.extend_from_slice(body);
            let rem = body.len() % 512;
            if rem != 0 {
                out.resize(out.len() + (512 - rem), 0);
            }
            out
        }

        fn gz(mut raw: Vec<u8>) -> Vec<u8> {
            raw.extend_from_slice(&[0_u8; 1024]);
            let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(&raw).unwrap();
            enc.finish().unwrap()
        }

        let mut chained = raw_ustar("a/b", b'2', &[], Some(".."));
        chained.extend_from_slice(&raw_ustar("x", b'2', &[], Some("a/b/..")));

        let mut parent_case = raw_ustar("Dir/a.txt", b'0', b"1", None);
        parent_case.extend_from_slice(&raw_ustar("dir/b.txt", b'0', b"2", None));

        // Oversized 80 KiB PAX header declared in tar header -> rejected BEFORE allocation (exit 9).
        let huge_pax = gz(raw_ustar("PaxHeaders/big", b'x', &[b'a'; 80 * 1024], None));

        let mut bad_crc = gz(raw_ustar("ok.txt", b'0', b"hello", None));
        let last = bad_crc.len() - 6;
        bad_crc[last] ^= 0xff; // corrupt CRC32 in gzip footer

        let mut two_members = gz(raw_ustar("a.txt", b'0', b"1", None));
        two_members.extend_from_slice(&gz(raw_ustar("b.txt", b'0', b"2", None)));

        // One 4 KiB global PAX link target inherited by 50,000 symlink headers:
        // every copy counts against the metadata cap (exit 9). Linux only:
        // macOS refuses link targets over 1 KiB before the cap is reached.
        let value = "t/".repeat(2000);
        let mut record = format!(" linkpath={value}\n");
        let mut len = record.len();
        while format!("{len}{record}").len() != len {
            len = format!("{len}{record}").len();
        }
        record = format!("{len}{record}");
        let mut global_repeat = raw_ustar("pax_global", b'g', record.as_bytes(), None);
        for i in 0..50_000 {
            global_repeat.extend_from_slice(&raw_ustar(&format!("l{i}"), b'2', &[], None));
        }

        let mut trailing_nul = gz(raw_ustar("ok.txt", b'0', b"hello", None));
        trailing_nul.extend_from_slice(&[0_u8; 16]);

        let mut cases = vec![
            ("abs", gz(raw_ustar("/etc/evil", b'0', b"x", None)), 1),
            ("dotdot", gz(raw_ustar("../evil", b'0', b"x", None)), 1),
            ("drive", gz(raw_ustar("./C:/evil", b'0', b"x", None)), 1),
            ("sym-escape", gz(raw_ustar("s", b'2', &[], Some("../x"))), 1),
            ("sym-chain", gz(chained), 1),
            ("parent-case", gz(parent_case), 1),
            ("hardlink", gz(raw_ustar("hl", b'1', &[], Some("t"))), 1),
            ("device", gz(raw_ustar("dev", b'3', &[], None)), 1),
            ("bad-crc", bad_crc, 1),
            ("two-members", two_members, 1),
            ("trailing-nul", trailing_nul, 1),
            ("huge-pax", huge_pax, 9),
            (
                "size-cap",
                gz(raw_ustar("big", b'0', &[b'a'; 2048], None)),
                9,
            ),
        ];
        if cfg!(target_os = "linux") {
            cases.push(("global-pax-repeat", gz(global_repeat), 9));
        }

        for (label, payload, expected_exit) in cases {
            let home = tempfile::tempdir().unwrap();
            let input = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(input.path(), &payload).unwrap();
            let out = Command::new("/bin/sh")
                .args(["-c", PUSH_TAR_SCRIPT, "wssp-push", "~/dst", "1024"])
                .env("HOME", home.path())
                .stdin(std::fs::File::open(input.path()).unwrap())
                .output()
                .unwrap();
            assert_eq!(
                out.status.code(),
                Some(expected_exit),
                "guest case `{label}`: stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                !home.path().join("dst").exists(),
                "guest case `{label}` must not publish destination"
            );
        }

        // Guest script itself rejects repeated slashes after `~/` (`~//etc`) and
        // non-lexical aliases to `$HOME` (`~/./`, `<home>/.`).
        let home = tempfile::tempdir().unwrap();
        let home_dot = format!("{}/.", home.path().display());
        for bad_dest in ["~//etc", "~/.", &home_dot] {
            let bad_out = Command::new("/bin/sh")
                .args(["-c", PUSH_TAR_SCRIPT, "wssp-push", bad_dest, "1024"])
                .env("HOME", home.path())
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert_eq!(
                bad_out.status.code(),
                Some(2),
                "dest `{bad_dest}` must be refused with exit 2"
            );
        }
    }

    fn skipped(path: &str) -> links::SkippedSymlink {
        links::SkippedSymlink {
            path: path.to_owned(),
            target: "t".to_owned(),
            reason: links::SkipReason::NotPermitted,
        }
    }

    fn output(stats: archive::ExtractStats, skipped: Vec<links::SkippedSymlink>) -> PullOutput {
        PullOutput::new(
            "sbx".to_owned(),
            "/g".to_owned(),
            PathBuf::from("out"),
            archive::ExtractReport {
                stats,
                skipped_symlinks: skipped,
            },
            links::SymlinkFallback::Skip,
            7,
        )
    }

    #[test]
    fn pull_output_sorts_caps_and_counts_skipped_symlinks() {
        let many: Vec<_> = (0..150)
            .rev()
            .map(|i| skipped(&format!("l{i:03}")))
            .collect();
        let stats = archive::ExtractStats {
            files: 2,
            symlinks: 1,
            copied_symlinks: 3,
            ..Default::default()
        };
        let out = output(stats, many);
        let json = serde_json::to_value(&out.report).unwrap();
        assert_eq!(json["symlinks"], 1);
        assert_eq!(json["copiedSymlinks"], 3);
        assert_eq!(json["skippedSymlinkCount"], 150);
        let listed = json["skippedSymlinks"].as_array().unwrap();
        assert_eq!(listed.len(), links::JSON_LIST_CAP);
        assert_eq!(listed[0]["path"], "l000");
        assert_eq!(listed[99]["path"], "l099");
        assert_eq!(listed[0]["reason"], "not_permitted");
        let warning = out.warning.as_ref().unwrap().to_string();
        assert!(warning.starts_with("skipped 150 symlinks"), "{warning}");
        assert!(warning.contains("l000 -> t"), "{warning}");
        assert!(
            out.summary_line().starts_with(
                "pulled 2 files, 3 symlink targets copied as files, 150 symlinks skipped ("
            ),
            "{}",
            out.summary_line()
        );

        // Nothing skipped or copied (every Unix pull): no warning, empty list,
        // the summary line as before.
        let quiet = output(
            archive::ExtractStats {
                files: 1,
                symlinks: 4,
                ..Default::default()
            },
            Vec::new(),
        );
        assert!(quiet.warning.is_none());
        let json = serde_json::to_value(&quiet.report).unwrap();
        assert_eq!(json["skippedSymlinkCount"], 0);
        assert_eq!(json["skippedSymlinks"].as_array().unwrap().len(), 0);
        assert!(
            quiet
                .summary_line()
                .starts_with("pulled 1 file (0 B compressed"),
            "{}",
            quiet.summary_line()
        );

        let one = output(
            archive::ExtractStats {
                copied_symlinks: 1,
                ..Default::default()
            },
            vec![skipped("a")],
        );
        assert!(
            one.summary_line().starts_with(
                "pulled 0 files, 1 symlink target copied as a file, 1 symlink skipped ("
            ),
            "{}",
            one.summary_line()
        );
    }

    /// `push --git worktree` joins `/`-separated git paths onto the canonical
    /// (on Windows: verbatim `\\?\`) root; std normalizes them there.
    #[test]
    fn slash_paths_join_onto_a_canonical_root() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("a")).unwrap();
        fs::write(dir.path().join("a").join("b.txt"), b"x").unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        assert!(
            fs::symlink_metadata(root.join("a/b.txt"))
                .unwrap()
                .is_file()
        );
    }

    /// The shared guest checks, run directly: same answers as before for
    /// escapes and collisions, alias-only matches also continue as a
    /// directory, and total work stops at the budget instead of growing with
    /// target length, hops or link count.
    #[cfg(unix)]
    #[test]
    fn guest_namespace_checks_bound_work_and_follow_alias_continuations() {
        let program = format!(
            "{}\n{}\n{}",
            r#"import sys, unicodedata
class Bad(Exception):
    pass
def bad(msg, code=1):
    raise Bad(msg)
"#,
            guest_namespace_checks_py!(),
            r#"def run(links):
    # One unpacker process checks one push: fresh fold budget per case.
    fold_budget[0] = 0
    fold_cache.clear()
    try:
        verify_chains(links, "")
        return "ok"
    except Bad as e:
        return str(e)
def chain(n, pad):
    out = {}
    for i in range(n):
        nxt = "l%d" % (i + 1) if i + 1 < n else "leaf"
        out["l%d" % i] = "x/" * pad + "../" * pad + nxt
    return out
cases = [
    ({"a/up": "..", "jump": "a/up/.."}, "escapes"),
    ({"A/up": "..", "jump": "a/up/.."}, "escapes"),
    ({"été/up": "..", "jump": "été/up/.."}, "escapes"),
    ({"A": "safe", "a/SUB": "..", "x": "a/sub/.."}, "escapes"),
    ({"A": "safe", "x": "a/sub/.."}, "ok"),
    ({"b/up": "..", "jump": "a/up/.."}, "ok"),
    ({"stra\u00dfe/up": "..", "jump": "strasse/up/.."}, "escapes"),
    ({"\u0390/up": "..", "jump": "\u03aa\u0301/up/.."}, "escapes"),
    ({"a\u200b/up": "..", "jump": "a/up/.."}, "escapes"),
    ({"a\U0001bca0/up": "..", "jump": "a/up/.."}, "escapes"),
    (chain(42, 0), "40 hops"),
    (chain(41, 800), "ok"),
]
hostile = chain(40, 817)
hostile.update({"e%d" % i: "l0" for i in range(200)})
cases.append((hostile, "work budget (4194304 path components or 268435456 characters) at"))
cjk = "/".join(["\u6f22\u5b57\u30c6\u30b9\u30c8" * 4 + "%02d" % d for d in range(24)])
deep = {"%s/l%06d" % (cjk, i): "leaf" for i in range(20000)}
cases.append((deep, "ok"))
marks = {"a%d%s/up" % (i, "\u0301" * 4000): "leaf" for i in range(80)}
cases.append((marks, "name folding exceeded its work budget"))
# Runs the raw text hides: decompositions made only of marks (U+0F73) and
# marks separated by removed ignorables.
tibetan = {"a%d%s/up" % (i, "\u0f73" * 1000): "leaf" for i in range(80)}
cases.append((tibetan, "name folding exceeded its work budget"))
joined = {"a%d%s/up" % (i, "\u0301\u200b\u0316" * 1300): "leaf" for i in range(80)}
cases.append((joined, "name folding exceeded its work budget"))
# The error names the link being checked and the phase.
fold_budget[0] = 268435456
fold_at[0] = ""
try:
    verify_chains({"outer/current-link": "other-target"}, " in git tree")
    print("FAIL no folding refusal")
    sys.exit(1)
except Bad as e:
    if "in git tree" not in str(e) or "outer/current-link" not in str(e):
        print("FAIL context", e)
        sys.exit(1)
pnpm = {}
for i in range(20000):
    d = i % 997
    pnpm["node_modules/.pnpm/p%d@1/node_modules/d%d" % (i, d)] = "../../d%d@1/node_modules/d%d" % (d, d)
cases.append((pnpm, "ok"))
for links, want in cases:
    got = run(links)
    if want not in got:
        print("FAIL", len(links), want, got)
        sys.exit(1)
# One push process: alias checks then chain checks on one folding budget.
for stem in (("\u00e9t\u00e9-r\u00e9sum\u00e9-na\u00efve-" * 12)[:176], ("ete-resume-naive-" * 12)[:176]):
    fold_budget[0] = 0
    fold_cache.clear()
    names = {"docs/%s%06d" % (stem, i): "leaf" for i in range(100000)}
    tree = {}
    try:
        for entry in ["docs/leaf"] + list(names):
            alias_check(tree, entry.split("/"), "collides")
        verify_chains(names, "")
    except Bad as e:
        print("FAIL distinct long names", e)
        sys.exit(1)
    if fold_budget[0] > 268435456 // 2:
        print("FAIL folding headroom", fold_budget[0])
        sys.exit(1)
root = {}
counts = [alias_check(root, p, "m") for p in (["Dir", "a"], ["Dir", "b"], ["Dir", "sub", "c"], ["top"])]
if counts != [1, 0, 1, 0]:
    print("FAIL new_dirs", counts)
    sys.exit(1)
greek = {}
alias_check(greek, ["\u0390"], "m")
try:
    alias_check(greek, ["\u03aa\u0301"], "collides")
    print("FAIL no canonical caseless collision")
    sys.exit(1)
except Bad:
    pass
try:
    alias_check(root, ["dir", "b"], "collides")
    print("FAIL no collision")
    sys.exit(1)
except Bad:
    pass
print("guest checks ok")
"#
        );
        let out = std::process::Command::new("python3")
            .args(["-I", "-c", &program])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Both guest scripts, as spliced by `concat!`, are one shell word holding
    /// Python that compiles.
    #[cfg(unix)]
    #[test]
    fn guest_scripts_splice_into_valid_shell_and_python() {
        let dir = tempfile::tempdir().unwrap();
        for script in [PUSH_TAR_SCRIPT, PUSH_EXACT_SCRIPT] {
            let sh = std::process::Command::new("/bin/sh")
                .args(["-n", "-c", script])
                .status()
                .unwrap();
            assert!(sh.success());
            let start = script.find("-c '").unwrap() + 4;
            let end = script.rfind("' \"$1\"").unwrap();
            let body = &script[start..end];
            assert!(!body.contains('\''));
            assert!(body.contains("def verify_chains(") && body.contains("def alias_check("));
            let file = dir.path().join("guest.py");
            std::fs::write(&file, body).unwrap();
            let py = std::process::Command::new("python3")
                .args([
                    "-I",
                    "-c",
                    "import sys; compile(open(sys.argv[1]).read(), \"guest\", \"exec\")",
                ])
                .arg(&file)
                .output()
                .unwrap();
            assert!(
                py.status.success(),
                "{}",
                String::from_utf8_lossy(&py.stderr)
            );
        }
    }

    /// `chains::ASCII_FOLDS` is every non-ASCII scalar whose canonical
    /// caseless form is ASCII (the guest's Python Unicode tables must agree).
    #[cfg(unix)]
    #[test]
    fn guest_ascii_fold_table_matches_unicode() {
        let ranges = chains::IGNORABLE_RANGES
            .iter()
            .map(|(lo, hi)| format!("{lo:x}-{hi:x}"))
            .collect::<Vec<_>>()
            .join(" ");
        let out = std::process::Command::new("python3")
            .args([
                "-I",
                "-c",
                r#"import sys, unicodedata
ranges = [tuple(int(x, 16) for x in r.split("-")) for r in sys.argv[1].split()]
ignorable = lambda cp: any(lo <= cp <= hi for lo, hi in ranges)
# Default_Ignorable_Code_Point is Cf plus variation selectors and fillers,
# minus these documented exceptions; any other Cf outside the list is new.
prepended = {0x600, 0x601, 0x602, 0x603, 0x604, 0x605, 0x6DD, 0x70F, 0x890, 0x891, 0x8E2, 0x110BD, 0x110CD}
excluded = prepended | set(range(0xFFF9, 0xFFFC)) | set(range(0x13430, 0x13440))
for cp in range(0x80, 0x110000):
    if 0xD800 <= cp <= 0xDFFF:
        continue
    if unicodedata.category(chr(cp)) == "Cf" and not ignorable(cp) and cp not in excluded:
        print("format character %x is not in the ignorable list" % cp)
    if ignorable(cp):
        continue
    f = unicodedata.normalize("NFD", unicodedata.normalize("NFD", chr(cp)).casefold())
    if f.isascii():
        print("%x %s" % (cp, f))
"#,
                ranges.as_str(),
            ])
            .output()
            .unwrap();
        assert!(out.status.success());
        let derived = String::from_utf8(out.stdout).unwrap();
        let table: String = chains::ASCII_FOLDS
            .iter()
            .map(|(c, ascii)| format!("{:x} {ascii}\n", u32::from(*c)))
            .collect();
        assert_eq!(derived, table);
    }

    /// The guest drops the same default-ignorable ranges as the client.
    #[test]
    fn guest_ignorable_ranges_match_the_client() {
        let ranges = chains::IGNORABLE_RANGES
            .iter()
            .map(|(lo, hi)| format!("(0x{lo:04X}, 0x{hi:04X})"))
            .collect::<Vec<_>>()
            .join(", ");
        let line = format!("ignorable_ranges = ({ranges})\n");
        assert!(guest_namespace_checks_py!().contains(&line), "{line}");
    }
}
