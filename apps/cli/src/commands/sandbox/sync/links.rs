//! Symlinks the local OS account may not create, and Windows link targets.
//!
//! `pull`: Windows refuses to create symlinks for an account without Developer
//! Mode or elevation (`ERROR_PRIVILEGE_NOT_HELD`). Such links are settled by a
//! [`SymlinkFallback`]: skipped (default) or, with `--symlinks copy-target`,
//! replaced by a copy of the regular file they resolve to inside the pulled
//! tree. Every other creation error still fails the pull, and every link has
//! already passed the escape checks before it gets here.
//!
//! `push`: NTFS link targets use `\` separators; relative ones are rewritten to
//! `/`, absolute ones (including every junction) are refused locally.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;

use super::archive::{MAX_SYMLINK_HOPS, is_reparse_or_symlink, safe_text};

/// What `wssp sandbox pull` does with a symlink the OS refuses to create for
/// lack of privilege. Links are always created where the OS permits it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum SymlinkFallback {
    /// Leave the link out and list it in one warning.
    #[default]
    Skip,
    /// Write the content of the regular file the link resolves to inside the
    /// pulled tree; links to directories or to anything outside are skipped.
    CopyTarget,
}

/// Why a link was not written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// The OS account may not create symlinks (`--symlinks skip`).
    NotPermitted,
    /// `--symlinks copy-target`: the link resolves to a directory.
    TargetIsDirectory,
    /// `--symlinks copy-target`: the link does not resolve to a regular file
    /// of the pulled tree (dangling, or only present in the destination).
    TargetNotInPulledTree,
}

impl SkipReason {
    fn label(self) -> &'static str {
        match self {
            Self::NotPermitted => "not permitted",
            Self::TargetIsDirectory => "target is a directory",
            Self::TargetNotInPulledTree => "target not in the pulled tree",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkippedSymlink {
    pub path: String,
    pub target: String,
    pub reason: SkipReason,
}

/// Result of one link creation attempt.
#[derive(Debug)]
pub enum LinkError {
    /// The OS account lacks the privilege to create symlinks.
    NotPermitted(io::Error),
    /// Any other failure; the pull fails as before.
    Other(io::Error),
}

/// Creates the symlink `link` -> `target`; `is_dir` selects a Windows
/// directory link. Injectable so the fallback is tested on every OS.
pub type LinkCreator = fn(target: &str, link: &Path, is_dir: bool) -> Result<(), LinkError>;

/// Win32 `ERROR_PRIVILEGE_NOT_HELD`.
const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;

/// Only "privilege not held" selects the fallback (never `PermissionDenied`
/// in general: an unwritable destination must still fail the pull).
fn is_privilege_not_held(err: &io::Error) -> bool {
    cfg!(windows) && err.raw_os_error() == Some(ERROR_PRIVILEGE_NOT_HELD)
}

/// The production [`LinkCreator`].
pub fn create_os_symlink(target: &str, link: &Path, is_dir: bool) -> Result<(), LinkError> {
    #[cfg(unix)]
    let res = {
        let _ = is_dir;
        std::os::unix::fs::symlink(target, link)
    };
    // Archive targets use `/`; Windows resolves relative link targets with
    // its own separator.
    #[cfg(windows)]
    let res = {
        let target = target.replace('/', "\\");
        if is_dir {
            std::os::windows::fs::symlink_dir(&target, link)
        } else {
            std::os::windows::fs::symlink_file(&target, link)
        }
    };
    res.map_err(|err| {
        if is_privilege_not_held(&err) {
            LinkError::NotPermitted(err)
        } else {
            LinkError::Other(err)
        }
    })
}

/// A link that the OS refused to create: (relative path, staged path, target).
pub type PendingLink = (String, PathBuf, String);

/// Outcome of settling refused links.
#[derive(Debug, Default)]
pub struct Settled {
    pub skipped: Vec<SkippedSymlink>,
    /// Relative paths now holding a copy of their target.
    pub copied: Vec<String>,
    /// Bytes written for copies (already counted against the budget).
    pub copied_bytes: u64,
}

/// The pulled tree as the archive declared it (exact-case paths).
pub struct StagedNamespace<'a> {
    pub symlinks: &'a BTreeMap<String, String>,
    /// Every staged file, directory and symlink path.
    pub entries: &'a BTreeSet<String>,
    /// Every staged directory, explicit or synthesized.
    pub dirs: &'a BTreeSet<String>,
}

/// Settle links the OS refused to create, inside the private stage.
///
/// Invariant: a copy reads only a regular file the archive itself staged,
/// found by resolving the link exactly as the guest would (exact case, a
/// trailing `/` or `..` only through directories) through the staged
/// namespace, never leaving `stage_root` or crossing a link or reparse point
/// on disk, and every copied byte counts against `remaining_bytes`
/// (`--max-size`).
pub fn settle(
    pending: &[PendingLink],
    stage_root: &Path,
    staged: &StagedNamespace<'_>,
    mode: SymlinkFallback,
    mut remaining_bytes: u64,
    on_limit: impl Fn() -> anyhow::Error,
) -> Result<Settled> {
    let mut out = Settled::default();
    let index = LinkIndex::exact(staged.symlinks);
    for (rel, link_path, target) in pending {
        let reason = match mode {
            SymlinkFallback::Skip => Some(SkipReason::NotPermitted),
            SymlinkFallback::CopyTarget => {
                match staged_regular_file(rel, target, stage_root, staged, &index)? {
                    Err(reason) => Some(reason),
                    Ok(source) => {
                        let written = copy_bounded(&source, link_path, remaining_bytes)
                            .with_context(|| {
                                format!("copying the target of symlink `{}`", safe_text(rel))
                            })?;
                        let Some(written) = written else {
                            return Err(on_limit());
                        };
                        remaining_bytes -= written;
                        out.copied_bytes += written;
                        out.copied.push(rel.clone());
                        None
                    }
                }
            }
        };
        if let Some(reason) = reason {
            out.skipped.push(SkippedSymlink {
                path: rel.clone(),
                target: target.clone(),
                reason,
            });
        }
    }
    Ok(out)
}

/// Resolve `rel` -> `target` through the staged namespace to a regular file
/// under `stage_root`.
fn staged_regular_file(
    rel: &str,
    target: &str,
    stage_root: &Path,
    staged: &StagedNamespace<'_>,
    index: &LinkIndex<'_>,
) -> Result<Result<PathBuf, SkipReason>> {
    let Some(resolved) = resolve_link(rel, target, index, Some(staged.dirs)) else {
        return Ok(Err(SkipReason::TargetNotInPulledTree));
    };
    // `..` out of a file or a missing path never resolves, even at the root.
    if resolved.crossed_non_dir {
        return Ok(Err(SkipReason::TargetNotInPulledTree));
    }
    if resolved.path.is_empty() || staged.dirs.contains(&resolved.path) {
        return Ok(Err(SkipReason::TargetIsDirectory));
    }
    if resolved.must_be_dir
        || !staged.entries.contains(&resolved.path)
        || staged.symlinks.contains_key(&resolved.path)
    {
        return Ok(Err(SkipReason::TargetNotInPulledTree));
    }
    let mut cur = stage_root.to_path_buf();
    let parts: Vec<&str> = resolved.path.split('/').collect();
    for (i, part) in parts.iter().enumerate() {
        cur.push(part);
        let meta = match fs::symlink_metadata(&cur) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(Err(SkipReason::TargetNotInPulledTree));
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("inspecting the target of symlink `{}`", safe_text(rel))
                });
            }
        };
        let last = i + 1 == parts.len();
        let expected = if last { meta.is_file() } else { meta.is_dir() };
        if is_reparse_or_symlink(&meta) || !expected {
            return Ok(Err(SkipReason::TargetNotInPulledTree));
        }
    }
    Ok(Ok(cur))
}

/// A symlink map prepared once for many resolutions.
pub struct LinkIndex<'a> {
    exact: &'a BTreeMap<String, String>,
    folded: Option<BTreeMap<String, &'a str>>,
}

impl<'a> LinkIndex<'a> {
    /// Exact-case lookups (guest semantics).
    pub fn exact(symlinks: &'a BTreeMap<String, String>) -> Self {
        Self {
            exact: symlinks,
            folded: None,
        }
    }

    /// Exact, then case-folded lookups (how Windows resolves a created link).
    pub fn folded(symlinks: &'a BTreeMap<String, String>) -> Self {
        let folded = symlinks
            .iter()
            .map(|(k, v)| (k.to_lowercase(), v.as_str()))
            .collect();
        Self {
            exact: symlinks,
            folded: Some(folded),
        }
    }
}

/// A link resolved through a symlink map.
#[derive(Debug, PartialEq, Eq)]
pub struct Resolved {
    /// Final path (`/`-joined); empty is the root directory.
    pub path: String,
    /// The final path must be a directory (the tail target ended in `/`,
    /// `.` or `..`).
    pub must_be_dir: bool,
    /// A `..` stepped out of a path that is not in the given directory set
    /// (always false when no set was given).
    pub crossed_non_dir: bool,
}

/// The path being resolved, kept joined (and case-folded when needed) so
/// each step costs only its own segment: resolution is linear in the
/// components processed, and no budget ever changes its answer.
struct Cursor {
    path: String,
    folded: Option<String>,
    /// (segment bytes, folded segment bytes) per component.
    lens: Vec<(usize, usize)>,
}

impl Cursor {
    fn push(&mut self, seg: &str) {
        let sep = usize::from(!self.lens.is_empty());
        if sep == 1 {
            self.path.push('/');
        }
        self.path.push_str(seg);
        let folded_len = match &mut self.folded {
            Some(folded) => {
                if sep == 1 {
                    folded.push('/');
                }
                let lower = seg.to_lowercase();
                folded.push_str(&lower);
                lower.len()
            }
            None => 0,
        };
        self.lens.push((seg.len(), folded_len));
    }

    fn pop(&mut self) -> Option<()> {
        let (len, folded_len) = self.lens.pop()?;
        let sep = usize::from(!self.lens.is_empty());
        self.path.truncate(self.path.len() - len - sep);
        if let Some(folded) = &mut self.folded {
            folded.truncate(folded.len() - folded_len - sep);
        }
        Some(())
    }
}

/// Resolve the link at `entry_path` -> `target` component by component,
/// substituting every link in `index`. `None` when it climbs above the root
/// or exceeds [`MAX_SYMLINK_HOPS`] (chains that long were already refused by
/// the escape check). With `dirs`, records a `..` out of a non-directory.
pub fn resolve_link(
    entry_path: &str,
    target: &str,
    index: &LinkIndex<'_>,
    dirs: Option<&BTreeSet<String>>,
) -> Option<Resolved> {
    let tail_is_dir = |t: &str| matches!(t.rsplit('/').next(), Some("" | "." | ".."));
    let mut cur = Cursor {
        path: String::new(),
        folded: index.folded.as_ref().map(|_| String::new()),
        lens: Vec::new(),
    };
    if let Some((parent, _)) = entry_path.rsplit_once('/') {
        for seg in parent.split('/') {
            cur.push(seg);
        }
    }
    let mut must_be_dir = tail_is_dir(target);
    let mut crossed_non_dir = false;
    let mut pending: VecDeque<String> = target.split('/').map(str::to_owned).collect();
    let mut hops = 0_usize;
    while let Some(seg) = pending.pop_front() {
        match seg.as_str() {
            "" | "." => continue,
            ".." => {
                if !cur.lens.is_empty() && dirs.is_some_and(|d| !d.contains(&cur.path)) {
                    crossed_non_dir = true;
                }
                cur.pop()?;
                continue;
            }
            _ => cur.push(&seg),
        }
        let next = index.exact.get(&cur.path).map(String::as_str).or_else(|| {
            let folded = index.folded.as_ref()?;
            folded.get(cur.folded.as_deref()?).copied()
        });
        if let Some(next_target) = next {
            hops += 1;
            if hops > MAX_SYMLINK_HOPS {
                return None;
            }
            if pending.is_empty() && tail_is_dir(next_target) {
                must_be_dir = true;
            }
            cur.pop();
            for part in next_target.split('/').collect::<Vec<_>>().into_iter().rev() {
                pending.push_front(part.to_owned());
            }
        }
    }
    Some(Resolved {
        path: cur.path,
        must_be_dir,
        crossed_non_dir,
    })
}

/// Copy `source` to a new file `dest`. Returns `None` (and removes `dest`)
/// when the content exceeds `budget` bytes.
fn copy_bounded(source: &Path, dest: &Path, budget: u64) -> io::Result<Option<u64>> {
    let src = File::open(source)?;
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        src.metadata()?.permissions().mode() & 0o777
    };
    let mut dst = File::options().write(true).create_new(true).open(dest)?;
    let written = io::copy(&mut src.take(budget.saturating_add(1)), &mut dst)?;
    if written > budget {
        drop(dst);
        let _ = fs::remove_file(dest);
        return Ok(None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        dst.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    Ok(Some(written))
}

/// Number of skipped links named in the human warning.
pub const WARNING_LIST_CAP: usize = 10;
/// Number of skipped links listed in JSON output.
pub const JSON_LIST_CAP: usize = 100;

/// The single per-pull warning for skipped links, or `None` when none were:
/// a head line, one line per named link (raw guest names: the one-line
/// writer escapes each, so none can add a line), and how many more.
pub fn skipped_warning(
    skipped: &[SkippedSymlink],
    mode: SymlinkFallback,
) -> Option<crate::output::Listing> {
    if skipped.is_empty() {
        return None;
    }
    let n = skipped.len();
    let mut head = format!(
        "skipped {n} {} that this account may not create",
        if n == 1 { "symlink" } else { "symlinks" }
    );
    head.push_str(match mode {
        SymlinkFallback::Skip => {
            " (enable Windows Developer Mode, or pass `--symlinks copy-target` to write each target file's content instead):"
        }
        SymlinkFallback::CopyTarget => " and whose target is not a file in the pulled tree:",
    });
    let items = skipped
        .iter()
        .take(WARNING_LIST_CAP)
        .map(|item| {
            let mut line = format!("{} -> {}", safe_text(&item.path), safe_text(&item.target));
            if item.reason != SkipReason::NotPermitted {
                line.push_str(&format!(" ({})", item.reason.label()));
            }
            line
        })
        .collect();
    let tail = (n > WARNING_LIST_CAP).then(|| format!("  … and {} more", n - WARNING_LIST_CAP));
    Some(crate::output::Listing { head, items, tail })
}

/// Convert a Windows link target as stored on disk (`\\` separators) to
/// archive syntax, or `None` for a non-relative one.
///
/// Invariant: every reader of an on-disk Windows link target (push's
/// `SourceRoot::read_symlink` and pull's retained-namespace scan) goes through
/// this one conversion, so links created by `pull` itself (stored with `\\`)
/// verify like any other relative link. Absolute, drive, root-relative, UNC
/// and device targets (every junction is one) stay non-relative: never
/// followed, refused by the caller.
pub fn native_relative_target(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.contains('\0') || raw.starts_with(['\\', '/']) || raw.contains(':') {
        return None;
    }
    Some(raw.replace('\\', "/"))
}

/// Push: the archive target for a Windows symlink or junction at `rel`.
/// Escapes via `..` are refused by the guest unpacker, as for links pushed
/// from Unix.
pub fn push_link_target(rel: &str, raw: &str) -> Result<String> {
    native_relative_target(raw).ok_or_else(|| {
        anyhow::anyhow!(
            "symlink or junction `{}` uses the non-relative target `{}`; the sandbox \
             accepts only relative links inside the pushed directory. Replace it with a \
             relative link, or leave it out of the push (`.wsspignore`, or \
             `.gitignore` for untracked files in a git repository)",
            safe_text(rel),
            safe_text(raw)
        )
    })
}

#[cfg(test)]
#[path = "links_tests.rs"]
mod tests;
