//! Pure-Rust, `unsafe`-free POSIX USTAR + PAX tar writer and hardened `.tar.gz`
//! extractor for `wssp sandbox push` and `wssp sandbox pull`.
//!
//! Security invariants on extraction:
//! - Extracts into a private staging directory inside (or adjacent to) the
//!   destination, then publishes only after the entire archive, gzip CRC/ISIZE,
//!   case-collision checks, and full destination-namespace symlink-chain checks
//!   pass. A hostile, truncated, or conflicting stream leaves zero partial
//!   changes in the destination.
//! - Rejects absolute paths, `..` components, backslashes, Windows drive/colon
//!   prefixes anywhere in any component, NUL bytes, hard links, char/block
//!   devices, FIFOs, unknown entry types, direct and chained symlink escapes
//!   (including chains across pre-existing destination symlinks and
//!   case-insensitive collisions), and archives exceeding byte or entry limits.
//! - Strips setuid/setgid/sticky bits (`mode & 0o777`).
//! - On Unix, anchors destination merge operations to `O_DIRECTORY | O_NOFOLLOW`
//!   directory descriptors (`rustix::fs`) with preflight conflict detection and
//!   backup/rollback so symlink-replacement races and partial overwrites are
//!   prevented.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use flate2::bufread::GzDecoder;

use super::chains::{ChainWork, verify_symlink_chains, verify_symlink_chains_with};
use super::links::{self, LinkCreator, LinkError, PendingLink, Settled, SymlinkFallback};
use crate::exit::{CodedError, ExitCode};

const BLOCK_SIZE: usize = 512;
const IO_BUF_SIZE: usize = 32 * 1024;
/// Maximum size of a single PAX (`x`/`g`) or GNU (`L`/`K`) metadata payload.
const MAX_EXTENDED_HEADER_BYTES: u64 = 64 * 1024;
/// Maximum relative path byte length accepted from an archive.
const MAX_PATH_LEN: usize = 4096;
/// Maximum directory depth (path components) accepted from an archive.
const MAX_PATH_DEPTH: usize = 64;
/// Default extraction size cap (1 GiB, matching `TRANSFER_MAX_BYTES`).
pub const DEFAULT_PULL_MAX_BYTES: u64 = 1024 * 1024 * 1024;
/// Default entry count cap to bound metadata/inode exhaustion.
pub const DEFAULT_PULL_MAX_ENTRIES: u64 = 200_000;
/// Maximum symlink resolution hops when checking chained symlink escapes.
pub(super) const MAX_SYMLINK_HOPS: usize = 40;
/// Maximum distinct symlink targets allowed to collide in a single folded or
/// normalization bucket before refusing as an ambiguous alias explosion.
pub(super) const MAX_ALIAS_BUCKET: usize = 64;
/// Maximum trailing zero bytes allowed inside the tar stream after the two-zero-block
/// EOF marker (standard tar blocking-factor padding).
const MAX_TRAILING_AFTER_EOF: u64 = 64 * 1024;
/// Maximum trailing NUL bytes allowed after the gzip member trailer (BSD `tar`
/// pads compressed output to its 10 KiB blocking factor with NUL bytes).
const MAX_GZIP_TRAILING_NUL_BYTES: u64 = 64 * 1024;

/// Archive text (guest names, paths) for an error: bounded and redacted, raw
/// data until a writer prints it escaped.
pub(super) fn safe_text(raw: &str) -> String {
    crate::output::remote_text(raw)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArchiveStats {
    pub files: u64,
    pub directories: u64,
    pub symlinks: u64,
    pub raw_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct ExtractLimits {
    pub max_bytes: u64,
    pub max_entries: u64,
}

impl Default for ExtractLimits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_PULL_MAX_BYTES,
            max_entries: DEFAULT_PULL_MAX_ENTRIES,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExtractStats {
    pub files: u64,
    pub directories: u64,
    /// Symlinks created on disk.
    pub symlinks: u64,
    /// Symlinks written as a copy of their target (`--symlinks copy-target`).
    pub copied_symlinks: u64,
    pub extracted_bytes: u64,
    pub compressed_bytes: u64,
}

/// How `pull` creates symlinks; see [`links`].
#[derive(Debug, Clone, Copy)]
pub struct ExtractOptions {
    pub fallback: SymlinkFallback,
    pub create_link: LinkCreator,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            fallback: SymlinkFallback::Skip,
            create_link: links::create_os_symlink,
        }
    }
}

/// What a committed pull wrote.
#[derive(Debug, Default)]
pub struct ExtractReport {
    pub stats: ExtractStats,
    /// Symlinks not written (only where the OS refused to create them).
    pub skipped_symlinks: Vec<links::SkippedSymlink>,
}

/// Streaming POSIX USTAR + PAX tar writer.
pub struct TarWriter<W: Write> {
    inner: W,
    stats: ArchiveStats,
    buf: Vec<u8>,
}

impl<W: Write> TarWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            stats: ArchiveStats::default(),
            buf: vec![0_u8; IO_BUF_SIZE],
        }
    }

    pub fn stats(&self) -> ArchiveStats {
        self.stats
    }

    /// Write an in-memory regular file entry.
    pub fn add_bytes(&mut self, archive_path: &str, data: &[u8], mode: u32) -> Result<()> {
        let name = sanitize_outgoing_path(archive_path)?;
        let size = data.len() as u64;
        self.write_entry_header(&name, b'0', size, mode & 0o777, 0, None)?;
        self.inner.write_all(data)?;
        self.write_padding(size)?;
        self.stats.files += 1;
        self.stats.raw_bytes = self.stats.raw_bytes.saturating_add(size);
        Ok(())
    }

    /// Stream a regular file from disk into the archive (used for local temp
    /// files like `history.bundle` / `tree.pack`). Verifies the opened handle
    /// is a regular file.
    pub fn add_file(&mut self, archive_path: &str, local_path: &Path, mode: u32) -> Result<()> {
        let name = sanitize_outgoing_path(archive_path)?;
        let file = open_regular_file_nofollow(local_path)?;
        self.write_opened_file(&name, file, mode, &local_path.display().to_string())
    }

    /// Stream a regular file located at `archive_path` under a pinned
    /// [`SourceRoot`], anchoring every directory hop to the root descriptor
    /// without following symlinks and refusing non-regular files (including
    /// FIFOs without blocking).
    pub fn add_file_under(
        &mut self,
        root: &SourceRoot,
        archive_path: &str,
        mode: u32,
    ) -> Result<()> {
        let name = sanitize_outgoing_path(archive_path)?;
        let file = root.open_regular_file(&name)?;
        self.write_opened_file(&name, file, mode, &name)
    }

    fn write_opened_file(
        &mut self,
        name: &str,
        mut file: File,
        mode: u32,
        label: &str,
    ) -> Result<()> {
        let meta = file
            .metadata()
            .with_context(|| format!("reading metadata of `{label}`"))?;
        if !meta.is_file() {
            bail!("refusing to archive non-regular file `{label}`");
        }
        let size = meta.len();
        let mtime = file_mtime(&meta);
        self.write_entry_header(name, b'0', size, mode & 0o777, mtime, None)?;
        let mut remaining = size;
        while remaining > 0 {
            let want = usize::try_from(remaining.min(self.buf.len() as u64)).unwrap_or(IO_BUF_SIZE);
            let n = file
                .read(&mut self.buf[..want])
                .with_context(|| format!("reading `{label}`"))?;
            if n == 0 {
                bail!(
                    "`{label}` shrank while archiving (expected {size} bytes, got {})",
                    size - remaining
                );
            }
            self.inner.write_all(&self.buf[..n])?;
            remaining -= n as u64;
        }
        self.write_padding(size)?;
        self.stats.files += 1;
        self.stats.raw_bytes = self.stats.raw_bytes.saturating_add(size);
        Ok(())
    }

    /// Write a directory entry.
    pub fn add_dir(&mut self, archive_path: &str, mode: u32) -> Result<()> {
        let mut name = sanitize_outgoing_path(archive_path)?;
        if !name.ends_with('/') {
            name.push('/');
        }
        self.write_entry_header(&name, b'5', 0, (mode & 0o777) | 0o700, 0, None)?;
        self.stats.directories += 1;
        Ok(())
    }

    /// Write a symlink entry.
    pub fn add_symlink(&mut self, archive_path: &str, target: &str) -> Result<()> {
        let name = sanitize_outgoing_path(archive_path)?;
        anyhow::ensure!(
            !target.is_empty() && !target.contains('\0'),
            "invalid symlink target for `{name}`"
        );
        self.write_entry_header(&name, b'2', 0, 0o777, 0, Some(target))?;
        self.stats.symlinks += 1;
        Ok(())
    }

    /// Finish the tar stream by emitting the standard two zero blocks and
    /// returning the inner writer and archive statistics.
    pub fn finish(mut self) -> Result<(W, ArchiveStats)> {
        self.inner.write_all(&[0_u8; BLOCK_SIZE * 2])?;
        self.inner.flush()?;
        Ok((self.inner, self.stats))
    }

    fn write_padding(&mut self, size: u64) -> Result<()> {
        let rem = (size % BLOCK_SIZE as u64) as usize;
        if rem != 0 {
            let pad = BLOCK_SIZE - rem;
            self.inner.write_all(&[0_u8; BLOCK_SIZE][..pad])?;
        }
        Ok(())
    }

    fn write_entry_header(
        &mut self,
        name: &str,
        typeflag: u8,
        size: u64,
        mode: u32,
        mtime: u64,
        linkname: Option<&str>,
    ) -> Result<()> {
        let mut pax = Vec::new();
        if name.len() > 100 || !name.is_ascii() {
            append_pax_record(&mut pax, "path", name);
        }
        if let Some(link) = linkname
            && (link.len() > 100 || !link.is_ascii())
        {
            append_pax_record(&mut pax, "linkpath", link);
        }
        let ustar_size = if size > 0o777_7777_7777 {
            append_pax_record(&mut pax, "size", &size.to_string());
            0
        } else {
            size
        };
        if !pax.is_empty() {
            let pax_header =
                build_ustar_header("PaxHeaders/entry", b'x', pax.len() as u64, 0o644, 0, None);
            self.inner.write_all(&pax_header)?;
            self.inner.write_all(&pax)?;
            self.write_padding(pax.len() as u64)?;
        }
        let header = build_ustar_header(name, typeflag, ustar_size, mode, mtime, linkname);
        self.inner.write_all(&header)?;
        Ok(())
    }
}

fn file_mtime(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs().min(0o777_7777_7777))
}

/// True if `meta` is a symlink or (on Windows) any NTFS reparse point
/// (including directory junctions and mount points).
pub(super) fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn open_regular_file_nofollow(path: &Path) -> Result<File> {
    #[cfg(unix)]
    {
        use rustix::fs::{CWD, Mode, OFlags, openat};
        let fd = openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)
        .with_context(|| format!("opening `{}`", path.display()))?;
        Ok(File::from(fd))
    }
    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(path)
            .with_context(|| format!("inspecting `{}`", path.display()))?;
        if is_reparse_or_symlink(&meta) || !meta.is_file() {
            bail!("refusing to archive non-regular file `{}`", path.display());
        }
        File::open(path).with_context(|| format!("opening `{}`", path.display()))
    }
}

/// Pinned source root directory handle for push archiving.
///
/// On Unix, holds an `OwnedFd` opened once with `O_DIRECTORY | O_CLOEXEC` so
/// replacing the root path with a symlink mid-transfer cannot redirect any
/// subsequent file or symlink read outside the selected directory.
pub struct SourceRoot {
    #[cfg(unix)]
    root_fd: rustix::fd::OwnedFd,
    #[cfg(not(unix))]
    path: PathBuf,
}

impl SourceRoot {
    pub fn open(root: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            use rustix::fs::{CWD, Mode, OFlags, openat};
            let root_fd = openat(
                CWD,
                root,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(io::Error::from)
            .with_context(|| format!("opening push root `{}`", root.display()))?;
            Ok(Self { root_fd })
        }
        #[cfg(not(unix))]
        {
            let canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
            let meta = fs::symlink_metadata(&canon)
                .with_context(|| format!("inspecting push root `{}`", canon.display()))?;
            if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                bail!("push root `{}` is not a directory", canon.display());
            }
            Ok(Self { path: canon })
        }
    }

    fn open_regular_file(&self, rel: &str) -> Result<File> {
        let parts: Vec<&str> = rel.split('/').collect();
        anyhow::ensure!(!parts.is_empty(), "empty archive path");

        #[cfg(unix)]
        {
            use rustix::fd::{AsFd, OwnedFd};
            use rustix::fs::{Mode, OFlags, openat};

            let mut owned_dir: Option<OwnedFd> = None;
            for seg in &parts[..parts.len() - 1] {
                let parent = owned_dir
                    .as_ref()
                    .map_or_else(|| self.root_fd.as_fd(), AsFd::as_fd);
                let next = openat(
                    parent,
                    *seg,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(io::Error::from)
                .with_context(|| format!("traversing `{rel}` without following symlinks"))?;
                owned_dir = Some(next);
            }
            let parent = owned_dir
                .as_ref()
                .map_or_else(|| self.root_fd.as_fd(), AsFd::as_fd);
            let leaf = parts[parts.len() - 1];
            let fd = openat(
                parent,
                leaf,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(io::Error::from)
            .with_context(|| format!("opening `{rel}` without following symlinks"))?;
            Ok(File::from(fd))
        }
        #[cfg(not(unix))]
        {
            let root_meta = fs::symlink_metadata(&self.path)?;
            if is_reparse_or_symlink(&root_meta) || !root_meta.is_dir() {
                bail!(
                    "push root `{}` changed during transfer",
                    self.path.display()
                );
            }
            let mut cur = self.path.clone();
            for seg in &parts[..parts.len() - 1] {
                cur.push(seg);
                let meta = fs::symlink_metadata(&cur)
                    .with_context(|| format!("inspecting `{}`", cur.display()))?;
                if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                    bail!("refusing to traverse symlink or non-directory in `{rel}`");
                }
            }
            cur.push(parts[parts.len() - 1]);
            open_regular_file_nofollow(&cur)
        }
    }

    /// Read a symlink target at validated relative path `rel` under this
    /// pinned root without following symlinks in any ancestor directory.
    pub fn read_symlink(&self, rel: &str) -> Result<String> {
        let clean = sanitize_outgoing_path(rel)?;
        let parts: Vec<&str> = clean.split('/').collect();

        #[cfg(unix)]
        {
            use rustix::fd::{AsFd, OwnedFd};
            use rustix::fs::{Mode, OFlags, openat, readlinkat};
            use std::os::unix::ffi::OsStrExt;

            let mut owned_dir: Option<OwnedFd> = None;
            for seg in &parts[..parts.len() - 1] {
                let parent = owned_dir
                    .as_ref()
                    .map_or_else(|| self.root_fd.as_fd(), AsFd::as_fd);
                let next = openat(
                    parent,
                    *seg,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(io::Error::from)
                .with_context(|| format!("traversing `{clean}` without following symlinks"))?;
                owned_dir = Some(next);
            }
            let parent = owned_dir
                .as_ref()
                .map_or_else(|| self.root_fd.as_fd(), AsFd::as_fd);
            let leaf = parts[parts.len() - 1];
            let raw = readlinkat(parent, leaf, Vec::new())
                .map_err(io::Error::from)
                .with_context(|| format!("reading symlink `{clean}`"))?;
            let os = std::ffi::OsStr::from_bytes(raw.as_bytes());
            os.to_str()
                .map(str::to_owned)
                .ok_or_else(|| anyhow::anyhow!("non-UTF-8 symlink target on `{clean}`"))
        }
        #[cfg(not(unix))]
        {
            let root_meta = fs::symlink_metadata(&self.path)?;
            if is_reparse_or_symlink(&root_meta) || !root_meta.is_dir() {
                bail!(
                    "push root `{}` changed during transfer",
                    self.path.display()
                );
            }
            let mut cur = self.path.clone();
            for seg in &parts[..parts.len() - 1] {
                cur.push(seg);
                let meta = fs::symlink_metadata(&cur)
                    .with_context(|| format!("inspecting `{}`", cur.display()))?;
                if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                    bail!("refusing to traverse symlink or non-directory in `{clean}`");
                }
            }
            cur.push(parts[parts.len() - 1]);
            let target =
                fs::read_link(&cur).with_context(|| format!("reading symlink `{clean}`"))?;
            let raw = target
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("non-UTF-8 symlink target on `{clean}`"))?;
            links::push_link_target(&clean, raw)
        }
    }
}

/// Validate an outgoing relative forward-slash archive path. Rejects unsupported
/// names (backslashes, colons/drive prefixes, NULs, `..`, leading `/`) rather
/// than silently rewriting filenames.
fn sanitize_outgoing_path(path: &str) -> Result<String> {
    anyhow::ensure!(
        !path.is_empty() && !path.contains('\0'),
        "invalid archive path `{path}`"
    );
    anyhow::ensure!(
        !path.contains('\\'),
        "unsupported filename `{path}` containing `\\`; rename or exclude it before pushing"
    );
    anyhow::ensure!(
        !path.starts_with('/'),
        "archive path `{path}` must be relative"
    );
    let mut parts = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => bail!("archive path `{path}` must not contain `..`"),
            other => {
                anyhow::ensure!(
                    !other.contains(':'),
                    "unsupported filename `{path}` containing `:`"
                );
                parts.push(other);
            }
        }
    }
    anyhow::ensure!(!parts.is_empty(), "archive path `{path}` is empty");
    Ok(parts.join("/"))
}

fn append_pax_record(out: &mut Vec<u8>, key: &str, value: &str) {
    // Record: "<len> <key>=<value>\n", where <len> includes its own decimal width.
    let body_len = 1 + key.len() + 1 + value.len() + 1;
    let mut digits = 1;
    let total = loop {
        let candidate = digits + body_len;
        let needed = candidate.to_string().len();
        if needed == digits {
            break candidate;
        }
        digits = needed;
    };
    let _ = writeln!(out, "{total} {key}={value}");
}

fn build_ustar_header(
    name: &str,
    typeflag: u8,
    size: u64,
    mode: u32,
    mtime: u64,
    linkname: Option<&str>,
) -> [u8; BLOCK_SIZE] {
    let mut h = [0_u8; BLOCK_SIZE];
    copy_truncated(&mut h[0..100], name.as_bytes());
    write_octal(&mut h[100..108], u64::from(mode & 0o7777), 7);
    write_octal(&mut h[108..116], 0, 7);
    write_octal(&mut h[116..124], 0, 7);
    write_octal(&mut h[124..136], size, 11);
    write_octal(&mut h[136..148], mtime, 11);
    h[148..156].fill(b' ');
    h[156] = typeflag;
    if let Some(link) = linkname {
        copy_truncated(&mut h[157..257], link.as_bytes());
    }
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    let checksum: u64 = h.iter().map(|&b| u64::from(b)).sum();
    let cs = format!("{checksum:06o}\0 ");
    h[148..156].copy_from_slice(cs.as_bytes());
    h
}

fn copy_truncated(dst: &mut [u8], src: &[u8]) {
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src[..n]);
}

fn write_octal(dst: &mut [u8], value: u64, width: usize) {
    let s = format!("{value:0width$o}\0");
    let bytes = s.as_bytes();
    let n = bytes.len().min(dst.len());
    dst[..n].copy_from_slice(&bytes[..n]);
}

// --------------------------------------------------------- extraction ----

/// Reader wrapper that tracks compressed bytes and invokes a progress callback.
struct CountingReader<R, F> {
    inner: R,
    bytes: u64,
    on_bytes: F,
}

impl<R: Read, F: FnMut(u64)> Read for CountingReader<R, F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.bytes = self.bytes.saturating_add(n as u64);
            (self.on_bytes)(self.bytes);
        }
        Ok(n)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StagePlacement {
    /// Destination did not exist; `stage` is a sibling directory in `dest_parent`.
    New,
    /// Destination existed and was empty (not cwd/root); `stage` is a sibling
    /// directory in `dest_parent` so `commit()` can perform an atomic exchange.
    SiblingForEmpty,
    /// Destination existed and was non-empty (or cwd/root); `stage` sits inside `dest_dir`.
    InsideExisting,
}

/// A verified extracted archive sitting in a private staging directory, ready
/// to be atomically published once the remote command confirms exit 0.
pub struct StagedExtract {
    stage: tempfile::TempDir,
    dest_dir: PathBuf,
    placement: StagePlacement,
    stats: ExtractStats,
    staged_symlinks: BTreeMap<String, String>,
    staged_entries: BTreeSet<String>,
    staged_dirs: BTreeSet<String>,
    #[cfg(windows)]
    deferred_symlinks: Vec<PendingLink>,
    /// Links the OS refused to create for lack of privilege, settled by
    /// `options.fallback` before publishing.
    refused_symlinks: Vec<PendingLink>,
    max_bytes: u64,
    options: ExtractOptions,
    settled: Settled,
    /// Links created so far, with the Windows type they were created as.
    created_links: Vec<(PendingLink, bool)>,
}

impl StagedExtract {
    pub fn stats(&self) -> ExtractStats {
        self.stats
    }

    /// Publish the verified staged tree into the destination directory.
    ///
    /// - New destination: single atomic rename of the sibling staging directory.
    /// - Existing empty destination: atomic directory exchange (`renameat2` /
    ///   `renameatx_np` on Linux/macOS, or empty-dir swap on other OSes) that
    ///   never deletes concurrently created files (reverses exchange and falls
    ///   back to merge if the exchanged-out directory is non-empty).
    /// - Existing non-empty destination: full retained+staged symlink-chain
    ///   verification, preflighted conflict check, and O(depth)-fd
    ///   link-backed transactional merge that preserves the backup directory if
    ///   rollback ever fails.
    pub fn commit(self) -> Result<ExtractStats> {
        self.commit_report().map(|report| report.stats)
    }

    /// [`Self::commit`], also returning the symlinks that were not written.
    pub fn commit_report(self) -> Result<ExtractReport> {
        let mut this = self;
        match this.placement {
            StagePlacement::New => {
                let (links, dirs) = (this.staged_symlinks.clone(), this.staged_dirs.clone());
                this.materialize_links(&links, &dirs, &mut ChainWork::default())?;
                let stage_path = this.stage.keep();
                if let Err(err) = fs::rename(&stage_path, &this.dest_dir) {
                    let _ = fs::remove_dir_all(&stage_path);
                    return Err(err)
                        .with_context(|| format!("publishing `{}`", this.dest_dir.display()));
                }
                return Ok(ExtractReport {
                    stats: this.stats,
                    skipped_symlinks: this.settled.skipped,
                });
            }
            StagePlacement::SiblingForEmpty => {
                // Materialize links against the staged namespace only while
                // the destination is still empty; otherwise (now, or if the
                // swap falls back) the merge path below verifies the combined
                // namespace first and retypes links created here against it.
                let still_empty = fs::read_dir(&this.dest_dir)
                    .ok()
                    .is_some_and(|mut it| it.next().is_none());
                if still_empty {
                    let (links, dirs) = (this.staged_symlinks.clone(), this.staged_dirs.clone());
                    this.materialize_links(&links, &dirs, &mut ChainWork::default())?;
                    match try_atomic_swap_empty_dest(this.stage, &this.dest_dir)? {
                        None => {
                            return Ok(ExtractReport {
                                stats: this.stats,
                                skipped_symlinks: this.settled.skipped,
                            });
                        }
                        Some(stage) => this.stage = stage,
                    }
                }
                // Destination became non-empty concurrently: fall through to
                // the full retained-symlink + transactional merge path below.
            }
            StagePlacement::InsideExisting => {}
        }

        // Before modifying `dest_dir`, verify symlinks against the COMPLETE
        // final namespace (retained destination symlinks + staged symlinks),
        // including Unicode case-folded and normalization-safe equivalence.
        let skip_exact = if this.placement == StagePlacement::InsideExisting {
            this.stage
                .path()
                .file_name()
                .and_then(|s| s.to_str())
                .map(str::to_owned)
        } else {
            None
        };
        // One work budget per namespace check: acquiring the destination,
        // verifying the combined chains and indexing them again for typing
        // and settling. A pull runs at most three such checks (staged,
        // combined, and the published namespace after a fallback).
        let mut work = ChainWork::default();
        let retained = collect_retained_namespace(
            &this.dest_dir,
            skip_exact.as_deref(),
            &this.staged_entries,
            &mut work,
        )?;
        let mut combined_symlinks = retained.symlinks;
        for (k, v) in &this.staged_symlinks {
            combined_symlinks.insert(k.clone(), v.clone());
        }
        verify_symlink_chains_with(&combined_symlinks, &mut work)?;

        let mut combined_dirs = retained.dirs;
        combined_dirs.extend(this.staged_dirs.iter().cloned());
        #[cfg(windows)]
        this.retype_created_links(&combined_symlinks, &combined_dirs, &mut work)?;
        this.materialize_links(&combined_symlinks, &combined_dirs, &mut work)?;

        // A skipped link leaves whatever the destination holds at its path,
        // and a copied one is a file: re-verify the namespace that will
        // actually exist after publishing.
        if !this.settled.skipped.is_empty() || !this.settled.copied.is_empty() {
            let mut entries = this.staged_entries.clone();
            let mut staged = this.staged_symlinks.clone();
            for item in &this.settled.skipped {
                entries.remove(&item.path);
                staged.remove(&item.path);
            }
            for rel in &this.settled.copied {
                staged.remove(rel);
            }
            let mut work = ChainWork::default();
            let retained = collect_retained_namespace(
                &this.dest_dir,
                skip_exact.as_deref(),
                &entries,
                &mut work,
            )?;
            let mut final_symlinks = retained.symlinks;
            final_symlinks.extend(staged);
            verify_symlink_chains_with(&final_symlinks, &mut work)?;
        }

        // Perform dirfd-anchored (on Unix), preflighted, descriptor-bounded
        // transactional merge with preserved backup on rollback failure.
        let backup = tempfile::Builder::new()
            .prefix(".wssp-pull-bak-")
            .tempdir_in(&this.dest_dir)
            .with_context(|| {
                format!(
                    "creating rollback backup directory in `{}`",
                    this.dest_dir.display()
                )
            })?;
        publish_staged_tree_transactional(this.stage.path(), &this.dest_dir, backup)?;
        Ok(this.into_report())
    }

    /// Create the deferred (Windows) symlinks, typed file/dir against
    /// `typing_symlinks`/`typing_dirs`, then settle every link the OS refused
    /// to create inside the stage. Idempotent: both lists are drained.
    ///
    /// Invariant: callers run it only after the staged chain verification
    /// (`extract_tar_stream`) and before publishing, so a link that would be
    /// refused never reaches the fallback and a failure publishes nothing.
    fn materialize_links(
        &mut self,
        typing_symlinks: &BTreeMap<String, String>,
        typing_dirs: &BTreeSet<String>,
        work: &mut ChainWork,
    ) -> Result<()> {
        // Typing indexes the namespace (paid from `work`): only when a
        // deferred link needs it.
        #[cfg(windows)]
        let deferred = std::mem::take(&mut self.deferred_symlinks);
        #[cfg(windows)]
        let typing = if deferred.is_empty() {
            None
        } else {
            Some(LinkTyping::new(typing_symlinks, typing_dirs, work)?)
        };
        #[cfg(windows)]
        for (rel, link_path, link_target) in deferred {
            if !self.refused_symlinks.is_empty() {
                self.refused_symlinks.push((rel, link_path, link_target));
                continue;
            }
            let is_dir = typing
                .as_ref()
                .is_some_and(|t| t.is_dir(&rel, &link_target));
            match (self.options.create_link)(&link_target, &link_path, is_dir) {
                Ok(()) => self
                    .created_links
                    .push(((rel, link_path, link_target), is_dir)),
                Err(LinkError::NotPermitted(_)) => {
                    self.refused_symlinks.push((rel, link_path, link_target));
                }
                Err(LinkError::Other(err)) => {
                    return Err(err)
                        .with_context(|| format!("creating symlink `{}`", safe_text(&rel)));
                }
            }
        }
        #[cfg(not(windows))]
        let _ = (typing_symlinks, typing_dirs);

        self.undo_created_links_if_refused()?;
        let refused = std::mem::take(&mut self.refused_symlinks);
        if refused.is_empty() {
            return Ok(());
        }
        let max_bytes = self.max_bytes;
        let staged = links::StagedNamespace {
            symlinks: &self.staged_symlinks,
            entries: &self.staged_entries,
            dirs: &self.staged_dirs,
        };
        let settled = links::settle(
            &refused,
            self.stage.path(),
            &staged,
            self.options.fallback,
            max_bytes.saturating_sub(self.stats.extracted_bytes),
            || limit_error(size_cap_message(max_bytes)),
            work,
        )?;
        let not_written = u64::try_from(refused.len()).unwrap_or(u64::MAX);
        self.stats.symlinks = self.stats.symlinks.saturating_sub(not_written);
        self.stats.copied_symlinks += u64::try_from(settled.copied.len()).unwrap_or(u64::MAX);
        self.stats.extracted_bytes += settled.copied_bytes;
        self.settled.skipped.extend(settled.skipped);
        self.settled.copied.extend(settled.copied);
        Ok(())
    }

    /// Whether the account may create symlinks is one answer per pull: once
    /// the OS refuses one for lack of privilege, links this pull already
    /// created are removed again and every link goes through the fallback.
    ///
    /// Invariant: a published pull holds either all of its symlinks as links
    /// or none, so a created link's target never depends on a link that
    /// fell back (Windows file/dir typing is then always against the
    /// namespace that is published).
    fn undo_created_links_if_refused(&mut self) -> Result<()> {
        if self.refused_symlinks.is_empty() {
            return Ok(());
        }
        for ((rel, link_path, link_target), is_dir) in std::mem::take(&mut self.created_links) {
            let removed = if is_dir && cfg!(windows) {
                fs::remove_dir(&link_path)
            } else {
                fs::remove_file(&link_path)
            };
            removed.with_context(|| format!("removing symlink `{}`", safe_text(&rel)))?;
            self.refused_symlinks.push((rel, link_path, link_target));
        }
        Ok(())
    }

    /// Windows links created for an empty-destination swap that fell back to
    /// a merge were typed against the staged namespace only; recreate any
    /// whose file/dir type differs in the combined namespace. A recreation
    /// the OS refuses for lack of privilege makes every link of the pull fall
    /// back (the next `materialize_links` undoes and settles them); any other
    /// error fails the pull before publishing.
    #[cfg_attr(not(windows), allow(dead_code))]
    fn retype_created_links(
        &mut self,
        combined_symlinks: &BTreeMap<String, String>,
        combined_dirs: &BTreeSet<String>,
        work: &mut ChainWork,
    ) -> Result<()> {
        if self.created_links.is_empty() {
            return Ok(());
        }
        let typing = LinkTyping::new(combined_symlinks, combined_dirs, work)?;
        let mut refused = Vec::new();
        for idx in links_to_retype(&self.created_links, &typing) {
            let ((rel, link_path, link_target), was_dir) = &mut self.created_links[idx];
            let removed = if *was_dir {
                fs::remove_dir(&*link_path)
            } else {
                fs::remove_file(&*link_path)
            };
            removed.with_context(|| format!("retyping symlink `{}`", safe_text(rel)))?;
            match (self.options.create_link)(link_target, link_path, !*was_dir) {
                Ok(()) => *was_dir = !*was_dir,
                Err(LinkError::NotPermitted(_)) => {
                    refused.push(idx);
                    break;
                }
                Err(LinkError::Other(err)) => {
                    return Err(err)
                        .with_context(|| format!("creating symlink `{}`", safe_text(rel)));
                }
            }
        }
        for idx in refused.into_iter().rev() {
            let (pending, _) = self.created_links.remove(idx);
            self.refused_symlinks.push(pending);
        }
        Ok(())
    }

    fn into_report(self) -> ExtractReport {
        ExtractReport {
            stats: self.stats,
            skipped_symlinks: self.settled.skipped,
        }
    }
}

fn normalized_parent(dest_dir: &Path) -> &Path {
    dest_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn can_swap_empty_dest(dest_dir: &Path) -> bool {
    let Some(name) = dest_dir.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    if name.is_empty() || name == "." || name == ".." {
        return false;
    }
    let parent = normalized_parent(dest_dir);
    if let (Ok(cwd), Ok(canon)) = (std::env::current_dir(), fs::canonicalize(dest_dir))
        && cwd == canon
    {
        return false;
    }
    let is_empty = fs::read_dir(dest_dir)
        .ok()
        .is_some_and(|mut it| it.next().is_none());
    is_empty && parent.is_dir()
}

/// Atomically swap `stage` into an empty `dest_dir`.
///
/// Returns `Ok(None)` if the swap succeeded and the exchanged empty directory
/// was removed, or `Ok(Some(stage))` if `dest_dir` became non-empty so the
/// caller falls back to transactional merge. If an exchange cannot be reversed
/// or verified empty, disables `TempDir` auto-deletion via `.keep()` so
/// original files are never deleted on unwind.
fn try_atomic_swap_empty_dest(
    stage: tempfile::TempDir,
    dest_dir: &Path,
) -> Result<Option<tempfile::TempDir>> {
    let Some(dest_name) = dest_dir.file_name() else {
        return Ok(Some(stage));
    };
    let Some(stage_name) = stage.path().file_name().map(std::ffi::OsStr::to_os_string) else {
        return Ok(Some(stage));
    };
    let parent = normalized_parent(dest_dir);

    #[cfg(unix)]
    {
        use rustix::fd::AsFd;
        use rustix::fs::{AtFlags, CWD, Mode, OFlags, mkdirat, openat, renameat, unlinkat};

        let parent_fd = openat(
            CWD,
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)
        .with_context(|| format!("opening parent directory `{}`", parent.display()))?;

        // Verify `dest_name` is still a real directory (not swapped for a symlink) and empty.
        let _dest_fd = openat(
            parent_fd.as_fd(),
            dest_name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)
        .with_context(|| format!("verifying destination `{}`", dest_dir.display()))?;
        if fs::read_dir(dest_dir)?.next().is_some() {
            return Ok(Some(stage));
        }

        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        {
            use rustix::fs::{RenameFlags, renameat_with};
            match renameat_with(
                parent_fd.as_fd(),
                &stage_name,
                parent_fd.as_fd(),
                dest_name,
                RenameFlags::EXCHANGE,
            ) {
                Ok(()) => {
                    // `stage_name` now refers to the old destination directory.
                    // Remove it ONLY if it is still empty (`rmdir`); if files
                    // were created concurrently before the exchange, reverse the
                    // exchange so zero concurrent files are ever deleted.
                    match unlinkat(parent_fd.as_fd(), &stage_name, AtFlags::REMOVEDIR) {
                        Ok(()) => {
                            let _ = stage.keep();
                            return Ok(None);
                        }
                        Err(rustix::io::Errno::NOTEMPTY | rustix::io::Errno::EXIST) => {
                            if let Err(rev_err) = renameat_with(
                                parent_fd.as_fd(),
                                dest_name,
                                parent_fd.as_fd(),
                                &stage_name,
                                RenameFlags::EXCHANGE,
                            ) {
                                // Disarm TempDir drop unconditionally before returning.
                                let preserved = stage.keep();
                                bail!(
                                    "destination `{}` became non-empty during atomic swap and reversal failed ({}); original contents preserved at `{}`",
                                    dest_dir.display(),
                                    io::Error::from(rev_err),
                                    preserved.display()
                                );
                            }
                            return Ok(Some(stage));
                        }
                        Err(err) => {
                            // Disarm TempDir drop so the exchanged-out directory is never recursively deleted.
                            let preserved = stage.keep();
                            bail!(
                                "failed to remove exchanged empty directory for `{}` ({}); preserved at `{}`",
                                dest_dir.display(),
                                io::Error::from(err),
                                preserved.display()
                            );
                        }
                    }
                }
                Err(
                    rustix::io::Errno::NOSYS
                    | rustix::io::Errno::INVAL
                    | rustix::io::Errno::OPNOTSUPP,
                ) => {
                    // Filesystem does not support atomic exchange; fall through.
                }
                Err(err) => {
                    return Err(io::Error::from(err))
                        .with_context(|| format!("atomically replacing `{}`", dest_dir.display()));
                }
            }
        }

        // Fallback on Unix filesystems without RENAME_EXCHANGE: `rmdir` only
        // succeeds if `dest_name` is still empty.
        match unlinkat(parent_fd.as_fd(), dest_name, AtFlags::REMOVEDIR) {
            Ok(()) => {}
            Err(rustix::io::Errno::NOTEMPTY | rustix::io::Errno::EXIST) => return Ok(Some(stage)),
            Err(err) => {
                return Err(io::Error::from(err))
                    .with_context(|| format!("replacing empty `{}`", dest_dir.display()));
            }
        }
        let stage_path = stage.keep();
        if let Err(err) = renameat(parent_fd.as_fd(), &stage_name, parent_fd.as_fd(), dest_name) {
            let _ = mkdirat(
                parent_fd.as_fd(),
                dest_name,
                Mode::RUSR | Mode::WUSR | Mode::XUSR,
            );
            let _ = fs::remove_dir_all(&stage_path);
            return Err(io::Error::from(err))
                .with_context(|| format!("publishing `{}`", dest_dir.display()));
        }
        Ok(None)
    }

    #[cfg(not(unix))]
    {
        let _ = (parent, dest_name, stage_name);
        let meta = fs::symlink_metadata(dest_dir)?;
        if is_reparse_or_symlink(&meta) || !meta.is_dir() {
            bail!(
                "destination `{}` is no longer a directory",
                dest_dir.display()
            );
        }
        if fs::read_dir(dest_dir)?.next().is_some() {
            return Ok(Some(stage));
        }
        if let Err(err) = fs::remove_dir(dest_dir) {
            if err.kind() == io::ErrorKind::DirectoryNotEmpty {
                return Ok(Some(stage));
            }
            return Err(err).with_context(|| format!("replacing empty `{}`", dest_dir.display()));
        }
        let stage_path = stage.keep();
        if let Err(err) = fs::rename(&stage_path, dest_dir) {
            let _ = fs::create_dir(dest_dir);
            let _ = fs::remove_dir_all(&stage_path);
            return Err(err).with_context(|| format!("publishing `{}`", dest_dir.display()));
        }
        Ok(None)
    }
}

/// Extract a `.tar.gz` stream into a private staging directory with full
/// hostile-tarball verification, returning a [`StagedExtract`] that publishes
/// only when [`StagedExtract::commit`] is called.
pub fn extract_tar_gz_staged<R: Read, F: FnMut(u64)>(
    reader: R,
    dest_dir: &Path,
    limits: ExtractLimits,
    on_compressed_bytes: F,
) -> Result<StagedExtract> {
    extract_tar_gz_staged_with(
        reader,
        dest_dir,
        limits,
        ExtractOptions::default(),
        on_compressed_bytes,
    )
}

/// [`extract_tar_gz_staged`] with explicit symlink [`ExtractOptions`].
pub fn extract_tar_gz_staged_with<R: Read, F: FnMut(u64)>(
    reader: R,
    dest_dir: &Path,
    limits: ExtractLimits,
    options: ExtractOptions,
    on_compressed_bytes: F,
) -> Result<StagedExtract> {
    let existed = match fs::symlink_metadata(dest_dir) {
        Ok(meta) => {
            if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                return Err(anyhow::anyhow!(
                    "destination `{}` exists and is not a directory",
                    dest_dir.display()
                )
                .context(CodedError::new(ExitCode::Usage)));
            }
            true
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => {
            return Err(err)
                .with_context(|| format!("inspecting destination `{}`", dest_dir.display()));
        }
    };

    // Stage on the same filesystem so publishing is rename-only and a failure
    // leaves `dest_dir` completely untouched.
    let (stage, placement) = if !existed {
        let parent = dest_dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)
            .with_context(|| format!("creating parent directory `{}`", parent.display()))?;
        let tmp = tempfile::Builder::new()
            .prefix(".wssp-pull-")
            .tempdir_in(parent)
            .with_context(|| format!("creating staging directory in `{}`", parent.display()))?;
        (tmp, StagePlacement::New)
    } else if can_swap_empty_dest(dest_dir) {
        let parent = dest_dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        match tempfile::Builder::new()
            .prefix(".wssp-pull-")
            .tempdir_in(parent)
        {
            Ok(tmp) => (tmp, StagePlacement::SiblingForEmpty),
            Err(_) => {
                // Parent not writable; stage inside `dest_dir`.
                let tmp = tempfile::Builder::new()
                    .prefix(".wssp-pull-")
                    .tempdir_in(dest_dir)
                    .with_context(|| {
                        format!("creating staging directory in `{}`", dest_dir.display())
                    })?;
                (tmp, StagePlacement::InsideExisting)
            }
        }
    } else {
        let tmp = tempfile::Builder::new()
            .prefix(".wssp-pull-")
            .tempdir_in(dest_dir)
            .with_context(|| format!("creating staging directory in `{}`", dest_dir.display()))?;
        (tmp, StagePlacement::InsideExisting)
    };

    let counting = CountingReader {
        inner: reader,
        bytes: 0,
        on_bytes: on_compressed_bytes,
    };
    let buf_reader = BufReader::new(counting);
    let mut gz = GzDecoder::new(buf_reader);

    let ExtractedStage {
        mut stats,
        symlinks,
        entries,
        dirs,
        #[cfg(windows)]
        deferred_symlinks,
        refused_symlinks,
        created_links,
    } = extract_tar_stream(&mut gz, stage.path(), limits, options.create_link)?;
    drain_tar_zero_trailer(&mut gz)?;
    let mut buf_reader = gz.into_inner();
    drain_gzip_trailing_nuls(&mut buf_reader)?;
    stats.compressed_bytes = buf_reader.into_inner().bytes;

    Ok(StagedExtract {
        stage,
        dest_dir: dest_dir.to_path_buf(),
        placement,
        stats,
        staged_symlinks: symlinks,
        staged_entries: entries,
        staged_dirs: dirs,
        #[cfg(windows)]
        deferred_symlinks,
        refused_symlinks,
        max_bytes: limits.max_bytes,
        options,
        settled: Settled::default(),
        created_links,
    })
}

/// Extract and immediately publish a `.tar.gz` stream into `dest_dir`.
#[cfg(test)]
pub fn extract_tar_gz<R: Read, F: FnMut(u64)>(
    reader: R,
    dest_dir: &Path,
    limits: ExtractLimits,
    on_compressed_bytes: F,
) -> Result<ExtractStats> {
    extract_tar_gz_staged(reader, dest_dir, limits, on_compressed_bytes)?.commit()
}

fn limit_error(message: String) -> anyhow::Error {
    anyhow::Error::msg(message).context(CodedError::new(ExitCode::LimitReached))
}

/// Drain the remaining decompressed bytes after the two-zero-block tar EOF
/// marker so `GzDecoder` verifies the gzip CRC32 and ISIZE trailer. Only zero
/// padding bytes (up to `MAX_TRAILING_AFTER_EOF`) are permitted.
fn drain_tar_zero_trailer<R: Read>(reader: &mut R) -> Result<()> {
    let mut buf = [0_u8; 8192];
    let mut extra = 0_u64;
    loop {
        let n = reader
            .read(&mut buf)
            .context("verifying gzip archive trailer")?;
        if n == 0 {
            return Ok(());
        }
        if buf[..n].iter().any(|&b| b != 0) {
            bail!("archive contains unexpected non-zero trailing data after tar EOF");
        }
        extra = extra.saturating_add(n as u64);
        if extra > MAX_TRAILING_AFTER_EOF {
            return Err(limit_error(
                "archive contains excessive trailing padding after tar EOF".to_owned(),
            ));
        }
    }
}

/// Validate all remaining raw bytes after the gzip member trailer through
/// transport EOF. Only NUL block padding (up to `MAX_GZIP_TRAILING_NUL_BYTES`,
/// matching BSD `tar`'s 10 KiB blocking factor) is allowed; any non-zero byte
/// (corrupt suffix or hidden additional gzip member) is rejected.
fn drain_gzip_trailing_nuls<R: Read>(reader: &mut R) -> Result<()> {
    let mut buf = [0_u8; 8192];
    let mut extra = 0_u64;
    loop {
        let n = reader
            .read(&mut buf)
            .context("reading compressed stream trailer")?;
        if n == 0 {
            return Ok(());
        }
        if buf[..n].iter().any(|&b| b != 0) {
            bail!("compressed stream contains trailing non-zero data or extra gzip member");
        }
        extra = extra.saturating_add(n as u64);
        if extra > MAX_GZIP_TRAILING_NUL_BYTES {
            return Err(limit_error(
                "compressed stream contains excessive trailing NUL padding".to_owned(),
            ));
        }
    }
}

#[derive(Default, Clone)]
struct PaxOverrides {
    path: Option<String>,
    linkpath: Option<String>,
    size: Option<u64>,
}

struct ExtractedStage {
    stats: ExtractStats,
    symlinks: BTreeMap<String, String>,
    entries: BTreeSet<String>,
    dirs: BTreeSet<String>,
    #[cfg(windows)]
    deferred_symlinks: Vec<PendingLink>,
    refused_symlinks: Vec<PendingLink>,
    created_links: Vec<(PendingLink, bool)>,
}

fn extract_tar_stream<R: Read>(
    reader: &mut R,
    stage_root: &Path,
    limits: ExtractLimits,
    create_link: LinkCreator,
) -> Result<ExtractedStage> {
    let mut stats = ExtractStats::default();
    let mut entries_seen: u64 = 0;
    let mut non_payload_bytes: u64 = 0;
    let non_payload_cap = limits
        .max_entries
        .saturating_mul(1024)
        .clamp(16 * 1024 * 1024, 256 * 1024 * 1024);

    let mut global_pax = PaxOverrides::default();
    let mut next_pax = PaxOverrides::default();
    let mut gnu_longname: Option<String> = None;
    let mut gnu_longlink: Option<String> = None;
    let mut symlinks: BTreeMap<String, String> = BTreeMap::new();
    let mut staged_entries: BTreeSet<String> = BTreeSet::new();
    let mut path_aliases = PathAliases::default();
    let mut created_stage_dirs: BTreeSet<String> = BTreeSet::new();
    let mut created_dirs: Vec<(PathBuf, u32)> = Vec::new();
    #[cfg(windows)]
    let mut deferred_symlinks: Vec<PendingLink> = Vec::new();
    #[cfg_attr(windows, allow(unused_mut))]
    let mut refused_symlinks: Vec<PendingLink> = Vec::new();
    #[cfg_attr(windows, allow(unused_mut))]
    let mut created_links: Vec<(PendingLink, bool)> = Vec::new();
    #[cfg(windows)]
    let _ = create_link;
    let mut saw_any_block = false;
    let mut zero_blocks = 0_u8;
    let mut header = [0_u8; BLOCK_SIZE];
    let mut copy_buf = vec![0_u8; IO_BUF_SIZE];

    loop {
        match read_block(reader, &mut header)? {
            BlockRead::Eof => {
                if !saw_any_block {
                    bail!("empty tar stream (missing end-of-archive blocks)");
                }
                if zero_blocks < 2 {
                    bail!("unexpected EOF in tar stream (missing end-of-archive zero blocks)");
                }
                break;
            }
            BlockRead::Full => {
                saw_any_block = true;
            }
        }
        non_payload_bytes = non_payload_bytes.saturating_add(BLOCK_SIZE as u64);
        if non_payload_bytes > non_payload_cap {
            return Err(limit_error(
                "archive metadata exceeds safety limit (possible tar bomb)".to_owned(),
            ));
        }

        if header.iter().all(|&b| b == 0) {
            zero_blocks += 1;
            if zero_blocks >= 2 {
                break;
            }
            continue;
        }
        if zero_blocks > 0 {
            bail!("corrupt tar stream: single zero block followed by non-zero header");
        }

        verify_checksum(&header)?;
        let typeflag = header[156];
        let ustar_size =
            parse_octal(&header[124..136]).context("invalid size field in tar header")?;

        // Handle metadata pseudo-entries before counting them as filesystem entries.
        if matches!(typeflag, b'x' | b'g' | b'L' | b'K') {
            if ustar_size > MAX_EXTENDED_HEADER_BYTES {
                return Err(limit_error(format!(
                    "extended tar header ({ustar_size} bytes) exceeds {MAX_EXTENDED_HEADER_BYTES}-byte limit"
                )));
            }
            non_payload_bytes = non_payload_bytes.saturating_add(ustar_size);
            if non_payload_bytes > non_payload_cap {
                return Err(limit_error(
                    "archive metadata exceeds safety limit".to_owned(),
                ));
            }
            let payload = read_exact_vec(reader, ustar_size as usize)?;
            skip_padding(reader, ustar_size)?;
            match typeflag {
                b'x' => parse_pax_records(&payload, &mut next_pax)?,
                b'g' => parse_pax_records(&payload, &mut global_pax)?,
                b'L' => {
                    let s = parse_gnu_string(&payload)?;
                    gnu_longname = Some(s);
                }
                b'K' => {
                    let s = parse_gnu_string(&payload)?;
                    gnu_longlink = Some(s);
                }
                _ => unreachable!(),
            }
            continue;
        }

        entries_seen += 1;
        if entries_seen > limits.max_entries {
            return Err(limit_error(format!(
                "pulled archive exceeds the {}-entry limit",
                limits.max_entries
            )));
        }

        let mode = u32::try_from(parse_octal(&header[100..108]).unwrap_or(0o644)).unwrap_or(0o644);
        let size = next_pax.size.or(global_pax.size).unwrap_or(ustar_size);

        // A global PAX path or link target is stored once but copied into
        // every later entry; each copy is charged to the metadata cap so one
        // header cannot amplify into gigabytes of names and targets.
        let mut inherited_bytes = 0_u64;
        let raw_name = if let Some(p) = next_pax.path.take() {
            p
        } else if let Some(p) = gnu_longname.take() {
            p
        } else if let Some(p) = global_pax.path.clone() {
            inherited_bytes += p.len() as u64;
            p
        } else {
            ustar_name(&header)?
        };

        let raw_link = if let Some(l) = next_pax.linkpath.take() {
            Some(l)
        } else if let Some(l) = gnu_longlink.take() {
            Some(l)
        } else if let Some(l) = global_pax.linkpath.clone() {
            inherited_bytes += l.len() as u64;
            Some(l)
        } else {
            let s = c_string(&header[157..257])?;
            (!s.is_empty()).then_some(s)
        };
        next_pax = PaxOverrides::default();
        non_payload_bytes = non_payload_bytes.saturating_add(inherited_bytes);
        if non_payload_bytes > non_payload_cap {
            return Err(limit_error(
                "archive metadata exceeds safety limit (global PAX values repeated across entries)"
                    .to_owned(),
            ));
        }

        match typeflag {
            b'0' | 0 => {
                let rel = validate_extract_path(&raw_name, false)?;
                let checked = path_aliases.check(&rel)?;
                let Some(new_total) = stats.extracted_bytes.checked_add(size) else {
                    return Err(limit_error(size_cap_message(limits.max_bytes)));
                };
                if new_total > limits.max_bytes {
                    return Err(limit_error(size_cap_message(limits.max_bytes)));
                }
                checked.refuse_under_link(&rel)?;
                if symlinks.contains_key(&rel) {
                    bail!(
                        "hostile archive entry `{}` collides with existing directory or symlink",
                        safe_text(&rel)
                    );
                }
                let target = safe_join_no_symlink(
                    stage_root,
                    &rel,
                    true,
                    &mut created_stage_dirs,
                    &mut entries_seen,
                    limits.max_entries,
                )?;
                if let Ok(existing) = fs::symlink_metadata(&target) {
                    if is_reparse_or_symlink(&existing) || existing.is_dir() {
                        bail!(
                            "hostile archive entry `{}` collides with existing directory or symlink",
                            safe_text(&rel)
                        );
                    }
                    if !staged_entries.contains(&rel) {
                        bail!(
                            "hostile archive entry `{}` collides with a filesystem-aliased entry",
                            safe_text(&rel)
                        );
                    }
                    fs::remove_file(&target)?;
                }
                let mut file = create_new_nofollow(&target)
                    .with_context(|| format!("creating extracted file `{}`", safe_text(&rel)))?;
                let mut remaining = size;
                while remaining > 0 {
                    let want = usize::try_from(remaining.min(copy_buf.len() as u64))
                        .unwrap_or(IO_BUF_SIZE);
                    let n = reader
                        .read(&mut copy_buf[..want])
                        .with_context(|| format!("reading archive entry `{}`", safe_text(&rel)))?;
                    if n == 0 {
                        bail!(
                            "unexpected EOF while reading archive entry `{}`",
                            safe_text(&rel)
                        );
                    }
                    stats.extracted_bytes = stats.extracted_bytes.saturating_add(n as u64);
                    if stats.extracted_bytes > limits.max_bytes {
                        return Err(limit_error(size_cap_message(limits.max_bytes)));
                    }
                    file.write_all(&copy_buf[..n])
                        .with_context(|| format!("writing extracted file `{}`", safe_text(&rel)))?;
                    remaining -= n as u64;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    // Strip setuid/setgid/sticky bits.
                    let safe_mode = mode & 0o777;
                    file.set_permissions(fs::Permissions::from_mode(safe_mode))
                        .with_context(|| format!("setting permissions on `{}`", safe_text(&rel)))?;
                }
                skip_padding(reader, size)?;
                staged_entries.insert(rel);
                stats.files += 1;
            }
            b'5' => {
                if size != 0 {
                    bail!(
                        "hostile archive directory `{}` carries non-zero payload size",
                        safe_text(&raw_name)
                    );
                }
                let rel = validate_extract_path(&raw_name, true)?;
                if !rel.is_empty() {
                    path_aliases.check(&rel)?.refuse_under_link(&rel)?;
                    if symlinks.contains_key(&rel) {
                        bail!(
                            "hostile archive directory `{}` collides with non-directory",
                            safe_text(&rel)
                        );
                    }
                    let target = safe_join_no_symlink(
                        stage_root,
                        &rel,
                        true,
                        &mut created_stage_dirs,
                        &mut entries_seen,
                        limits.max_entries,
                    )?;
                    match fs::symlink_metadata(&target) {
                        Ok(meta) if meta.is_dir() && !is_reparse_or_symlink(&meta) => {
                            if !created_stage_dirs.contains(&rel) {
                                bail!(
                                    "hostile archive directory `{}` collides with a filesystem-aliased directory",
                                    safe_text(&rel)
                                );
                            }
                        }
                        Ok(_) => {
                            bail!(
                                "hostile archive directory `{}` collides with non-directory",
                                safe_text(&rel)
                            );
                        }
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            fs::create_dir(&target).with_context(|| {
                                format!("creating directory `{}`", safe_text(&rel))
                            })?;
                            created_stage_dirs.insert(rel.clone());
                        }
                        Err(err) => return Err(err.into()),
                    }
                    created_dirs.push((target, (mode & 0o777) | 0o700));
                    staged_entries.insert(rel);
                    stats.directories += 1;
                }
            }
            b'2' => {
                if size != 0 {
                    bail!(
                        "hostile archive symlink `{}` carries non-zero payload size",
                        safe_text(&raw_name)
                    );
                }
                let rel = validate_extract_path(&raw_name, false)?;
                let checked = path_aliases.check(&rel)?;
                let link_target = raw_link.filter(|s| !s.is_empty()).ok_or_else(|| {
                    anyhow::anyhow!("symlink `{}` has an empty target", safe_text(&rel))
                })?;
                validate_symlink_target(&rel, &link_target)?;
                checked.refuse_under_link(&rel)?;
                if symlinks.contains_key(&rel) {
                    bail!(
                        "hostile archive symlink `{}` collides with an existing entry",
                        safe_text(&rel)
                    );
                }
                let target = safe_join_no_symlink(
                    stage_root,
                    &rel,
                    true,
                    &mut created_stage_dirs,
                    &mut entries_seen,
                    limits.max_entries,
                )?;
                if fs::symlink_metadata(&target).is_ok() {
                    bail!(
                        "hostile archive symlink `{}` collides with an existing entry",
                        safe_text(&rel)
                    );
                }
                // Windows types each link file/dir against the complete
                // namespace, so it is created in `StagedExtract::commit`.
                // After one refusal no further link of this pull is created
                // (`StagedExtract::undo_created_links_if_refused`).
                #[cfg(not(windows))]
                let outcome = if refused_symlinks.is_empty() {
                    create_link(&link_target, &target, false)
                } else {
                    Err(LinkError::NotPermitted(io::Error::other(
                        "an earlier symlink of this pull was refused",
                    )))
                };
                #[cfg(not(windows))]
                match outcome {
                    Ok(()) => {
                        created_links.push(((rel.clone(), target, link_target.clone()), false))
                    }
                    Err(LinkError::NotPermitted(_)) => {
                        refused_symlinks.push((rel.clone(), target, link_target.clone()));
                    }
                    Err(LinkError::Other(err)) => {
                        return Err(err)
                            .with_context(|| format!("creating symlink `{}`", safe_text(&rel)));
                    }
                }
                #[cfg(windows)]
                deferred_symlinks.push((rel.clone(), target, link_target.clone()));
                path_aliases.mark_link(&checked);
                symlinks.insert(rel.clone(), link_target);
                staged_entries.insert(rel);
                stats.symlinks += 1;
            }
            b'1' => bail!(
                "hostile archive entry `{}`: hard links are not allowed",
                safe_text(&raw_name)
            ),
            b'3' | b'4' => bail!(
                "hostile archive entry `{}`: device files are not allowed",
                safe_text(&raw_name)
            ),
            b'6' => bail!(
                "hostile archive entry `{}`: FIFO/named pipes are not allowed",
                safe_text(&raw_name)
            ),
            other => bail!(
                "unsupported archive entry `{}` (type 0x{other:02x})",
                safe_text(&raw_name)
            ),
        }
    }

    // Verify no combination of extracted symlinks can chain out of the root
    // (exact-case, Unicode case-folded, and normalization-safe).
    verify_symlink_chains(&symlinks)?;

    // Apply sanitized directory modes deepest-first (keeping user rwx).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (dir, mode) in created_dirs.into_iter().rev() {
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(mode));
        }
    }
    #[cfg(not(unix))]
    let _ = created_dirs;

    Ok(ExtractedStage {
        stats,
        symlinks,
        entries: staged_entries,
        dirs: created_stage_dirs,
        #[cfg(windows)]
        deferred_symlinks,
        refused_symlinks,
        created_links,
    })
}

/// Case-insensitive collision check over every component prefix of every
/// extracted path (including synthesized parent directories such as `Dir/a`
/// vs `dir/b`), and the archive's own symlinks among those prefixes.
///
/// Invariants:
/// - Two distinct prefixes never fold to the same lowercase path.
/// - No entry is written at or under a path the archive declared a symlink,
///   on every OS. Created links make the on-disk checks in
///   [`safe_join_no_symlink`] refuse it; deferred links (always on Windows,
///   and links the OS refused to create) are not on disk, so
///   [`CheckedPath::refuse_under_link`] (same wording) does it. Callers refuse
///   an exact match with their arm's message.
///
/// Kept as a trie of lowercased segments so checking a path costs O(its bytes)
/// and storage stays O(distinct segment bytes), whatever the depth. Lowercasing
/// per segment equals lowercasing the prefix: no case mapping crosses `/`. A
/// checked path matches every node's first spelling, so a node is exactly one
/// prefix and can carry its symlink mark.
#[derive(Default)]
struct PathAliases {
    nodes: Vec<AliasNode>,
}

#[derive(Default)]
struct AliasNode {
    /// Lowercased segment -> (child node, first spelling seen).
    children: HashMap<String, (usize, String)>,
    /// The archive declared a symlink at exactly this path.
    link: bool,
}

/// A path that passed [`PathAliases::check`].
#[derive(Debug)]
struct CheckedPath {
    node: usize,
    /// Byte length of the shortest proper prefix that is an archive symlink.
    under_link: Option<usize>,
}

impl CheckedPath {
    fn refuse_under_link(&self, rel: &str) -> Result<()> {
        if let Some(end) = self.under_link {
            bail!(
                "hostile archive path `{}` traverses symlink `{}`",
                safe_text(rel),
                safe_text(&rel[..end])
            );
        }
        Ok(())
    }
}

impl PathAliases {
    fn check(&mut self, rel: &str) -> Result<CheckedPath> {
        if self.nodes.is_empty() {
            self.nodes.push(AliasNode::default());
        }
        let mut node = 0;
        let mut start = 0;
        let mut under_link = None;
        for seg in rel.split('/') {
            if under_link.is_none() && start > 0 && self.nodes[node].link {
                under_link = Some(start - 1);
            }
            let key = seg.to_lowercase();
            node = match self.nodes[node].children.get(&key) {
                Some((child, first)) if first == seg => *child,
                Some((_, first)) => bail!(
                    "hostile archive path `{}` collides case-insensitively with `{}{}`",
                    safe_text(&rel[..start + seg.len()]),
                    safe_text(&rel[..start]),
                    safe_text(first)
                ),
                None => {
                    let child = self.nodes.len();
                    self.nodes.push(AliasNode::default());
                    self.nodes[node]
                        .children
                        .insert(key, (child, seg.to_owned()));
                    child
                }
            };
            start += seg.len() + 1;
        }
        Ok(CheckedPath { node, under_link })
    }

    /// Record that the archive declared a symlink at `path`.
    fn mark_link(&mut self, path: &CheckedPath) {
        self.nodes[path.node].link = true;
    }
}

/// File/dir typing of Windows links against one namespace, independent of
/// link creation order on disk (`symlink_dir` vs `symlink_file`). Built once
/// per namespace so typing N links is not quadratic.
#[cfg_attr(not(windows), allow(dead_code))]
struct LinkTyping<'a> {
    index: links::LinkIndex<'a>,
    dirs: &'a BTreeSet<String>,
    folded_dirs: BTreeSet<String>,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl<'a> LinkTyping<'a> {
    /// Paid from `work` before it is built.
    fn new(
        symlinks: &'a BTreeMap<String, String>,
        dirs: &'a BTreeSet<String>,
        work: &mut ChainWork,
    ) -> Result<Self> {
        let index = links::LinkIndex::folded(symlinks, work)?;
        let dir_bytes: usize = dirs.iter().map(String::len).sum();
        work.charge(dirs.len(), 2 * dir_bytes, "link typing")?;
        Ok(Self {
            index,
            dirs,
            folded_dirs: dirs.iter().map(|d| d.to_lowercase()).collect(),
        })
    }

    fn is_dir(&self, entry_path: &str, target: &str) -> bool {
        match links::resolve_link(entry_path, target, &self.index, None) {
            None => false,
            Some(resolved) => {
                resolved.path.is_empty()
                    || self.dirs.contains(&resolved.path)
                    || self.folded_dirs.contains(&resolved.path.to_lowercase())
            }
        }
    }
}

/// Indexes of created links whose type differs under `typing`.
#[cfg_attr(not(windows), allow(dead_code))]
fn links_to_retype(created: &[(PendingLink, bool)], typing: &LinkTyping<'_>) -> Vec<usize> {
    created
        .iter()
        .enumerate()
        .filter(|(_, ((rel, _, target), was_dir))| typing.is_dir(rel, target) != *was_dir)
        .map(|(idx, _)| idx)
        .collect()
}

#[cfg(test)]
fn resolve_symlink_is_dir(
    entry_path: &str,
    target: &str,
    symlinks: &BTreeMap<String, String>,
    dirs: &BTreeSet<String>,
) -> bool {
    LinkTyping::new(symlinks, dirs, &mut ChainWork::default())
        .is_ok_and(|typing| typing.is_dir(entry_path, target))
}

fn size_cap_message(max_bytes: u64) -> String {
    format!(
        "pulled archive exceeds the {} size limit (pass `--max-size` to raise it)",
        format_bytes(max_bytes)
    )
}

/// Format a byte count for human-readable output and diagnostics.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

enum BlockRead {
    Full,
    Eof,
}

fn read_block<R: Read>(reader: &mut R, buf: &mut [u8; BLOCK_SIZE]) -> Result<BlockRead> {
    let mut offset = 0;
    while offset < BLOCK_SIZE {
        let n = reader.read(&mut buf[offset..])?;
        if n == 0 {
            if offset == 0 {
                return Ok(BlockRead::Eof);
            }
            bail!("truncated tar header block ({offset} of {BLOCK_SIZE} bytes)");
        }
        offset += n;
    }
    Ok(BlockRead::Full)
}

fn read_exact_vec<R: Read>(reader: &mut R, len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0_u8; len];
    reader
        .read_exact(&mut buf)
        .context("unexpected EOF in tar extended header")?;
    Ok(buf)
}

fn skip_padding<R: Read>(reader: &mut R, size: u64) -> Result<()> {
    let rem = (size % BLOCK_SIZE as u64) as usize;
    if rem != 0 {
        let mut pad = [0_u8; BLOCK_SIZE];
        reader
            .read_exact(&mut pad[..BLOCK_SIZE - rem])
            .context("unexpected EOF in tar padding")?;
    }
    Ok(())
}

fn verify_checksum(header: &[u8; BLOCK_SIZE]) -> Result<()> {
    let expected =
        parse_octal(&header[148..156]).context("invalid checksum field in tar header")?;
    let mut unsigned: u64 = 0;
    let mut signed: i64 = 0;
    for (idx, &byte) in header.iter().enumerate() {
        let b = if (148..156).contains(&idx) {
            b' '
        } else {
            byte
        };
        unsigned += u64::from(b);
        signed += i64::from(b as i8);
    }
    if expected != unsigned && i64::try_from(expected).ok() != Some(signed) {
        bail!("corrupt tar header checksum");
    }
    Ok(())
}

fn parse_octal(field: &[u8]) -> Result<u64> {
    // Handle GNU base-256 binary encoding (high bit set on first byte).
    if let Some(&first) = field.first()
        && first & 0x80 != 0
    {
        if first & 0x40 != 0 {
            bail!("negative binary tar header field");
        }
        let mut acc: u64 = u64::from(first & 0x7f);
        for &b in &field[1..] {
            acc = acc
                .checked_mul(256)
                .and_then(|v| v.checked_add(u64::from(b)))
                .ok_or_else(|| anyhow::anyhow!("tar header field overflow"))?;
        }
        return Ok(acc);
    }
    let trimmed = field
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .collect::<Vec<u8>>();
    let text = std::str::from_utf8(&trimmed)
        .context("non-UTF-8 numeric tar field")?
        .trim();
    if text.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(text, 8).context("non-octal tar header field")
}

fn c_string(field: &[u8]) -> Result<String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let text = std::str::from_utf8(&field[..end]).context("non-UTF-8 path in tar header")?;
    Ok(text.to_owned())
}

fn ustar_name(header: &[u8; BLOCK_SIZE]) -> Result<String> {
    let name = c_string(&header[0..100])?;
    let prefix = if &header[257..262] == b"ustar" {
        c_string(&header[345..500])?
    } else {
        String::new()
    };
    if prefix.is_empty() {
        Ok(name)
    } else if name.is_empty() {
        Ok(prefix)
    } else {
        Ok(format!("{prefix}/{name}"))
    }
}

fn parse_gnu_string(payload: &[u8]) -> Result<String> {
    let trimmed = payload.strip_suffix(b"\0").unwrap_or(payload);
    if trimmed.contains(&0) {
        bail!("NUL byte in GNU tar long path");
    }
    Ok(std::str::from_utf8(trimmed)
        .context("non-UTF-8 GNU tar long path")?
        .to_owned())
}

fn parse_pax_records(mut data: &[u8], out: &mut PaxOverrides) -> Result<()> {
    while !data.is_empty() {
        let Some(space) = data.iter().position(|&b| b == b' ') else {
            bail!("malformed PAX header record");
        };
        let len_str = std::str::from_utf8(&data[..space]).context("invalid PAX length")?;
        let len: usize = len_str.parse().context("invalid PAX record length")?;
        if len < space + 2 || len > data.len() {
            bail!("truncated or invalid PAX record length");
        }
        let record = &data[space + 1..len];
        let record = record
            .strip_suffix(b"\n")
            .ok_or_else(|| anyhow::anyhow!("PAX record missing newline"))?;
        if let Some(eq) = record.iter().position(|&b| b == b'=') {
            let key = std::str::from_utf8(&record[..eq]).context("invalid PAX key")?;
            let val = std::str::from_utf8(&record[eq + 1..]).context("invalid PAX value")?;
            match key {
                "path" => out.path = Some(val.to_owned()),
                "linkpath" => out.linkpath = Some(val.to_owned()),
                "size" => {
                    let parsed: u64 = val.parse().context("invalid PAX size")?;
                    out.size = Some(parsed);
                }
                _ => {}
            }
        }
        data = &data[len..];
    }
    Ok(())
}

/// Validate and normalize an archive path; returns a clean relative forward-slash
/// path (empty only for `.`/`./` when `allow_root_dir` is true).
///
/// Rejects NUL bytes, backslashes, leading `/`, `..`, colons / Windows drive
/// prefixes in ANY component (including after leading `./`), and verifies every
/// native `std::path::Component` is `Component::Normal`.
pub fn validate_extract_path(raw: &str, allow_root_dir: bool) -> Result<String> {
    if raw.len() > MAX_PATH_LEN {
        bail!("hostile archive path exceeds {MAX_PATH_LEN}-byte length limit");
    }
    if raw.contains('\0') {
        bail!("hostile archive path contains NUL byte");
    }
    if raw.contains('\\') {
        bail!(
            "hostile archive path `{}` contains backslash",
            safe_text(raw)
        );
    }
    if raw.starts_with('/') {
        bail!(
            "hostile archive path `{}`: absolute paths are not allowed",
            safe_text(raw)
        );
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => bail!(
                "hostile archive path `{}`: `..` traversal is not allowed",
                safe_text(raw)
            ),
            other => {
                if other.contains(':') {
                    bail!(
                        "hostile archive path `{}`: drive prefixes and colons are not allowed",
                        safe_text(raw)
                    );
                }
                // Confirm the OS path parser agrees this is a single normal segment.
                let mut comps = Path::new(other).components();
                match (comps.next(), comps.next()) {
                    (Some(Component::Normal(_)), None) => {}
                    _ => bail!(
                        "hostile archive path `{}`: invalid path component `{}`",
                        safe_text(raw),
                        safe_text(other)
                    ),
                }
                parts.push(other);
                if parts.len() > MAX_PATH_DEPTH {
                    bail!("hostile archive path exceeds {MAX_PATH_DEPTH}-segment depth limit");
                }
            }
        }
    }
    if parts.is_empty() {
        if allow_root_dir {
            return Ok(String::new());
        }
        bail!("hostile archive path `{}`: empty path", safe_text(raw));
    }
    Ok(parts.join("/"))
}

/// Validate that a symlink at relative `entry_path` with `link_target` is
/// relative and lexically contained within the extraction root.
pub fn validate_symlink_target(entry_path: &str, link_target: &str) -> Result<()> {
    if link_target.len() > MAX_PATH_LEN {
        bail!(
            "hostile symlink `{}`: target exceeds {MAX_PATH_LEN}-byte limit",
            safe_text(entry_path)
        );
    }
    if link_target.is_empty() || link_target.contains('\0') {
        bail!(
            "hostile symlink `{}`: empty or NUL target",
            safe_text(entry_path)
        );
    }
    if link_target.contains('\\') {
        bail!(
            "hostile symlink `{}`: backslash in target `{}`",
            safe_text(entry_path),
            safe_text(link_target)
        );
    }
    if link_target.starts_with('/') || link_target.contains(':') {
        bail!(
            "hostile symlink `{}` -> `{}`: absolute or drive-prefixed targets are not allowed",
            safe_text(entry_path),
            safe_text(link_target)
        );
    }
    let parent_depth = entry_path.split('/').count().saturating_sub(1);
    let mut depth = parent_depth;
    for seg in link_target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if depth == 0 {
                    bail!(
                        "hostile symlink `{}` -> `{}`: target escapes destination directory",
                        safe_text(entry_path),
                        safe_text(link_target)
                    );
                }
                depth -= 1;
            }
            _ => depth += 1,
        }
    }
    Ok(())
}

struct RetainedNamespace {
    symlinks: BTreeMap<String, String>,
    dirs: BTreeSet<String>,
}

/// Collect symlinks and directories already present in `dest_dir` that will be
/// retained after merging `staged_entries` (never following symlinks).
/// Fails closed if any entry cannot be inspected, is non-UTF-8, or if
/// `dest_dir` exceeds the inspectable entry budget.
fn collect_retained_namespace(
    dest_dir: &Path,
    skip_exact_top: Option<&str>,
    staged_entries: &BTreeSet<String>,
    work: &mut ChainWork,
) -> Result<RetainedNamespace> {
    let mut out = RetainedNamespace {
        symlinks: BTreeMap::new(),
        dirs: BTreeSet::new(),
    };
    let mut visited = 0_u64;
    // Iterative, so a deep destination costs no stack; every entry's
    // relative path, full path and link target is paid for (in `work`, the
    // same budget that then verifies the namespace) before it is built.
    let mut pending: Vec<(PathBuf, String)> = vec![(dest_dir.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = pending.pop() {
        for item in fs::read_dir(&dir)
            .with_context(|| format!("inspecting destination directory `{}`", dir.display()))?
        {
            let item = item?;
            let name = item.file_name();
            let name_str = name.to_str().ok_or_else(|| {
                anyhow::anyhow!(
                    "destination `{}` contains a non-UTF-8 entry; refusing to merge without full symlink verification",
                    dir.display()
                )
            })?;
            if prefix.is_empty() && skip_exact_top == Some(name_str) {
                continue;
            }
            visited += 1;
            if visited > DEFAULT_PULL_MAX_ENTRIES {
                return Err(limit_error(format!(
                    "destination `{}` exceeds {DEFAULT_PULL_MAX_ENTRIES} entries; refusing merge because symlink safety cannot be verified",
                    dir.display()
                )));
            }
            work.charge(
                1,
                2 * (prefix.len() + 1 + name_str.len()) + dir.as_os_str().len(),
                name_str,
            )?;
            let rel = if prefix.is_empty() {
                name_str.to_owned()
            } else {
                format!("{prefix}/{name_str}")
            };
            let path = dir.join(&name);
            let meta = fs::symlink_metadata(&path)
                .with_context(|| format!("inspecting destination entry `{}`", safe_text(&rel)))?;
            if is_reparse_or_symlink(&meta) {
                // Only exclude an existing symlink when the exact relative path is
                // overwritten (never drop retained symlinks on case-sensitive FSes).
                if staged_entries.contains(&rel) {
                    continue;
                }
                let target = fs::read_link(&path).with_context(|| {
                    format!("reading destination symlink `{}`", safe_text(&rel))
                })?;
                let t = target.to_str().ok_or_else(|| {
                    anyhow::anyhow!(
                        "destination symlink `{}` has a non-UTF-8 target; refusing merge",
                        safe_text(&rel)
                    )
                })?;
                work.charge(0, t.len(), &rel)?;
                // Links `pull` created on Windows store `\\` separators.
                #[cfg(windows)]
                let t = links::native_relative_target(t).unwrap_or_else(|| t.to_owned());
                #[cfg(not(windows))]
                let t = t.to_owned();
                out.symlinks.insert(rel, t);
            } else if meta.is_dir() {
                out.dirs.insert(rel.clone());
                pending.push((path, rel));
            }
        }
    }
    Ok(out)
}

/// Join `rel` (validated forward-slash relative path) onto `root`, verifying no
/// ancestor component inside `root` is a symlink. When `create_parents` is true,
/// missing intermediate directories are created safely, counted against
/// `max_entries`, and checked against OS-native filesystem alias collisions.
fn safe_join_no_symlink(
    root: &Path,
    rel: &str,
    create_parents: bool,
    created_stage_dirs: &mut BTreeSet<String>,
    entries_seen: &mut u64,
    max_entries: u64,
) -> Result<PathBuf> {
    let parts: Vec<&str> = rel.split('/').collect();
    let mut cur = root.to_path_buf();
    let mut prefix = String::new();
    for (idx, part) in parts.iter().enumerate() {
        cur.push(part);
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(part);
        let is_last = idx + 1 == parts.len();
        if !is_last {
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if is_reparse_or_symlink(&meta) {
                        bail!(
                            "hostile archive path `{}` traverses symlink `{}`",
                            safe_text(rel),
                            safe_text(&prefix)
                        );
                    }
                    if !meta.is_dir() {
                        bail!(
                            "archive path `{}` crosses non-directory `{}`",
                            safe_text(rel),
                            safe_text(&prefix)
                        );
                    }
                    if !created_stage_dirs.contains(&prefix) {
                        bail!(
                            "hostile archive path `{}` collides with a filesystem-aliased directory `{}`",
                            safe_text(rel),
                            safe_text(&prefix)
                        );
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound && create_parents => {
                    *entries_seen += 1;
                    if *entries_seen > max_entries {
                        return Err(limit_error(format!(
                            "pulled archive exceeds the {max_entries}-entry limit (including synthesized parent directories)"
                        )));
                    }
                    match fs::create_dir(&cur) {
                        Ok(()) => {
                            created_stage_dirs.insert(prefix.clone());
                        }
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                            bail!(
                                "hostile archive path `{}` collides with a filesystem-aliased directory `{}`",
                                safe_text(rel),
                                safe_text(&prefix)
                            );
                        }
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!("creating parent directory `{}`", safe_text(&prefix))
                            });
                        }
                    }
                }
                Err(err) => return Err(err.into()),
            }
        }
    }
    Ok(cur)
}

fn create_new_nofollow(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    }
    opts.open(path)
}

// ------------------------------------------ transactional publication ----

/// Publish `stage` into an existing non-empty `dest_dir` with full conflict
/// preflight, no-follow directory anchoring (O(depth) descriptors, never
/// holding descriptors per entry), link-backed zero-gap file replacement where
/// supported, and backup preservation if rollback cannot restore every file.
#[cfg(unix)]
fn publish_staged_tree_transactional(
    stage: &Path,
    dest_dir: &Path,
    backup: tempfile::TempDir,
) -> Result<()> {
    use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
    use rustix::fs::{
        AtFlags, CWD, FileType, Mode, OFlags, linkat, openat, renameat, statat, unlinkat,
    };

    fn open_dir_nofollow(dirfd: BorrowedFd<'_>, name: &Path) -> io::Result<OwnedFd> {
        openat(
            dirfd,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)
    }

    fn open_rel_dir_nofollow(
        root_fd: BorrowedFd<'_>,
        rel_dir: &[std::ffi::OsString],
    ) -> io::Result<OwnedFd> {
        let mut cur = rustix::io::fcntl_dupfd_cloexec(root_fd, 0).map_err(io::Error::from)?;
        for seg in rel_dir {
            cur = open_dir_nofollow(cur.as_fd(), Path::new(seg))?;
        }
        Ok(cur)
    }

    let dest_fd = open_dir_nofollow(CWD, dest_dir)
        .with_context(|| format!("opening destination directory `{}`", dest_dir.display()))?;
    let stage_fd = open_dir_nofollow(CWD, stage)
        .with_context(|| format!("opening staging directory `{}`", stage.display()))?;
    let backup_fd = open_dir_nofollow(CWD, backup.path())
        .with_context(|| format!("opening backup directory `{}`", backup.path().display()))?;

    enum Action {
        MovedNew {
            rel_dir: Vec<std::ffi::OsString>,
            name: std::ffi::OsString,
        },
        Replaced {
            rel_dir: Vec<std::ffi::OsString>,
            name: std::ffi::OsString,
            backup_name: String,
        },
    }

    fn preflight(stage_path: &Path, dst_fd: BorrowedFd<'_>, prefix: &str) -> Result<()> {
        let mut names: Vec<_> = fs::read_dir(stage_path)?
            .collect::<std::io::Result<Vec<_>>>()?
            .into_iter()
            .map(|e| e.file_name())
            .collect();
        names.sort();

        for name in names {
            let src = stage_path.join(&name);
            let src_meta = fs::symlink_metadata(&src)?;
            let src_is_dir = src_meta.is_dir() && !src_meta.file_type().is_symlink();
            let rel = if prefix.is_empty() {
                name.to_string_lossy().into_owned()
            } else {
                format!("{prefix}/{}", name.to_string_lossy())
            };
            match statat(dst_fd, Path::new(&name), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(dst_st) => {
                    let ft = FileType::from_raw_mode(dst_st.st_mode);
                    if src_is_dir {
                        if ft != FileType::Directory {
                            bail!(
                                "cannot replace non-directory `{}` with directory from archive",
                                safe_text(&rel)
                            );
                        }
                        let sub_dst =
                            open_dir_nofollow(dst_fd, Path::new(&name)).with_context(|| {
                                format!(
                                    "opening destination subdirectory `{}` (no-follow)",
                                    safe_text(&rel)
                                )
                            })?;
                        preflight(&src, sub_dst.as_fd(), &rel)?;
                    } else if ft == FileType::Directory {
                        bail!(
                            "cannot replace directory `{}` with file from archive",
                            safe_text(&rel)
                        );
                    }
                }
                Err(rustix::io::Errno::NOENT) => {}
                Err(err) => {
                    return Err(io::Error::from(err))
                        .with_context(|| format!("inspecting destination `{}`", safe_text(&rel)));
                }
            }
        }
        Ok(())
    }

    preflight(stage, dest_fd.as_fd(), "")?;

    let mut log: Vec<Action> = Vec::new();
    let mut counter: u64 = 0;
    let mut rollback_failures: Vec<String> = Vec::new();

    #[allow(clippy::too_many_arguments)]
    fn apply(
        stage_path: &Path,
        rel_dir: &mut Vec<std::ffi::OsString>,
        src_fd: BorrowedFd<'_>,
        dst_fd: BorrowedFd<'_>,
        backup_fd: BorrowedFd<'_>,
        log: &mut Vec<Action>,
        counter: &mut u64,
        rollback_failures: &mut Vec<String>,
    ) -> Result<()> {
        let mut names: Vec<_> = fs::read_dir(stage_path)?
            .collect::<std::io::Result<Vec<_>>>()?
            .into_iter()
            .map(|e| e.file_name())
            .collect();
        names.sort();

        for name in names {
            let src_child = stage_path.join(&name);
            let src_meta = fs::symlink_metadata(&src_child)?;
            let src_is_dir = src_meta.is_dir() && !src_meta.file_type().is_symlink();
            let name_path = Path::new(&name);

            match statat(dst_fd, name_path, AtFlags::SYMLINK_NOFOLLOW) {
                Err(rustix::io::Errno::NOENT) => {
                    // Allocate rollback entry BEFORE mutating filesystem.
                    log.reserve(1);
                    let action = Action::MovedNew {
                        rel_dir: rel_dir.clone(),
                        name: name.clone(),
                    };
                    renameat(src_fd, name_path, dst_fd, name_path).map_err(io::Error::from)?;
                    log.push(action);
                }
                Ok(dst_st) => {
                    let ft = FileType::from_raw_mode(dst_st.st_mode);
                    if src_is_dir {
                        if ft != FileType::Directory {
                            bail!("destination entry changed type before publish");
                        }
                        let sub_src = open_dir_nofollow(src_fd, name_path)?;
                        let sub_dst = open_dir_nofollow(dst_fd, name_path)?;
                        rel_dir.push(name);
                        let res = apply(
                            &src_child,
                            rel_dir,
                            sub_src.as_fd(),
                            sub_dst.as_fd(),
                            backup_fd,
                            log,
                            counter,
                            rollback_failures,
                        );
                        rel_dir.pop();
                        res?;
                    } else {
                        if ft == FileType::Directory {
                            bail!("destination entry changed into directory before publish");
                        }
                        *counter += 1;
                        let bak_name = format!("b{}", *counter);
                        let bak_path = Path::new(&bak_name);
                        // Pre-allocate rollback record BEFORE mutating anything.
                        log.reserve(1);
                        let action = Action::Replaced {
                            rel_dir: rel_dir.clone(),
                            name: name.clone(),
                            backup_name: bak_name.clone(),
                        };

                        // Prefer hard-linking original into backup_fd before atomic
                        // in-place renameat so the destination entry is never absent.
                        if linkat(dst_fd, name_path, backup_fd, bak_path, AtFlags::empty()).is_ok()
                        {
                            if let Err(err) = renameat(src_fd, name_path, dst_fd, name_path) {
                                let _ = unlinkat(backup_fd, bak_path, AtFlags::empty());
                                return Err(io::Error::from(err).into());
                            }
                        } else {
                            // Fallback when hard-linking is unsupported (e.g. symlinks on some FSes).
                            renameat(dst_fd, name_path, backup_fd, bak_path)
                                .map_err(io::Error::from)?;
                            if let Err(err) = renameat(src_fd, name_path, dst_fd, name_path) {
                                if let Err(restore_err) =
                                    renameat(backup_fd, bak_path, dst_fd, name_path)
                                {
                                    rollback_failures.push(format!(
                                        "restore `{}` from backup `{bak_name}` failed: {}",
                                        name.to_string_lossy(),
                                        io::Error::from(restore_err)
                                    ));
                                }
                                return Err(io::Error::from(err).into());
                            }
                        }
                        log.push(action);
                    }
                }
                Err(err) => return Err(io::Error::from(err).into()),
            }
        }
        Ok(())
    }

    let mut rel_dir = Vec::new();
    if let Err(err) = apply(
        stage,
        &mut rel_dir,
        stage_fd.as_fd(),
        dest_fd.as_fd(),
        backup_fd.as_fd(),
        &mut log,
        &mut counter,
        &mut rollback_failures,
    ) {
        // Transactional rollback in reverse order using bounded O(depth) descriptors.
        for action in log.into_iter().rev() {
            match action {
                Action::MovedNew { rel_dir, name } => {
                    match (
                        open_rel_dir_nofollow(stage_fd.as_fd(), &rel_dir),
                        open_rel_dir_nofollow(dest_fd.as_fd(), &rel_dir),
                    ) {
                        (Ok(sp), Ok(dp)) => {
                            if let Err(re) =
                                renameat(dp.as_fd(), Path::new(&name), sp.as_fd(), Path::new(&name))
                            {
                                rollback_failures.push(format!(
                                    "undo new `{}`: {}",
                                    name.to_string_lossy(),
                                    io::Error::from(re)
                                ));
                            }
                        }
                        (Err(e), _) | (_, Err(e)) => {
                            rollback_failures.push(format!(
                                "open parent for undo `{}`: {e}",
                                name.to_string_lossy()
                            ));
                        }
                    }
                }
                Action::Replaced {
                    rel_dir,
                    name,
                    backup_name,
                } => {
                    match (
                        open_rel_dir_nofollow(stage_fd.as_fd(), &rel_dir),
                        open_rel_dir_nofollow(dest_fd.as_fd(), &rel_dir),
                    ) {
                        (Ok(sp), Ok(dp)) => {
                            let _ = renameat(
                                dp.as_fd(),
                                Path::new(&name),
                                sp.as_fd(),
                                Path::new(&name),
                            );
                            if let Err(re) = renameat(
                                backup_fd.as_fd(),
                                Path::new(&backup_name),
                                dp.as_fd(),
                                Path::new(&name),
                            ) {
                                rollback_failures.push(format!(
                                    "restore `{}` from backup `{backup_name}`: {}",
                                    name.to_string_lossy(),
                                    io::Error::from(re)
                                ));
                            }
                        }
                        (Err(e), _) | (_, Err(e)) => {
                            rollback_failures.push(format!(
                                "open parent for restore `{}` (backup `{backup_name}`): {e}",
                                name.to_string_lossy()
                            ));
                        }
                    }
                }
            }
        }
        if !rollback_failures.is_empty() {
            let kept = backup.keep();
            bail!(
                "{err}; rollback was incomplete ({}) — original files preserved in `{}`",
                rollback_failures.join("; "),
                kept.display()
            );
        }
        return Err(err);
    }

    Ok(())
}

#[cfg(not(unix))]
fn publish_staged_tree_transactional(
    stage: &Path,
    dest_dir: &Path,
    backup: tempfile::TempDir,
) -> Result<()> {
    publish_staged_tree_portable(stage, dest_dir, backup)
}

#[cfg(any(not(unix), test))]
fn publish_staged_tree_portable(
    stage: &Path,
    dest_dir: &Path,
    backup: tempfile::TempDir,
) -> Result<()> {
    enum Action {
        MovedNew {
            src: PathBuf,
            dst: PathBuf,
        },
        Replaced {
            src: PathBuf,
            dst: PathBuf,
            bak: PathBuf,
        },
    }

    fn verify_dir_chain_no_reparse(root: &Path, rel: &[std::ffi::OsString]) -> Result<()> {
        let root_meta = fs::symlink_metadata(root)?;
        if is_reparse_or_symlink(&root_meta) || !root_meta.is_dir() {
            bail!(
                "destination root `{}` is a symlink/reparse point or not a directory",
                root.display()
            );
        }
        let mut cur = root.to_path_buf();
        for seg in rel {
            cur.push(seg);
            let meta = fs::symlink_metadata(&cur)?;
            if is_reparse_or_symlink(&meta) || !meta.is_dir() {
                bail!(
                    "destination directory `{}` changed to a symlink/reparse point",
                    cur.display()
                );
            }
        }
        Ok(())
    }

    fn preflight(
        root: &Path,
        rel: &mut Vec<std::ffi::OsString>,
        stage_path: &Path,
        dst_path: &Path,
    ) -> Result<()> {
        verify_dir_chain_no_reparse(root, rel)?;
        let mut names: Vec<_> = fs::read_dir(stage_path)?
            .collect::<std::io::Result<Vec<_>>>()?
            .into_iter()
            .map(|e| e.file_name())
            .collect();
        names.sort();
        for name in names {
            let src = stage_path.join(&name);
            let dst = dst_path.join(&name);
            let src_meta = fs::symlink_metadata(&src)?;
            let src_is_dir = src_meta.is_dir() && !is_reparse_or_symlink(&src_meta);
            match fs::symlink_metadata(&dst) {
                Ok(dst_meta) => {
                    if src_is_dir {
                        if is_reparse_or_symlink(&dst_meta) || !dst_meta.is_dir() {
                            bail!(
                                "cannot replace non-directory `{}` with directory from archive",
                                dst.display()
                            );
                        }
                        rel.push(name);
                        let res = preflight(root, rel, &src, &dst);
                        rel.pop();
                        res?;
                    } else if dst_meta.is_dir() && !is_reparse_or_symlink(&dst_meta) {
                        bail!(
                            "cannot replace directory `{}` with file from archive",
                            dst.display()
                        );
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }
        Ok(())
    }

    let mut rel_chain = Vec::new();
    preflight(dest_dir, &mut rel_chain, stage, dest_dir)?;

    let mut log = Vec::new();
    let mut counter = 0_u64;
    let mut rollback_failures: Vec<String> = Vec::new();

    #[allow(clippy::too_many_arguments)]
    fn apply(
        root: &Path,
        rel: &mut Vec<std::ffi::OsString>,
        stage_path: &Path,
        dst_path: &Path,
        backup_dir: &Path,
        log: &mut Vec<Action>,
        counter: &mut u64,
        rollback_failures: &mut Vec<String>,
    ) -> Result<()> {
        verify_dir_chain_no_reparse(root, rel)?;
        let mut names: Vec<_> = fs::read_dir(stage_path)?
            .collect::<std::io::Result<Vec<_>>>()?
            .into_iter()
            .map(|e| e.file_name())
            .collect();
        names.sort();
        for name in names {
            verify_dir_chain_no_reparse(root, rel)?;
            let src = stage_path.join(&name);
            let dst = dst_path.join(&name);
            let src_meta = fs::symlink_metadata(&src)?;
            let src_is_dir = src_meta.is_dir() && !is_reparse_or_symlink(&src_meta);
            match fs::symlink_metadata(&dst) {
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    log.reserve(1);
                    let action = Action::MovedNew {
                        src: src.clone(),
                        dst: dst.clone(),
                    };
                    fs::rename(&src, &dst)?;
                    log.push(action);
                }
                Ok(dst_meta) => {
                    if src_is_dir {
                        if is_reparse_or_symlink(&dst_meta) || !dst_meta.is_dir() {
                            bail!("destination entry changed type before publish");
                        }
                        rel.push(name);
                        let res = apply(
                            root,
                            rel,
                            &src,
                            &dst,
                            backup_dir,
                            log,
                            counter,
                            rollback_failures,
                        );
                        rel.pop();
                        res?;
                    } else {
                        if dst_meta.is_dir() && !is_reparse_or_symlink(&dst_meta) {
                            bail!("destination entry changed into directory before publish");
                        }
                        *counter += 1;
                        let bak = backup_dir.join(format!("b{}", *counter));
                        log.reserve(1);
                        let action = Action::Replaced {
                            src: src.clone(),
                            dst: dst.clone(),
                            bak: bak.clone(),
                        };
                        fs::rename(&dst, &bak)?;
                        if let Err(err) = fs::rename(&src, &dst) {
                            if let Err(re) = fs::rename(&bak, &dst) {
                                rollback_failures.push(format!(
                                    "restore `{}` from `{}`: {re}",
                                    dst.display(),
                                    bak.display()
                                ));
                            }
                            return Err(err.into());
                        }
                        log.push(action);
                    }
                }
                Err(err) => return Err(err.into()),
            }
        }
        Ok(())
    }

    let mut apply_rel = Vec::new();
    if let Err(err) = apply(
        dest_dir,
        &mut apply_rel,
        stage,
        dest_dir,
        backup.path(),
        &mut log,
        &mut counter,
        &mut rollback_failures,
    ) {
        for action in log.into_iter().rev() {
            match action {
                Action::MovedNew { src, dst } => {
                    if let Err(re) = fs::rename(&dst, &src) {
                        rollback_failures.push(format!("undo new `{}`: {re}", dst.display()));
                    }
                }
                Action::Replaced { src, dst, bak } => {
                    let _ = fs::rename(&dst, &src);
                    if let Err(re) = fs::rename(&bak, &dst) {
                        rollback_failures.push(format!(
                            "restore `{}` from `{}`: {re}",
                            dst.display(),
                            bak.display()
                        ));
                    }
                }
            }
        }
        if !rollback_failures.is_empty() {
            let kept = backup.keep();
            bail!(
                "{err}; rollback was incomplete ({}) — original files preserved in `{}`",
                rollback_failures.join("; "),
                kept.display()
            );
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
#[path = "archive_link_tests.rs"]
mod link_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    fn gzip_tar(raw_tar: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(raw_tar).unwrap();
        enc.finish().unwrap()
    }

    fn raw_entry(name: &str, typeflag: u8, body: &[u8], mode: u32, link: Option<&str>) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&build_ustar_header(
            name,
            typeflag,
            body.len() as u64,
            mode,
            0,
            link,
        ));
        out.extend_from_slice(body);
        let rem = body.len() % BLOCK_SIZE;
        if rem != 0 {
            out.resize(out.len() + (BLOCK_SIZE - rem), 0);
        }
        out
    }

    fn finish_raw(mut tar: Vec<u8>) -> Vec<u8> {
        tar.extend_from_slice(&[0_u8; BLOCK_SIZE * 2]);
        gzip_tar(&tar)
    }

    #[test]
    fn round_trip_files_dirs_long_paths_and_safe_symlinks() {
        let mut buf = Vec::new();
        let enc = GzEncoder::new(&mut buf, Compression::fast());
        let mut writer = TarWriter::new(enc);
        writer.add_dir("src", 0o755).unwrap();
        writer
            .add_bytes("src/hello.txt", b"hello world\n", 0o644)
            .unwrap();
        let long_path = format!("deep/{}/leaf.txt", "a".repeat(120));
        writer
            .add_bytes(&long_path, b"long-path-ok", 0o755)
            .unwrap();
        #[cfg(unix)]
        writer.add_symlink("src/link.txt", "hello.txt").unwrap();
        let (enc, wstats) = writer.finish().unwrap();
        enc.finish().unwrap();

        assert_eq!(wstats.files, 2);
        assert_eq!(wstats.directories, 1);

        let dest = tempfile::tempdir().unwrap();
        let out_dir = dest.path().join("extracted");
        let estats = extract_tar_gz(&buf[..], &out_dir, ExtractLimits::default(), |_| {}).unwrap();
        assert_eq!(estats.files, 2);
        assert_eq!(
            fs::read_to_string(out_dir.join("src/hello.txt")).unwrap(),
            "hello world\n"
        );
        assert_eq!(
            fs::read_to_string(out_dir.join(&long_path)).unwrap(),
            "long-path-ok"
        );
        #[cfg(unix)]
        {
            assert_eq!(
                fs::read_link(out_dir.join("src/link.txt")).unwrap(),
                PathBuf::from("hello.txt")
            );
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(out_dir.join(&long_path))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o755);
        }
    }

    #[test]
    fn rejects_outgoing_backslash_or_colon_filenames() {
        let mut buf = Vec::new();
        let mut writer = TarWriter::new(&mut buf);
        assert!(writer.add_bytes(r"dir\file.txt", b"x", 0o644).is_err());
        assert!(writer.add_bytes("C:foo.txt", b"x", 0o644).is_err());
    }

    #[test]
    fn rejects_absolute_dotdot_and_hidden_drive_prefixes() {
        for bad in [
            "/etc/passwd",
            "../escape.txt",
            "a/../../escape.txt",
            "C:/win.txt",
            "./C:/win.txt",
            "sub/D:evil.txt",
            r"a\..\b",
        ] {
            let gz = finish_raw(raw_entry(bad, b'0', b"evil", 0o644, None));
            let dest = tempfile::tempdir().unwrap();
            let err = extract_tar_gz(
                &gz[..],
                &dest.path().join("out"),
                ExtractLimits::default(),
                |_| {},
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("hostile"),
                "expected hostile rejection for `{bad}`, got: {err}"
            );
            assert!(!dest.path().join("out").exists());
        }
    }

    #[test]
    fn rejects_symlink_escapes_direct_chained_case_folded_and_existing_dest() {
        let dest = tempfile::tempdir().unwrap();

        // Direct escape via relative ..
        let gz = finish_raw(raw_entry(
            "sub/esc",
            b'2',
            &[],
            0o777,
            Some("../../etc/passwd"),
        ));
        let err = extract_tar_gz(
            &gz[..],
            &dest.path().join("out1"),
            ExtractLimits::default(),
            |_| {},
        )
        .unwrap_err();
        assert!(err.to_string().contains("escapes"), "got: {err}");

        // Direct escape via absolute target
        let gz = finish_raw(raw_entry("abs", b'2', &[], 0o777, Some("/etc/passwd")));
        let err = extract_tar_gz(
            &gz[..],
            &dest.path().join("out2"),
            ExtractLimits::default(),
            |_| {},
        )
        .unwrap_err();
        assert!(err.to_string().contains("absolute"), "got: {err}");

        // Chained escape: a/b -> .. (valid alone), then x -> a/b/.. (escapes!)
        let mut tar = raw_entry("a/b", b'2', &[], 0o777, Some(".."));
        tar.extend_from_slice(&raw_entry("x", b'2', &[], 0o777, Some("a/b/..")));
        let gz = finish_raw(tar);
        let err = extract_tar_gz(
            &gz[..],
            &dest.path().join("out3"),
            ExtractLimits::default(),
            |_| {},
        )
        .unwrap_err();
        assert!(err.to_string().contains("escapes"), "got: {err}");
        assert!(!dest.path().join("out3").exists());

        // Case-insensitive chained escape: a/B -> .. and x -> a/b/..
        let mut tar = raw_entry("a/B", b'2', &[], 0o777, Some(".."));
        tar.extend_from_slice(&raw_entry("x", b'2', &[], 0o777, Some("a/b/..")));
        let gz = finish_raw(tar);
        let err = extract_tar_gz(
            &gz[..],
            &dest.path().join("out4"),
            ExtractLimits::default(),
            |_| {},
        )
        .unwrap_err();
        assert!(err.to_string().contains("escapes"), "got: {err}");

        // Pre-existing destination symlink + staged symlink chaining to escape.
        #[cfg(unix)]
        {
            let existing = dest.path().join("existing");
            fs::create_dir_all(existing.join("a")).unwrap();
            std::os::unix::fs::symlink("..", existing.join("a/b")).unwrap();
            let gz = finish_raw(raw_entry("x", b'2', &[], 0o777, Some("a/b/..")));
            let err =
                extract_tar_gz(&gz[..], &existing, ExtractLimits::default(), |_| {}).unwrap_err();
            assert!(err.to_string().contains("escapes"), "got: {err}");
            assert!(!existing.join("x").exists());
        }

        // Writing a file through an earlier symlink in the same archive.
        let mut tar = raw_entry("a", b'5', &[], 0o755, None);
        tar.extend_from_slice(&raw_entry("a/sub", b'2', &[], 0o777, Some("..")));
        tar.extend_from_slice(&raw_entry("a/sub/payload", b'0', b"pwn", 0o644, None));
        let gz = finish_raw(tar);
        let err = extract_tar_gz(
            &gz[..],
            &dest.path().join("out5"),
            ExtractLimits::default(),
            |_| {},
        )
        .unwrap_err();
        // Refusal must be atomic even if Windows cannot create the staged link.
        #[cfg(unix)]
        assert!(err.to_string().contains("traverses symlink"), "got: {err}");
        #[cfg(windows)]
        assert!(
            err.to_string().contains("traverses symlink")
                || err.to_string().contains("creating symlink `a/sub`"),
            "got: {err}"
        );
        assert!(!dest.path().join("out5").exists(), "no partial destination");
        // Inspect without following links: neither a redirected payload nor a
        // leftover staging payload may survive anywhere under the parent.
        let mut pending = vec![dest.path().to_path_buf()];
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                assert_ne!(entry.file_name(), "payload", "leaked: {:?}", entry.path());
                if entry.file_type().unwrap().is_dir() {
                    pending.push(entry.path());
                }
            }
        }
    }

    #[test]
    fn transactional_merge_preflights_conflicts_without_partial_overwrite() {
        let dest = tempfile::tempdir().unwrap();
        let existing = dest.path().join("existing");
        fs::create_dir_all(existing.join("conflict_dir")).unwrap();
        fs::write(existing.join("a_first.txt"), "original-content").unwrap();

        // Archive overwrites a_first.txt (alphabetically first) AND conflicts on conflict_dir.
        let mut tar = raw_entry("a_first.txt", b'0', b"new-content", 0o644, None);
        tar.extend_from_slice(&raw_entry(
            "conflict_dir",
            b'0',
            b"file-vs-dir",
            0o644,
            None,
        ));
        let gz = finish_raw(tar);

        let err = extract_tar_gz(&gz[..], &existing, ExtractLimits::default(), |_| {}).unwrap_err();
        assert!(
            err.to_string().contains("cannot replace directory"),
            "got: {err}"
        );
        // Original content MUST remain untouched!
        assert_eq!(
            fs::read_to_string(existing.join("a_first.txt")).unwrap(),
            "original-content"
        );
    }

    #[test]
    fn rejects_hardlinks_devices_and_fifos() {
        for (flag, needle) in [
            (b'1', "hard links"),
            (b'3', "device"),
            (b'4', "device"),
            (b'6', "FIFO"),
        ] {
            let gz = finish_raw(raw_entry("bad", flag, &[], 0o644, Some("target")));
            let dest = tempfile::tempdir().unwrap();
            let err = extract_tar_gz(
                &gz[..],
                &dest.path().join("out"),
                ExtractLimits::default(),
                |_| {},
            )
            .unwrap_err();
            assert!(
                err.to_string().contains(needle),
                "flag `{}` expected `{needle}`, got: {err}",
                flag as char
            );
        }
    }

    #[test]
    fn enforces_size_cap_and_leaves_no_partial_files() {
        let mut tar = raw_entry("first.bin", b'0', &vec![b'a'; 600], 0o644, None);
        tar.extend_from_slice(&raw_entry(
            "second.bin",
            b'0',
            &vec![b'b'; 600],
            0o644,
            None,
        ));
        let gz = finish_raw(tar);

        let dest = tempfile::tempdir().unwrap();
        let existing = dest.path().join("existing");
        fs::create_dir(&existing).unwrap();
        let err = extract_tar_gz(
            &gz[..],
            &existing,
            ExtractLimits {
                max_bytes: 1000,
                max_entries: 100,
            },
            |_| {},
        )
        .unwrap_err();
        assert_eq!(crate::exit::code_for(&err), ExitCode::LimitReached);
        let msg = crate::exit::message_for(&err);
        assert!(msg.contains("size limit"), "got: {msg}");
        // Neither file leaked into `existing`.
        assert!(!existing.join("first.bin").exists());
        assert!(!existing.join("second.bin").exists());
    }

    #[test]
    #[cfg(unix)]
    fn strips_setuid_and_setgid_bits() {
        use std::os::unix::fs::PermissionsExt;
        let gz = finish_raw(raw_entry("suid", b'0', b"bin", 0o6755, None));
        let dest = tempfile::tempdir().unwrap();
        let out = dest.path().join("out");
        extract_tar_gz(&gz[..], &out, ExtractLimits::default(), |_| {}).unwrap();
        let mode = fs::metadata(out.join("suid")).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o755);
    }

    #[test]
    fn rejects_implicit_parent_case_and_unicode_collisions() {
        let dest = tempfile::tempdir().unwrap();
        // Implicit parent `Dir/a` vs `dir/b`.
        let mut tar = raw_entry("Dir/a.txt", b'0', b"1", 0o644, None);
        tar.extend_from_slice(&raw_entry("dir/b.txt", b'0', b"2", 0o644, None));
        let err = extract_tar_gz(
            &finish_raw(tar)[..],
            &dest.path().join("out1"),
            ExtractLimits::default(),
            |_| {},
        )
        .unwrap_err();
        assert!(err.to_string().contains("case-insensitively"), "got: {err}");

        // Unicode case collision `Ä/a` vs `ä/b`.
        let mut tar2 = raw_entry("Ä/a.txt", b'0', b"1", 0o644, None);
        tar2.extend_from_slice(&raw_entry("ä/b.txt", b'0', b"2", 0o644, None));
        let err2 = extract_tar_gz(
            &finish_raw(tar2)[..],
            &dest.path().join("out2"),
            ExtractLimits::default(),
            |_| {},
        )
        .unwrap_err();
        assert!(
            err2.to_string().contains("case-insensitively"),
            "got: {err2}"
        );
    }

    #[test]
    fn global_pax_values_copied_into_entries_count_against_the_metadata_cap() {
        // One ~1 KiB global link target reused by thousands of small symlink
        // headers: every copy is charged, so the metadata cap stops it.
        // About 1 KiB with short components (macOS caps a link target there).
        let target = "t/".repeat(500);
        let mut records = Vec::new();
        append_pax_record(&mut records, "linkpath", &target);
        let mut tar = raw_entry("pax_global", b'g', &records, 0o644, None);
        // Fewer entries than the entry limit: only the charged copies can trip.
        for i in 0..16_000 {
            tar.extend_from_slice(&raw_entry(&format!("l{i}"), b'2', &[], 0o777, None));
        }
        let dest = tempfile::tempdir().unwrap();
        let limits = ExtractLimits {
            max_bytes: DEFAULT_PULL_MAX_BYTES,
            max_entries: 16_384,
        };
        let err = extract_tar_gz(
            &finish_raw(tar)[..],
            &dest.path().join("out"),
            limits,
            |_| {},
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("archive metadata exceeds safety limit"),
            "got: {err:#}"
        );

        // A few inherited values are fine.
        let mut tar = raw_entry("pax_global", b'g', &records, 0o644, None);
        for i in 0..3 {
            tar.extend_from_slice(&raw_entry(&format!("l{i}"), b'2', &[], 0o777, None));
        }
        extract_tar_gz(
            &finish_raw(tar)[..],
            &dest.path().join("ok"),
            limits,
            |_| {},
        )
        .unwrap();
    }

    #[test]
    fn retained_destination_scan_is_paid_from_the_namespace_budget() {
        let dest = tempfile::tempdir().unwrap();
        let deep: PathBuf = (0..40).map(|i| format!("d{i}")).collect();
        fs::create_dir_all(dest.path().join(&deep)).unwrap();
        let mut work = ChainWork::default();
        let ns =
            collect_retained_namespace(dest.path(), None, &BTreeSet::new(), &mut work).unwrap();
        assert_eq!(ns.dirs.len(), 40);
        // Every relative path is paid for (twice: built and stored), so a
        // deep destination's quadratic prefix bytes count in full.
        let rel_bytes: usize = ns.dirs.iter().map(String::len).sum();
        assert!(work.bytes >= 2 * rel_bytes as u64, "{work:?}");
        assert_eq!(work.components, 40);
        // An exhausted budget fails closed while scanning, before verifying.
        let mut work = ChainWork {
            components: super::super::chains::MAX_CHAIN_COMPONENTS,
            ..ChainWork::default()
        };
        let err = collect_retained_namespace(dest.path(), None, &BTreeSet::new(), &mut work)
            .map(|_| ())
            .unwrap_err();
        assert!(err.to_string().contains("work budget"), "got: {err}");
    }

    #[test]
    fn path_aliases_match_whole_prefix_lowercasing_and_store_segments_once() {
        let mut aliases = PathAliases::default();
        aliases.check("Dir/a.txt").unwrap();
        aliases.check("Dir/b.txt").unwrap();
        let err = aliases.check("dir/c.txt").unwrap_err().to_string();
        assert_eq!(
            err,
            "hostile archive path `dir` collides case-insensitively with `Dir`"
        );
        let err = aliases.check("Dir/A.TXT").unwrap_err().to_string();
        assert_eq!(
            err,
            "hostile archive path `Dir/A.TXT` collides case-insensitively with `Dir/a.txt`"
        );
        // Final sigma lowercases the same at a segment end as before a `/`.
        let mut sigma = PathAliases::default();
        sigma.check("ΑΣ/x").unwrap();
        assert!(sigma.check("ας/y").is_err());
        assert!(sigma.check("ΑΣ/y").is_ok());

        // Many entries under one deep, long directory: storage holds each
        // segment once instead of every prefix of every path.
        let deep = (0..60)
            .map(|i| format!("{i:0>60}"))
            .collect::<Vec<_>>()
            .join("/");
        let mut big = PathAliases::default();
        for i in 0..2_000 {
            big.check(&format!("{deep}/f{i}")).unwrap();
        }
        let stored: usize = big
            .nodes
            .iter()
            .flat_map(|n| n.children.iter())
            .map(|(k, (_, first))| k.len() + first.len())
            .sum();
        assert!(stored < 2 * (60 * 60 + 2_000 * 6), "stored {stored} bytes");

        // Archive symlinks among the prefixes: the shortest one is named.
        let mut tree = PathAliases::default();
        let link = tree.check("a/l").unwrap();
        assert!(link.under_link.is_none());
        tree.mark_link(&link);
        let inner = tree.check("a/l/m").unwrap();
        tree.mark_link(&inner);
        let err = tree.check("a/l/m/x").unwrap().refuse_under_link("a/l/m/x");
        assert_eq!(
            err.unwrap_err().to_string(),
            "hostile archive path `a/l/m/x` traverses symlink `a/l`"
        );
        // The link itself and its siblings are not under it.
        assert!(tree.check("a/l").unwrap().under_link.is_none());
        assert!(tree.check("a/lx/y").unwrap().under_link.is_none());
    }

    #[test]
    fn validates_complete_gzip_stream_and_strict_tar_eof() {
        let dest = tempfile::tempdir().unwrap();
        // 1. Empty gzip stream (0 tar bytes) -> rejected.
        let empty_gz = gzip_tar(&[]);
        assert!(
            extract_tar_gz(
                &empty_gz[..],
                &dest.path().join("e1"),
                ExtractLimits::default(),
                |_| {}
            )
            .is_err()
        );

        // 2. Single zero block instead of two -> rejected.
        let mut one_zero = raw_entry("ok.txt", b'0', b"hi", 0o644, None);
        one_zero.extend_from_slice(&[0_u8; BLOCK_SIZE]);
        assert!(
            extract_tar_gz(
                &gzip_tar(&one_zero)[..],
                &dest.path().join("e2"),
                ExtractLimits::default(),
                |_| {}
            )
            .is_err()
        );

        // 3. Non-zero trailing garbage inside tar stream after 2 zero blocks -> rejected.
        let mut bad_tar_pad = raw_entry("ok.txt", b'0', b"hi", 0o644, None);
        bad_tar_pad.extend_from_slice(&[0_u8; BLOCK_SIZE * 2]);
        bad_tar_pad.extend_from_slice(b"junk");
        assert!(
            extract_tar_gz(
                &gzip_tar(&bad_tar_pad)[..],
                &dest.path().join("e3"),
                ExtractLimits::default(),
                |_| {}
            )
            .is_err()
        );

        // 4. Trailing non-zero bytes after gzip footer -> rejected.
        let mut bad_gz_suffix = finish_raw(raw_entry("ok.txt", b'0', b"hi", 0o644, None));
        bad_gz_suffix.extend_from_slice(b"trailing");
        assert!(
            extract_tar_gz(
                &bad_gz_suffix[..],
                &dest.path().join("e4"),
                ExtractLimits::default(),
                |_| {}
            )
            .is_err()
        );

        // 5. Concatenated second gzip member -> rejected.
        let mut two_members = finish_raw(raw_entry("a.txt", b'0', b"1", 0o644, None));
        two_members.extend_from_slice(&finish_raw(raw_entry("b.txt", b'0', b"2", 0o644, None)));
        assert!(
            extract_tar_gz(
                &two_members[..],
                &dest.path().join("e5"),
                ExtractLimits::default(),
                |_| {}
            )
            .is_err()
        );

        // 6. BSD tar trailing NUL padding up to 10 KiB -> accepted!
        let mut bsd_padded = finish_raw(raw_entry("ok.txt", b'0', b"hi", 0o644, None));
        bsd_padded.resize(bsd_padded.len() + 10 * 1024, 0);
        let out6 = dest.path().join("e6");
        extract_tar_gz(&bsd_padded[..], &out6, ExtractLimits::default(), |_| {}).unwrap();
        assert_eq!(fs::read_to_string(out6.join("ok.txt")).unwrap(), "hi");
    }

    #[test]
    fn counts_synthesized_parent_directories_against_entry_cap_and_rejects_base256_overflow() {
        let dest = tempfile::tempdir().unwrap();
        // 1 file nested 10 dirs deep => 11 entries total; cap of 5 must trip LimitReached.
        let tar = raw_entry("a/b/c/d/e/f/g/h/i/j/leaf.txt", b'0', b"x", 0o644, None);
        let err = extract_tar_gz(
            &finish_raw(tar)[..],
            &dest.path().join("deep"),
            ExtractLimits {
                max_bytes: 1024 * 1024,
                max_entries: 5,
            },
            |_| {},
        )
        .unwrap_err();
        assert_eq!(crate::exit::code_for(&err), ExitCode::LimitReached);

        // Base-256 numeric overflow (more than 64 bits set).
        let mut overflow = [0_u8; 12];
        overflow[0] = 0x80;
        overflow[2] = 0x01; // > u64::MAX when shifted across remaining 9 bytes
        assert!(parse_octal(&overflow).is_err());

        // Negative base-256 value rejected.
        let mut neg = [0xff_u8; 12];
        neg[0] = 0xff;
        assert!(parse_octal(&neg).is_err());
    }

    #[test]
    fn sanitizes_terminal_escapes_in_archive_error_messages() {
        let err = validate_extract_path("../\x1b[31mred\x1b[0m", false).unwrap_err();
        // The message keeps the raw name (data for `--json`); the one-line
        // writer that prints it escapes the sequence.
        let msg = err.to_string();
        assert!(msg.contains("../\x1b[31m"), "{msg:?}");
        let line = crate::output::one_line(&msg);
        assert!(
            !line.contains('\x1b') && line.contains("\\u001b[31m"),
            "ANSI escape must not reach the terminal: {line:?}"
        );
    }

    #[test]
    fn resolves_chained_windows_directory_symlinks_independent_of_order() {
        let mut symlinks = BTreeMap::new();
        symlinks.insert("link_a".to_owned(), "link_b".to_owned());
        symlinks.insert("link_b".to_owned(), "real_dir".to_owned());
        symlinks.insert("file_link".to_owned(), "real_dir/file.txt".to_owned());
        let mut dirs = BTreeSet::new();
        dirs.insert("real_dir".to_owned());

        assert!(resolve_symlink_is_dir("link_a", "link_b", &symlinks, &dirs));
        assert!(resolve_symlink_is_dir(
            "link_b", "real_dir", &symlinks, &dirs
        ));
        assert!(!resolve_symlink_is_dir(
            "file_link",
            "real_dir/file.txt",
            &symlinks,
            &dirs
        ));
    }

    #[test]
    fn empty_dest_atomic_swap_and_portable_merge_and_large_merge_fd_bound() {
        // 1. Existing empty directory takes the atomic swap path cleanly.
        let dest = tempfile::tempdir().unwrap();
        let empty = dest.path().join("empty_art");
        fs::create_dir(&empty).unwrap();
        let gz = finish_raw(raw_entry("steps.tsv", b'0', b"ok\n", 0o644, None));
        extract_tar_gz(&gz[..], &empty, ExtractLimits::default(), |_| {}).unwrap();
        assert_eq!(fs::read_to_string(empty.join("steps.tsv")).unwrap(), "ok\n");

        // 2. Large merge (400 files overwriting existing files) succeeds without
        // holding per-entry file descriptors.
        let non_empty = dest.path().join("many");
        fs::create_dir(&non_empty).unwrap();
        let mut tar = Vec::new();
        for i in 0..400 {
            let name = format!("f{i:04}.txt");
            fs::write(non_empty.join(&name), format!("old-{i}")).unwrap();
            tar.extend_from_slice(&raw_entry(
                &name,
                b'0',
                format!("new-{i}").as_bytes(),
                0o644,
                None,
            ));
        }
        extract_tar_gz(
            &finish_raw(tar)[..],
            &non_empty,
            ExtractLimits::default(),
            |_| {},
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(non_empty.join("f0399.txt")).unwrap(),
            "new-399"
        );

        // 3. Portable merge path works identically and rejects conflicts cleanly.
        let p_dst = dest.path().join("portable");
        fs::create_dir_all(p_dst.join("sub")).unwrap();
        fs::write(p_dst.join("keep.txt"), "orig").unwrap();
        let p_stage = tempfile::tempdir_in(dest.path()).unwrap();
        fs::write(p_stage.path().join("keep.txt"), "updated").unwrap();
        fs::write(p_stage.path().join("added.txt"), "hello").unwrap();
        let p_bak = tempfile::tempdir_in(dest.path()).unwrap();
        publish_staged_tree_portable(p_stage.path(), &p_dst, p_bak).unwrap();
        assert_eq!(
            fs::read_to_string(p_dst.join("keep.txt")).unwrap(),
            "updated"
        );
        assert_eq!(
            fs::read_to_string(p_dst.join("added.txt")).unwrap(),
            "hello"
        );
    }

    #[test]
    #[cfg(unix)]
    fn anchored_source_archiver_refuses_symlink_ancestor_and_untrusted_dot_wssp_pull_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        // Outside secret file.
        fs::write(tmp.path().join("secret.txt"), "top-secret").unwrap();
        let root = tmp.path().join("root");
        fs::create_dir(&root).unwrap();
        std::os::unix::fs::symlink(tmp.path(), root.join("sub")).unwrap();

        let pinned = SourceRoot::open(&root).unwrap();
        let mut writer = TarWriter::new(Vec::new());
        assert!(
            writer
                .add_file_under(&pinned, "sub/secret.txt", 0o644)
                .is_err(),
            "add_file_under must refuse symlinked ancestor"
        );

        // Even if the source root path itself is later replaced with a symlink
        // to an outside directory, `SourceRoot` stays pinned to the original dir.
        let real_src = tmp.path().join("real_src");
        fs::create_dir(&real_src).unwrap();
        fs::write(real_src.join("inside.txt"), "safe").unwrap();
        let pinned_root = SourceRoot::open(&real_src).unwrap();
        let moved_aside = tmp.path().join("moved_aside");
        fs::rename(&real_src, &moved_aside).unwrap();
        std::os::unix::fs::symlink(tmp.path(), &real_src).unwrap();
        let mut w2 = TarWriter::new(Vec::new());
        w2.add_file_under(&pinned_root, "inside.txt", 0o644)
            .unwrap();
        assert!(
            w2.add_file_under(&pinned_root, "secret.txt", 0o644)
                .is_err(),
            "pinned SourceRoot must not follow replaced root symlink"
        );

        // Pre-existing destination symlink named `.wssp-pull-evil` MUST NOT be skipped!
        let existing = tmp.path().join("existing");
        fs::create_dir_all(existing.join("sub")).unwrap();
        std::os::unix::fs::symlink("..", existing.join(".wssp-pull-evil")).unwrap();
        let gz = finish_raw(raw_entry(
            "jump",
            b'2',
            &[],
            0o777,
            Some(".wssp-pull-evil/.."),
        ));
        let err = extract_tar_gz(&gz[..], &existing, ExtractLimits::default(), |_| {}).unwrap_err();
        assert!(err.to_string().contains("escapes"), "got: {err}");
    }

    #[test]
    fn rejects_unicode_normalization_symlink_escape_and_bounds_ambiguous_chains() {
        // 1. NFC symlink `\u{00e9}t\u{00e9}/up -> ..` traversed via NFD `e\u{0301}te\u{0301}/up/..`.
        let mut syms = BTreeMap::new();
        syms.insert("\u{00e9}t\u{00e9}/up".to_owned(), "..".to_owned());
        syms.insert("jump".to_owned(), "e\u{0301}te\u{0301}/up/..".to_owned());
        let err = verify_symlink_chains(&syms).unwrap_err();
        assert!(err.to_string().contains("escapes"), "got: {err}");

        // 1b. HFS+-ignorable zero-width char on retained symlink `a\u{200b}/up -> ..`
        // traversed via pure-ASCII incoming symlink `jump -> a/up/..`.
        let mut hfs = BTreeMap::new();
        hfs.insert("a\u{200b}/up".to_owned(), "..".to_owned());
        hfs.insert("jump".to_owned(), "a/up/..".to_owned());
        let err_hfs = verify_symlink_chains(&hfs).unwrap_err();
        assert!(err_hfs.to_string().contains("escapes"), "got: {err_hfs}");

        // 2. Exponential ambiguous case-folded graph (2 distinct targets per
        // colliding key => 2^40 chains within the hop limit) hits the
        // aggregate work budget cleanly.
        let mut exp = BTreeMap::new();
        for i in 0..40 {
            let (t1, t2) = if i + 1 < 40 {
                (format!("l{}/a", i + 1), format!("l{}/b", i + 1))
            } else {
                ("leaf_a".to_owned(), "leaf_b".to_owned())
            };
            exp.insert(format!("l{i}"), t1);
            exp.insert(format!("L{i}"), t2);
        }
        let err_budget = verify_symlink_chains(&exp).unwrap_err();
        assert!(
            err_budget.to_string().contains("budget"),
            "expected work budget refusal, got: {err_budget}"
        );

        // 3. Unsupported control-byte tar typeflag renders as hex (no raw ESC).
        let dest = tempfile::tempdir().unwrap();
        let bad_type = finish_raw(raw_entry("f", 0x1b, &[], 0o644, None));
        let err_type = extract_tar_gz(
            &bad_type[..],
            &dest.path().join("out"),
            ExtractLimits::default(),
            |_| {},
        )
        .unwrap_err();
        assert!(!err_type.to_string().contains('\x1b'));
        assert!(err_type.to_string().contains("0x1b"));
    }
}
