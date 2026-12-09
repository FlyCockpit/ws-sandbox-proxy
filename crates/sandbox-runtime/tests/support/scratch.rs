//! Shared test-only scratch directory rooted under a canonicalized temp dir.
//!
//! Guest helper scripts (`build_copy`, `capture`, `credentials`) walk every
//! path component from `/` with `O_NOFOLLOW | O_DIRECTORY`. On macOS,
//! `std::env::temp_dir()` resolves under `/var/folders/...` (or `/tmp`), where
//! `/var` and `/tmp` are symlinks into `/private`, so uncanonicalized scratch
//! roots are refused as `ENOTDIR` before the test reaches its fixture.
//! Canonicalizing the temp root keeps symlink refusal intact while giving tests
//! a real directory path.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_CREATE_ATTEMPTS: usize = 1024;

/// A unique scratch directory removed on drop (the crate has no `tempfile` dep).
pub struct ScratchDir(PathBuf);

impl ScratchDir {
    /// Create a fresh directory named `{prefix}-{pid}-{seq}` inside the
    /// canonicalized `std::env::temp_dir()`.
    pub fn new(prefix: &str) -> Self {
        assert!(
            !prefix.is_empty()
                && !prefix.contains('/')
                && !prefix.contains('\\')
                && prefix != "."
                && prefix != "..",
            "scratch prefix must be a single path segment: {prefix:?}"
        );
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let temp_root = std::env::temp_dir();
        std::fs::create_dir_all(&temp_root).expect("create temp_dir");
        let base = std::fs::canonicalize(&temp_root).expect("canonicalize temp_dir");
        let pid = std::process::id();
        for _ in 0..MAX_CREATE_ATTEMPTS {
            let seq = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("{prefix}-{pid}-{seq}"));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("create scratch dir {}: {err}", path.display()),
            }
        }
        panic!(
            "exhausted {MAX_CREATE_ATTEMPTS} attempts creating scratch dir under {}",
            base.display()
        );
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::ScratchDir;

    #[test]
    fn scratch_dir_is_canonical_unique_and_removed_on_drop() {
        let first = ScratchDir::new("wssp-scratch-self-test");
        let second = ScratchDir::new("wssp-scratch-self-test");
        assert_ne!(first.path(), second.path());
        assert!(first.path().is_dir());
        assert_eq!(
            first.path(),
            std::fs::canonicalize(first.path()).expect("canonicalize scratch"),
            "scratch root must not traverse a symlinked temp dir"
        );
        let removed = first.path().to_path_buf();
        drop(first);
        assert!(!removed.exists());
    }
}
