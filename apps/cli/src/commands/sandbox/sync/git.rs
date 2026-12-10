//! Local git inspection and exact-tree packaging for `wssp sandbox push`.
//!
//! All temporary git state (`GIT_INDEX_FILE`, `GIT_OBJECT_DIRECTORY`, bundle
//! and pack files) lives inside a private `tempfile::TempDir`, so pushing never
//! writes to or mutates the user's local `.git/` directory.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

use crate::exit::{CodedError, ExitCode};

/// Metadata about a detected local git repository.
#[derive(Debug, Clone)]
pub struct RepoInfo {
    pub toplevel: PathBuf,
    pub is_root: bool,
}

/// Prepared `--git exact` payload ready to stream into the sandbox.
pub struct ExactGitBundle {
    /// Holds `history.bundle`, `tree.pack`, temporary index and temp objects.
    _scratch: tempfile::TempDir,
    pub tree_id: String,
    pub bundle_path: Option<PathBuf>,
    pub pack_path: Option<PathBuf>,
    pub base_ref: String,
    pub origin_ref: String,
    pub branch: String,
    pub object_format: String,
}

/// The single user-facing `git` constructor (pinned in `no_live_incus.rs`).
/// Pins `LC_ALL=C` / `LANG=C` so plumbing diagnostics are locale-independent.
fn git_command(dir: &Path) -> Command {
    let mut command = std::process::Command::new("git");
    command
        .arg("-C")
        .arg(dir)
        .env("LC_ALL", "C")
        .env("LANG", "C");
    command
}

/// Spawn `command` with a piped stdin, feed it `payload` and collect its
/// output, ensuring any `BrokenPipe` write error is surfaced as a non-zero
/// failure (never triggering `main.rs`'s stdout broken-pipe exit-0
/// suppression) with the child's exit status and stderr preserved.
fn run_with_stdin(
    command: &mut Command,
    payload: &[u8],
    what: &str,
) -> Result<std::process::Output> {
    let mut child = command
        .stdin(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning `git {what}`"))?;
    let write_err = if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(payload).err()
    } else {
        None
    };
    let out = child
        .wait_with_output()
        .with_context(|| format!("waiting for `git {what}`"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        if let Some(err) = write_err {
            bail!(
                "`git {what}` failed (exit {}; stdin write: {err}): {stderr}",
                out.status.code().unwrap_or(1)
            );
        }
        bail!("`git {what}` failed: {stderr}");
    }
    if let Some(err) = write_err {
        bail!("`git {what}` closed stdin before consuming input: {err}");
    }
    Ok(out)
}

fn run_git_output(mut command: Command, what: &str) -> Result<std::process::Output> {
    command.output().map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            anyhow::anyhow!("`git` is not on `PATH`; install git or pass `--git none`")
                .context(CodedError::new(ExitCode::Usage))
        } else {
            anyhow::Error::new(err).context(format!("running `git {what}`"))
        }
    })
}

/// Strip only Git's single trailing line terminator from stdout, preserving
/// any meaningful whitespace (spaces, `\r`, or `\n`) that belongs to a path.
fn strip_git_terminator(text: &str) -> &str {
    #[cfg(windows)]
    if let Some(stripped) = text.strip_suffix("\r\n") {
        return stripped;
    }
    text.strip_suffix('\n').unwrap_or(text)
}

fn git_stdout_line(dir: &Path, args: &[&str]) -> Result<Option<String>> {
    let mut cmd = git_command(dir);
    cmd.args(args);
    let out = run_git_output(cmd, args.first().copied().unwrap_or(""))?;
    if !out.status.success() {
        return Ok(None);
    }
    let text = String::from_utf8(out.stdout).context("non-UTF-8 output from git")?;
    Ok(Some(strip_git_terminator(&text).to_owned()))
}

fn git_stdout_trimmed(dir: &Path, args: &[&str]) -> Result<Option<String>> {
    Ok(git_stdout_line(dir, args)?.map(|s| s.trim().to_owned()))
}

/// Check whether `dir` or any ancestor contains a `.git` entry (file or
/// directory). Used to fail closed when git metadata is present but `git`
/// cannot be run or refuses the repository (e.g. dubious ownership).
fn find_git_marker(dir: &Path) -> Option<PathBuf> {
    let mut cur = Some(dir);
    while let Some(path) = cur {
        let marker = path.join(".git");
        if fs::symlink_metadata(&marker).is_ok() {
            return Some(path.to_path_buf());
        }
        cur = path.parent();
    }
    None
}

/// Detect whether `dir` sits inside a git work tree.
///
/// Fails closed if a `.git` marker exists in `dir` or an ancestor and `git` is
/// unavailable or refuses the repository (for example `dubious ownership`), so
/// default pushes never silently fall back to plain-directory mode and leak
/// `.gitignore`'d secrets or `.git/` contents.
pub fn detect_repo(dir: &Path, require_git: bool) -> Result<Option<RepoInfo>> {
    let marker = find_git_marker(dir);
    let mut cmd = git_command(dir);
    cmd.args(["rev-parse", "--is-inside-work-tree", "--show-toplevel"]);
    let out = match cmd.output() {
        Ok(out) => out,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if require_git {
                return Err(anyhow::anyhow!(
                    "`git` is not on `PATH`; install git or pass `--git none`"
                )
                .context(CodedError::new(ExitCode::Usage)));
            }
            if let Some(root) = marker {
                return Err(anyhow::anyhow!(
                    "found a `.git` repository at `{}` but `git` is not on `PATH`; install git or pass `--git none` explicitly",
                    root.display()
                )
                .context(CodedError::new(ExitCode::Usage)));
            }
            return Ok(None);
        }
        Err(err) => return Err(err).context("checking git repository"),
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        let not_a_repo = stderr.to_ascii_lowercase().contains("not a git repository");
        if not_a_repo && marker.is_none() {
            return Ok(None);
        }
        return Err(anyhow::anyhow!(
            "`git rev-parse` refused `{}` ({}); fix git access or pass `--git none` explicitly",
            dir.display(),
            if stderr.is_empty() {
                format!("exit {}", out.status.code().unwrap_or(1))
            } else {
                stderr
            }
        )
        .context(CodedError::new(ExitCode::Failure)));
    }
    let text = String::from_utf8(out.stdout).context("non-UTF-8 output from git rev-parse")?;
    let (inside_raw, rest) = text.split_once('\n').unwrap_or((text.as_str(), ""));
    let inside = inside_raw.trim();
    let top_raw = strip_git_terminator(rest);
    if inside != "true" || top_raw.is_empty() {
        if marker.is_some() {
            return Err(anyhow::anyhow!(
                "`{}` is inside git metadata rather than a work tree; pass `--git none` explicitly if intended",
                dir.display()
            )
            .context(CodedError::new(ExitCode::Usage)));
        }
        return Ok(None);
    }
    let toplevel = PathBuf::from(top_raw);
    let canon_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let canon_top = fs::canonicalize(&toplevel).unwrap_or_else(|_| toplevel.clone());
    Ok(Some(RepoInfo {
        toplevel,
        is_root: canon_dir == canon_top,
    }))
}

/// List all files in `dir` as git sees the working tree: tracked plus
/// untracked non-ignored, relative to `dir` with forward slashes. Deleted files
/// are filtered out by the caller when reading the filesystem.
pub fn list_worktree_paths(dir: &Path) -> Result<Vec<String>> {
    let mut cmd = git_command(dir);
    cmd.args([
        "ls-files",
        "-z",
        "--cached",
        "--others",
        "--exclude-standard",
        "--",
        ".",
    ]);
    let out = run_git_output(cmd, "ls-files")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("`git ls-files` failed: {}", stderr.trim());
    }
    let mut paths = Vec::new();
    for raw in out.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let rel = std::str::from_utf8(raw)
            .context("git worktree contains a non-UTF-8 path")?
            .to_owned();
        paths.push(rel);
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

/// Compute the local working-tree `tree_id` without modifying the repository's
/// `.git/` directory, and create the history bundle and delta object pack for
/// `--git exact`.
pub fn prepare_exact(repo_root: &Path, base_opt: Option<&str>) -> Result<ExactGitBundle> {
    let scratch = tempfile::Builder::new()
        .prefix("wssp-push-git-")
        .tempdir()
        .context("creating temporary git scratch directory")?;

    let objects_raw = git_stdout_line(repo_root, &["rev-parse", "--git-path", "objects"])?
        .ok_or_else(|| anyhow::anyhow!("could not locate git objects directory"))?;
    let real_objects = resolve_git_path(repo_root, &objects_raw);

    let index_raw = git_stdout_line(repo_root, &["rev-parse", "--git-path", "index"])?
        .ok_or_else(|| anyhow::anyhow!("could not locate git index path"))?;
    let real_index = resolve_git_path(repo_root, &index_raw);

    let temp_index = scratch.path().join("index");
    let temp_objects = scratch.path().join("objects");
    fs::create_dir_all(&temp_objects).context("creating temporary git objects directory")?;

    // Materialize a completely standalone, unsplit private index from read-only
    // `git ls-files` queries against the user's index. Never copying `.git/index`
    // guarantees split-index repositories never create, refresh, or expire
    // `.git/sharedindex.*`, and clears `assume-unchanged` / on-disk
    // `skip-worktree` flags while preserving genuine sparse-absent entries.
    if real_index.is_file() {
        build_isolated_temp_index(repo_root, &temp_index, &temp_objects, &real_objects)?;
    }

    // Stage the entire working tree (tracked + untracked non-ignored, including
    // uncommitted edits and deletions) into the private temp index/objects.
    let mut add = git_command(repo_root);
    add.args([
        "-c",
        "core.splitIndex=false",
        "-c",
        "splitIndex.sharedIndexExpire=never",
        "add",
        "-A",
    ])
    .env("GIT_INDEX_FILE", &temp_index)
    .env("GIT_OBJECT_DIRECTORY", &temp_objects)
    .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", &real_objects);
    let add_out = run_git_output(add, "add -A")?;
    if !add_out.status.success() {
        bail!(
            "`git add -A` into temporary index failed: {}",
            String::from_utf8_lossy(&add_out.stderr).trim()
        );
    }

    let mut write_tree = git_command(repo_root);
    write_tree
        .args([
            "-c",
            "core.splitIndex=false",
            "-c",
            "splitIndex.sharedIndexExpire=never",
            "write-tree",
        ])
        .env("GIT_INDEX_FILE", &temp_index)
        .env("GIT_OBJECT_DIRECTORY", &temp_objects)
        .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", &real_objects);
    let tree_out = run_git_output(write_tree, "write-tree")?;
    if !tree_out.status.success() {
        bail!(
            "`git write-tree` failed: {}",
            String::from_utf8_lossy(&tree_out.stderr).trim()
        );
    }
    let tree_id = String::from_utf8(tree_out.stdout)
        .context("non-UTF-8 tree id")?
        .trim()
        .to_owned();
    validate_object_id(&tree_id)?;

    let object_format = git_stdout_trimmed(repo_root, &["rev-parse", "--show-object-format"])?
        .filter(|fmt| matches!(fmt.as_str(), "sha1" | "sha256"))
        .unwrap_or_else(|| "sha1".to_owned());

    let branch = git_stdout_trimmed(repo_root, &["symbolic-ref", "-q", "--short", "HEAD"])?
        .filter(|b| is_safe_branch_name(b))
        .unwrap_or_else(|| "wssp-push".to_owned());

    // Determine base ref/commit for history bundle.
    let (base_ref, base_commit, origin_ref) = resolve_base(repo_root, base_opt)?;

    let bundle_path = if let Some(ref _commit) = base_commit {
        let bundle = scratch.path().join("history.bundle");
        let has_tags =
            git_stdout_trimmed(repo_root, &["tag", "-l"])?.is_some_and(|t| !t.is_empty());
        let mut cmd = git_command(repo_root);
        cmd.arg("bundle").arg("create").arg(&bundle).arg(&base_ref);
        if !origin_ref.is_empty() && origin_ref != base_ref {
            cmd.arg(&origin_ref);
        }
        if has_tags {
            cmd.arg("--tags");
        }
        let out = run_git_output(cmd, "bundle create")?;
        if !out.status.success() {
            bail!(
                "`git bundle create` failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Some(bundle)
    } else {
        None
    };

    // Pack the tree's objects not already reachable from `base_commit`.
    let mut rev_list = git_command(repo_root);
    rev_list
        .args(["rev-list", "--objects", &tree_id])
        .env("GIT_OBJECT_DIRECTORY", &temp_objects)
        .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", &real_objects);
    if let Some(ref commit) = base_commit {
        rev_list.args(["--not", commit]);
    }
    let rev_out = run_git_output(rev_list, "rev-list")?;
    if !rev_out.status.success() {
        bail!(
            "`git rev-list` failed: {}",
            String::from_utf8_lossy(&rev_out.stderr).trim()
        );
    }

    let pack_path = if rev_out.stdout.is_empty() {
        None
    } else {
        let pack = scratch.path().join("tree.pack");
        let pack_file = File::create(&pack).context("creating tree.pack")?;
        let mut pack_cmd = git_command(repo_root);
        pack_cmd
            .args(["pack-objects", "--stdout", "-q"])
            .env("GIT_OBJECT_DIRECTORY", &temp_objects)
            .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", &real_objects)
            .stdin(Stdio::piped())
            .stdout(Stdio::from(pack_file))
            .stderr(Stdio::piped());
        run_with_stdin(&mut pack_cmd, &rev_out.stdout, "pack-objects")?;
        Some(pack)
    };

    Ok(ExactGitBundle {
        _scratch: scratch,
        tree_id,
        bundle_path,
        pack_path,
        base_ref,
        origin_ref,
        branch,
        object_format,
    })
}

/// Build a standalone, unsplit private index at `temp_index` using only
/// read-only queries against the real repository index.
///
/// Clears `assume-unchanged` and on-disk `skip-worktree` flags (so `git add -A`
/// captures every uncommitted edit on disk) while preserving `skip-worktree`
/// on sparse-checkout entries absent from disk.
fn build_isolated_temp_index(
    repo_root: &Path,
    temp_index: &Path,
    temp_objects: &Path,
    real_objects: &Path,
) -> Result<()> {
    let mut stage_cmd = git_command(repo_root);
    stage_cmd.args(["ls-files", "--stage", "-z"]);
    let stage_out = run_git_output(stage_cmd, "ls-files --stage")?;
    if !stage_out.status.success() {
        bail!(
            "`git ls-files --stage` failed: {}",
            String::from_utf8_lossy(&stage_out.stderr).trim()
        );
    }
    if stage_out.stdout.is_empty() {
        return Ok(());
    }

    let mut load = git_command(repo_root);
    load.args([
        "-c",
        "core.splitIndex=false",
        "-c",
        "splitIndex.sharedIndexExpire=never",
        "update-index",
        "-z",
        "--index-info",
    ])
    .env("GIT_INDEX_FILE", temp_index)
    .env("GIT_OBJECT_DIRECTORY", temp_objects)
    .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", real_objects)
    .stdin(Stdio::piped())
    .stdout(Stdio::null())
    .stderr(Stdio::piped());
    run_with_stdin(&mut load, &stage_out.stdout, "update-index --index-info")?;

    // Preserve `skip-worktree` ONLY for sparse-checkout entries absent from disk.
    let mut ls = git_command(repo_root);
    ls.args(["ls-files", "-v", "-z"]);
    let out = run_git_output(ls, "ls-files -v")?;
    if !out.status.success() {
        bail!(
            "`git ls-files -v` failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let mut keep_sparse = Vec::new();
    for entry in out.stdout.split(|&b| b == 0) {
        if entry.len() < 3 || entry[1] != b' ' {
            continue;
        }
        let tag = entry[0];
        let path_bytes = &entry[2..];
        if matches!(tag, b'S' | b's')
            && let Ok(rel) = std::str::from_utf8(path_bytes)
            && fs::symlink_metadata(repo_root.join(rel)).is_err()
        {
            keep_sparse.extend_from_slice(path_bytes);
            keep_sparse.push(0);
        }
    }
    if !keep_sparse.is_empty() {
        let mut cmd = git_command(repo_root);
        cmd.args([
            "-c",
            "core.splitIndex=false",
            "-c",
            "splitIndex.sharedIndexExpire=never",
            "update-index",
            "--skip-worktree",
            "-z",
            "--stdin",
        ])
        .env("GIT_INDEX_FILE", temp_index)
        .env("GIT_OBJECT_DIRECTORY", temp_objects)
        .env("GIT_ALTERNATE_OBJECT_DIRECTORIES", real_objects)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
        run_with_stdin(&mut cmd, &keep_sparse, "update-index --skip-worktree")?;
    }
    Ok(())
}

fn resolve_base(
    repo_root: &Path,
    base_opt: Option<&str>,
) -> Result<(String, Option<String>, String)> {
    if let Some(base_arg) = base_opt {
        let commit = git_stdout_trimmed(
            repo_root,
            &[
                "rev-parse",
                "--verify",
                "-q",
                &format!("{base_arg}^{{commit}}"),
            ],
        )?
        .ok_or_else(|| {
            anyhow::anyhow!("`--base {base_arg}` does not resolve to a commit in this repository")
                .context(CodedError::new(ExitCode::Usage))
        })?;
        let full_ref =
            git_stdout_trimmed(repo_root, &["rev-parse", "--symbolic-full-name", base_arg])?
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "`--base {base_arg}` must name a branch, tag, or ref (such as `origin/main` or `HEAD`)"
                    )
                    .context(CodedError::new(ExitCode::Usage))
                })?;
        let origin_ref = if full_ref.starts_with("refs/remotes/origin/") {
            full_ref.clone()
        } else {
            String::new()
        };
        return Ok((full_ref, Some(commit), origin_ref));
    }

    let head_commit =
        git_stdout_trimmed(repo_root, &["rev-parse", "--verify", "-q", "HEAD^{commit}"])?;
    let Some(commit) = head_commit else {
        // Unborn HEAD (repository has no commits yet).
        return Ok((String::new(), None, String::new()));
    };
    let head_ref = git_stdout_trimmed(repo_root, &["symbolic-ref", "-q", "HEAD"])?
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "HEAD".to_owned());

    // Also include `origin/<default>` if present so `git diff origin/main` works in the guest.
    let origin_ref = git_stdout_trimmed(
        repo_root,
        &["symbolic-ref", "-q", "refs/remotes/origin/HEAD"],
    )?
    .or_else(|| {
        git_stdout_trimmed(
            repo_root,
            &[
                "rev-parse",
                "--verify",
                "-q",
                "refs/remotes/origin/main^{commit}",
            ],
        )
        .ok()
        .flatten()
        .map(|_| "refs/remotes/origin/main".to_owned())
    })
    .unwrap_or_default();

    Ok((head_ref, Some(commit), origin_ref))
}

fn resolve_git_path(repo_root: &Path, raw: &str) -> PathBuf {
    let p = PathBuf::from(raw);
    let abs = if p.is_absolute() {
        p
    } else {
        repo_root.join(p)
    };
    fs::canonicalize(&abs).unwrap_or(abs)
}

pub fn validate_object_id(id: &str) -> Result<()> {
    let ok =
        matches!(id.len(), 40 | 64) && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    anyhow::ensure!(ok, "invalid git object id `{id}`");
    Ok(())
}

fn is_safe_branch_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && !name.starts_with('-')
        && !name.starts_with('/')
        && !name.ends_with('/')
        && !name.contains("..")
        && !name.contains('\0')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git_run(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    fn init_repo() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        git_run(dir.path(), &["init", "-q", "-b", "main"]);
        fs::write(dir.path().join(".gitignore"), "*.ignored\ntarget/\n").unwrap();
        fs::write(dir.path().join("tracked.txt"), "v1\n").unwrap();
        fs::write(dir.path().join("deleted.txt"), "bye\n").unwrap();
        fs::write(
            dir.path().join("forced.ignored"),
            "tracked despite ignore\n",
        )
        .unwrap();
        git_run(dir.path(), &["add", "-A"]);
        git_run(dir.path(), &["add", "-f", "forced.ignored"]);
        git_run(dir.path(), &["commit", "-q", "-m", "initial"]);

        // Make uncommitted edits, additions, deletions, and ignored files.
        fs::write(dir.path().join("tracked.txt"), "v2 uncommitted\n").unwrap();
        fs::remove_file(dir.path().join("deleted.txt")).unwrap();
        fs::write(dir.path().join("untracked.txt"), "new file\n").unwrap();
        fs::write(dir.path().join("skip.ignored"), "nope\n").unwrap();
        fs::create_dir(dir.path().join("target")).unwrap();
        fs::write(dir.path().join("target/bin"), "nope\n").unwrap();
        dir
    }

    #[test]
    fn worktree_listing_reflects_gitignore_and_untracked() {
        let dir = init_repo();
        let info = detect_repo(dir.path(), true).unwrap().unwrap();
        assert!(info.is_root);

        let paths = list_worktree_paths(dir.path()).unwrap();
        assert!(paths.contains(&".gitignore".to_owned()));
        assert!(paths.contains(&"tracked.txt".to_owned()));
        assert!(paths.contains(&"forced.ignored".to_owned()));
        assert!(paths.contains(&"untracked.txt".to_owned()));
        assert!(!paths.contains(&"skip.ignored".to_owned()));
        assert!(!paths.iter().any(|p| p.starts_with("target/")));
    }

    #[test]
    fn detect_repo_fails_closed_when_git_marker_exists_but_git_refuses() {
        let dir = tempfile::tempdir().unwrap();
        // Corrupt `.git` file pointing nowhere causes git rev-parse to fail.
        fs::write(
            dir.path().join(".git"),
            "gitdir: /nonexistent/wssp/gitdir\n",
        )
        .unwrap();
        let err = detect_repo(dir.path(), false).unwrap_err();
        assert!(
            crate::exit::message_for(&err).contains("refused"),
            "expected fail-closed error, got: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn detect_repo_and_exact_preserve_whitespace_in_repo_path() {
        for dir_name in ["repo ", "repo\r", "repo\nname", "repo\n"] {
            let parent = tempfile::tempdir().unwrap();
            let repo_dir = parent.path().join(dir_name);
            fs::create_dir(&repo_dir).unwrap();
            git_run(&repo_dir, &["init", "-q", "-b", "main"]);
            fs::write(repo_dir.join("hello.txt"), "hi\n").unwrap();
            git_run(&repo_dir, &["add", "-A"]);
            git_run(&repo_dir, &["commit", "-q", "-m", "init"]);
            fs::write(repo_dir.join("hello.txt"), "hi edited\n").unwrap();

            let info = detect_repo(&repo_dir, true).unwrap().unwrap();
            assert!(
                info.is_root,
                "repo root `{dir_name:?}` must be recognized as root (toplevel={:?})",
                info.toplevel
            );
            assert_eq!(
                fs::canonicalize(&info.toplevel).unwrap(),
                fs::canonicalize(&repo_dir).unwrap()
            );

            let exact = prepare_exact(&repo_dir, None).unwrap();
            validate_object_id(&exact.tree_id).unwrap();
            assert!(exact.bundle_path.as_ref().is_some_and(|p| p.is_file()));
            assert!(exact.pack_path.as_ref().is_some_and(|p| p.is_file()));
        }
    }

    #[test]
    fn exact_bundle_captures_assume_unchanged_and_keeps_local_git_untouched() {
        let dir = init_repo();
        // Enable split-index so `.git/sharedindex.*` exists, and verify
        // `prepare_exact` neither mutates nor expires it.
        git_run(dir.path(), &["config", "core.splitIndex", "true"]);
        git_run(dir.path(), &["update-index", "--split-index"]);
        // Mark tracked.txt with BOTH assume-unchanged AND skip-worktree (`s` in
        // `git ls-files -v`) and modify it further on disk.
        git_run(
            dir.path(),
            &[
                "update-index",
                "--assume-unchanged",
                "--skip-worktree",
                "tracked.txt",
            ],
        );
        fs::write(dir.path().join("tracked.txt"), "v3 combined flags edit\n").unwrap();

        let before_index = fs::read(dir.path().join(".git/index")).unwrap();
        let mut before_git_entries: Vec<_> = fs::read_dir(dir.path().join(".git"))
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .collect();
        before_git_entries.sort();
        let before_objects: Vec<_> = fs::read_dir(dir.path().join(".git/objects"))
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .collect();

        let exact = prepare_exact(dir.path(), None).unwrap();
        validate_object_id(&exact.tree_id).unwrap();
        assert!(exact.bundle_path.as_ref().is_some_and(|p| p.is_file()));
        assert!(exact.pack_path.as_ref().is_some_and(|p| p.is_file()));
        assert_eq!(exact.branch, "main");

        // Local index bytes, split-index files, and objects directory were untouched.
        assert_eq!(
            before_index,
            fs::read(dir.path().join(".git/index")).unwrap()
        );
        let mut after_git_entries: Vec<_> = fs::read_dir(dir.path().join(".git"))
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .collect();
        after_git_entries.sort();
        assert_eq!(before_git_entries, after_git_entries);
        let after_objects: Vec<_> = fs::read_dir(dir.path().join(".git/objects"))
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .collect();
        assert_eq!(before_objects, after_objects);

        // Reconstruct in a fresh repo and verify `git write-tree` and content match.
        let guest = tempfile::tempdir().unwrap();
        git_run(guest.path(), &["init", "-q"]);
        // This checkout models a Linux guest; host-global autocrlf/eol settings
        // must not transform its bytes. Host fixtures retain the host settings.
        git_run(guest.path(), &["config", "core.autocrlf", "false"]);
        git_run(guest.path(), &["config", "core.eol", "lf"]);
        git_run(
            guest.path(),
            &[
                "fetch",
                "-q",
                exact.bundle_path.as_ref().unwrap().to_str().unwrap(),
                &format!("+{}:refs/wssp/base", exact.base_ref),
            ],
        );
        let pack_file = fs::File::open(exact.pack_path.as_ref().unwrap()).unwrap();
        let unpacked = Command::new("git")
            .arg("-C")
            .arg(guest.path())
            .args(["unpack-objects", "-q"])
            .stdin(Stdio::from(pack_file))
            .status()
            .unwrap();
        assert!(unpacked.success());

        let base = git_run(guest.path(), &["rev-parse", "refs/wssp/base^{commit}"]);
        let c = git_run(
            guest.path(),
            &["commit-tree", &exact.tree_id, "-p", &base, "-m", "push"],
        );
        git_run(guest.path(), &["update-ref", "refs/heads/main", &c]);
        git_run(guest.path(), &["symbolic-ref", "HEAD", "refs/heads/main"]);
        git_run(guest.path(), &["reset", "-q", "--hard", &c]);
        assert_eq!(git_run(guest.path(), &["write-tree"]), exact.tree_id);
        assert_eq!(
            fs::read_to_string(guest.path().join("tracked.txt")).unwrap(),
            "v3 combined flags edit\n"
        );
        assert_eq!(
            fs::read_to_string(guest.path().join("forced.ignored")).unwrap(),
            "tracked despite ignore\n"
        );
        assert!(!guest.path().join("deleted.txt").exists());
        assert!(!guest.path().join("skip.ignored").exists());
    }

    #[test]
    fn exact_bundle_handles_unborn_detached_and_base_ref() {
        // Unborn HEAD (0 commits)
        let unborn = tempfile::tempdir().unwrap();
        git_run(unborn.path(), &["init", "-q", "-b", "main"]);
        fs::write(unborn.path().join("hello.txt"), "unborn\n").unwrap();
        let ex_unborn = prepare_exact(unborn.path(), None).unwrap();
        assert!(ex_unborn.bundle_path.is_none());
        assert!(ex_unborn.pack_path.is_some());
        assert_eq!(ex_unborn.base_ref, "");

        // Detached HEAD + explicit `--base`
        let det = init_repo();
        let head = git_run(det.path(), &["rev-parse", "HEAD"]);
        git_run(det.path(), &["checkout", "-q", "--detach", &head]);
        let ex_det = prepare_exact(det.path(), None).unwrap();
        assert_eq!(ex_det.base_ref, "HEAD");
        assert_eq!(ex_det.branch, "wssp-push");

        let ex_base = prepare_exact(det.path(), Some("main")).unwrap();
        assert_eq!(ex_base.base_ref, "refs/heads/main");
    }

    #[test]
    fn run_with_stdin_never_surfaces_raw_broken_pipe() {
        // Spawn a git command that exits immediately without reading stdin,
        // feeding enough bytes to provoke EPIPE.
        let dir = tempfile::tempdir().unwrap();
        let mut command = git_command(dir.path());
        command
            .args(["--version"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let big = vec![b'x'; 2 * 1024 * 1024];
        let err = run_with_stdin(&mut command, &big, "version").unwrap_err();
        let has_broken_pipe = err.chain().any(|cause| {
            cause
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe)
        });
        assert!(
            !has_broken_pipe,
            "git stdin failure must not carry io::ErrorKind::BrokenPipe: {err}"
        );
    }
}
