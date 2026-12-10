//! `pull` with symlinks the OS refuses to create, on every OS via an injected
//! "privilege not held" creator (see `links`).

use super::*;
use flate2::Compression;
use flate2::write::GzEncoder;

fn entry(name: &str, typeflag: u8, body: &[u8], link: Option<&str>) -> Vec<u8> {
    let mode = if typeflag == b'5' { 0o755 } else { 0o644 };
    let mut out = build_ustar_header(name, typeflag, body.len() as u64, mode, 0, link).to_vec();
    out.extend_from_slice(body);
    let rem = body.len() % BLOCK_SIZE;
    if rem != 0 {
        out.resize(out.len() + (BLOCK_SIZE - rem), 0);
    }
    out
}

fn archive(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut tar: Vec<u8> = entries.concat();
    tar.extend_from_slice(&[0_u8; BLOCK_SIZE * 2]);
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(&tar).unwrap();
    enc.finish().unwrap()
}

fn not_permitted(_: &str, _: &Path, _: bool) -> Result<(), LinkError> {
    Err(LinkError::NotPermitted(io::Error::from_raw_os_error(1314)))
}

fn other_error(_: &str, _: &Path, _: bool) -> Result<(), LinkError> {
    Err(LinkError::Other(io::Error::from(
        io::ErrorKind::AlreadyExists,
    )))
}

fn opts(fallback: SymlinkFallback, create_link: LinkCreator) -> ExtractOptions {
    ExtractOptions {
        fallback,
        create_link,
    }
}

fn pull(
    gz: &[u8],
    dest: &Path,
    limits: ExtractLimits,
    options: ExtractOptions,
) -> Result<ExtractReport> {
    extract_tar_gz_staged_with(gz, dest, limits, options, |_| {})?.commit_report()
}

/// `d/a.txt`, a chained file link, a directory link and a dangling link.
fn mixed_tree() -> Vec<u8> {
    archive(&[
        entry("d", b'5', b"", None),
        entry("d/a.txt", b'0', b"hello", None),
        entry("plain.txt", b'0', b"plain", None),
        entry("l1", b'2', b"", Some("d/a.txt")),
        entry("d/l2", b'2', b"", Some("../l1")),
        entry("ld", b'2', b"", Some("d")),
        entry("dang", b'2', b"", Some("missing.txt")),
    ])
}

#[derive(Clone, Copy, Debug)]
enum Placement {
    New,
    Empty,
    NonEmpty,
}

fn dest_for(root: &Path, placement: Placement) -> PathBuf {
    let dest = root.join("out");
    match placement {
        Placement::New => {}
        Placement::Empty => fs::create_dir(&dest).unwrap(),
        Placement::NonEmpty => {
            fs::create_dir(&dest).unwrap();
            fs::write(dest.join("keep.txt"), b"keep").unwrap();
        }
    }
    dest
}

fn reasons(report: &ExtractReport) -> BTreeMap<String, links::SkipReason> {
    report
        .skipped_symlinks
        .iter()
        .map(|s| (s.path.clone(), s.reason))
        .collect()
}

#[test]
fn refused_links_are_skipped_and_everything_else_is_published() {
    for placement in [Placement::New, Placement::Empty, Placement::NonEmpty] {
        let root = tempfile::tempdir().unwrap();
        let dest = dest_for(root.path(), placement);
        let report = pull(
            &mixed_tree(),
            &dest,
            ExtractLimits::default(),
            opts(SymlinkFallback::Skip, not_permitted),
        )
        .unwrap_or_else(|e| panic!("{placement:?}: {e:#}"));
        assert_eq!(fs::read(dest.join("d/a.txt")).unwrap(), b"hello");
        assert_eq!(fs::read(dest.join("plain.txt")).unwrap(), b"plain");
        for link in ["l1", "d/l2", "ld", "dang"] {
            assert!(
                fs::symlink_metadata(dest.join(link)).is_err(),
                "{placement:?}: {link} written"
            );
        }
        let reasons = reasons(&report);
        assert_eq!(reasons.len(), 4, "{placement:?}");
        assert!(
            reasons
                .values()
                .all(|r| *r == links::SkipReason::NotPermitted)
        );
        assert_eq!(report.skipped_symlinks[0].target, "d/a.txt");
        assert_eq!(report.stats.symlinks, 0);
        assert_eq!(report.stats.copied_symlinks, 0);
        assert_eq!(report.stats.files, 2);
        assert_no_stage_left(root.path(), &dest);
    }
}

#[test]
fn copy_target_writes_file_targets_inside_the_pulled_tree() {
    for placement in [Placement::New, Placement::Empty, Placement::NonEmpty] {
        let root = tempfile::tempdir().unwrap();
        let dest = dest_for(root.path(), placement);
        let report = pull(
            &mixed_tree(),
            &dest,
            ExtractLimits::default(),
            opts(SymlinkFallback::CopyTarget, not_permitted),
        )
        .unwrap_or_else(|e| panic!("{placement:?}: {e:#}"));
        for link in ["l1", "d/l2"] {
            let meta = fs::symlink_metadata(dest.join(link)).unwrap();
            assert!(meta.is_file() && !meta.file_type().is_symlink(), "{link}");
            assert_eq!(fs::read(dest.join(link)).unwrap(), b"hello");
        }
        let reasons = reasons(&report);
        assert_eq!(reasons.len(), 2, "{placement:?}: {reasons:?}");
        assert_eq!(reasons["ld"], links::SkipReason::TargetIsDirectory);
        assert_eq!(reasons["dang"], links::SkipReason::TargetNotInPulledTree);
        assert_eq!(report.stats.copied_symlinks, 2);
        assert_eq!(report.stats.symlinks, 0);
        assert_eq!(report.stats.extracted_bytes, 5 + 5 + 10);
        assert_no_stage_left(root.path(), &dest);
    }
}

#[test]
fn copy_target_never_reads_destination_only_files() {
    let root = tempfile::tempdir().unwrap();
    let dest = dest_for(root.path(), Placement::NonEmpty);
    let gz = archive(&[entry("l", b'2', b"", Some("keep.txt"))]);
    let report = pull(
        &gz,
        &dest,
        ExtractLimits::default(),
        opts(SymlinkFallback::CopyTarget, not_permitted),
    )
    .unwrap();
    assert_eq!(
        reasons(&report)["l"],
        links::SkipReason::TargetNotInPulledTree
    );
    assert!(fs::symlink_metadata(dest.join("l")).is_err());
}

#[test]
fn skipped_link_keeps_the_existing_destination_entry() {
    let root = tempfile::tempdir().unwrap();
    let dest = dest_for(root.path(), Placement::NonEmpty);
    fs::write(dest.join("l"), b"old").unwrap();
    let gz = archive(&[
        entry("new.txt", b'0', b"new", None),
        entry("l", b'2', b"", Some("new.txt")),
    ]);
    pull(
        &gz,
        &dest,
        ExtractLimits::default(),
        opts(SymlinkFallback::Skip, not_permitted),
    )
    .unwrap();
    assert_eq!(fs::read(dest.join("l")).unwrap(), b"old");
    assert_eq!(fs::read(dest.join("new.txt")).unwrap(), b"new");

    // With copy-target the link's copy replaces it, like a link would.
    let gz = archive(&[
        entry("new2.txt", b'0', b"new2", None),
        entry("l", b'2', b"", Some("new2.txt")),
    ]);
    pull(
        &gz,
        &dest,
        ExtractLimits::default(),
        opts(SymlinkFallback::CopyTarget, not_permitted),
    )
    .unwrap();
    assert_eq!(fs::read(dest.join("l")).unwrap(), b"new2");
}

#[test]
fn escaping_links_are_refused_identically_in_every_mode() {
    let cases = [
        archive(&[entry("esc", b'2', b"", Some("../outside"))]),
        archive(&[
            entry("d", b'5', b"", None),
            entry("d/up", b'2', b"", Some("..")),
            entry("chain", b'2', b"", Some("d/up/..")),
        ]),
        archive(&[entry("abs", b'2', b"", Some("/etc/passwd"))]),
    ];
    for gz in &cases {
        let root = tempfile::tempdir().unwrap();
        let baseline = pull(
            gz,
            &root.path().join("base"),
            ExtractLimits::default(),
            ExtractOptions::default(),
        )
        .map(|_| ())
        .unwrap_err();
        for mode in [SymlinkFallback::Skip, SymlinkFallback::CopyTarget] {
            let dest = root.path().join(format!("{mode:?}"));
            let err = pull(
                gz,
                &dest,
                ExtractLimits::default(),
                opts(mode, not_permitted),
            )
            .map(|_| ())
            .unwrap_err();
            assert_eq!(format!("{err:#}"), format!("{baseline:#}"), "{mode:?}");
            assert!(!dest.exists(), "{mode:?}: destination published");
        }
    }
}

#[test]
fn entries_at_or_under_a_link_are_refused_whether_or_not_it_exists_yet() {
    let cases: [(Vec<Vec<u8>>, &str); 5] = [
        (
            vec![
                entry("a", b'5', b"", None),
                entry("a/sub", b'2', b"", Some("..")),
                entry("a/sub/payload", b'0', b"x", None),
            ],
            "hostile archive path `a/sub/payload` traverses symlink `a/sub`",
        ),
        (
            vec![
                entry("l", b'2', b"", Some("x")),
                entry("l/d", b'5', b"", None),
            ],
            "hostile archive path `l/d` traverses symlink `l`",
        ),
        (
            vec![
                entry("l", b'2', b"", Some("x")),
                entry("l", b'0', b"x", None),
            ],
            "hostile archive entry `l` collides with existing directory or symlink",
        ),
        (
            vec![
                entry("l", b'2', b"", Some("x")),
                entry("l", b'5', b"", None),
            ],
            "hostile archive directory `l` collides with non-directory",
        ),
        (
            vec![
                entry("l", b'2', b"", Some("x")),
                entry("l", b'2', b"", Some("y")),
            ],
            "hostile archive symlink `l` collides with an existing entry",
        ),
    ];
    let creators: [LinkCreator; 2] = [links::create_os_symlink, not_permitted];
    for (entries, needle) in &cases {
        let gz = archive(entries);
        for creator in creators {
            for mode in [SymlinkFallback::Skip, SymlinkFallback::CopyTarget] {
                let root = tempfile::tempdir().unwrap();
                let dest = root.path().join("out");
                let err = pull(&gz, &dest, ExtractLimits::default(), opts(mode, creator))
                    .map(|_| ())
                    .unwrap_err();
                assert!(format!("{err:#}").contains(needle), "{needle}: {err:#}");
                assert!(!dest.exists());
            }
        }
    }
}

#[test]
fn other_link_errors_still_fail_the_pull() {
    let root = tempfile::tempdir().unwrap();
    let dest = root.path().join("out");
    let gz = archive(&[
        entry("a.txt", b'0', b"a", None),
        entry("l", b'2', b"", Some("a.txt")),
    ]);
    for mode in [SymlinkFallback::Skip, SymlinkFallback::CopyTarget] {
        let err = pull(
            &gz,
            &dest,
            ExtractLimits::default(),
            opts(mode, other_error),
        )
        .map(|_| ())
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("creating symlink `l`"),
            "{err:#}"
        );
        assert!(!dest.exists());
    }
}

#[test]
fn copies_count_against_max_size() {
    let root = tempfile::tempdir().unwrap();
    let dest = root.path().join("out");
    let body = vec![b'x'; 100];
    let mut entries = vec![entry("big.bin", b'0', &body, None)];
    for i in 0..20 {
        entries.push(entry(&format!("l{i}"), b'2', b"", Some("big.bin")));
    }
    let gz = archive(&entries);
    let limits = ExtractLimits {
        max_bytes: 1000,
        max_entries: DEFAULT_PULL_MAX_ENTRIES,
    };
    let err = pull(
        &gz,
        &dest,
        limits,
        opts(SymlinkFallback::CopyTarget, not_permitted),
    )
    .map(|_| ())
    .unwrap_err();
    assert_eq!(crate::exit::code_for(&err), ExitCode::LimitReached);
    assert!(!dest.exists());
    assert_no_stage_left(root.path(), &dest);
    // Skipping writes nothing, so the same archive fits.
    let report = pull(
        &gz,
        &dest,
        limits,
        opts(SymlinkFallback::Skip, not_permitted),
    )
    .unwrap();
    assert_eq!(report.skipped_symlinks.len(), 20);
}

#[test]
fn permitted_links_are_created_as_before() {
    #[cfg(unix)]
    {
        let root = tempfile::tempdir().unwrap();
        let dest = root.path().join("out");
        for mode in [SymlinkFallback::Skip, SymlinkFallback::CopyTarget] {
            let dest = dest.with_extension(format!("{mode:?}"));
            let report = pull(
                &mixed_tree(),
                &dest,
                ExtractLimits::default(),
                opts(mode, links::create_os_symlink),
            )
            .unwrap();
            assert!(report.skipped_symlinks.is_empty());
            assert_eq!(report.stats.symlinks, 4);
            assert_eq!(report.stats.copied_symlinks, 0);
            assert_eq!(
                fs::read_link(dest.join("l1")).unwrap(),
                PathBuf::from("d/a.txt")
            );
            assert_eq!(fs::read(dest.join("d/l2")).unwrap(), b"hello");
        }
    }
}

/// Real OS creator on Windows: links are created when the account may, and
/// skipped (or copied) with the privilege error when it may not.
#[cfg(windows)]
#[test]
fn windows_real_creator_creates_or_falls_back() {
    let probe = tempfile::tempdir().unwrap();
    fs::write(probe.path().join("t"), b"").unwrap();
    let permitted = std::os::windows::fs::symlink_file("t", probe.path().join("l")).is_ok();
    for mode in [SymlinkFallback::Skip, SymlinkFallback::CopyTarget] {
        let root = tempfile::tempdir().unwrap();
        let dest = root.path().join("out");
        let report = pull(
            &mixed_tree(),
            &dest,
            ExtractLimits::default(),
            opts(mode, links::create_os_symlink),
        )
        .unwrap_or_else(|e| panic!("{mode:?}: {e:#}"));
        if permitted {
            assert!(report.skipped_symlinks.is_empty());
            assert_eq!(report.stats.symlinks, 4);
            // Created links resolve with Windows tools (multi-segment and
            // chained relative targets).
            assert_eq!(fs::read(dest.join("l1")).unwrap(), b"hello");
            assert_eq!(fs::read(dest.join("d/l2")).unwrap(), b"hello");
            assert_eq!(fs::read(dest.join("ld/a.txt")).unwrap(), b"hello");
            assert!(
                fs::symlink_metadata(dest.join("l1"))
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
        } else if mode == SymlinkFallback::Skip {
            assert_eq!(report.skipped_symlinks.len(), 4);
            assert!(fs::symlink_metadata(dest.join("l1")).is_err());
        } else {
            assert_eq!(fs::read(dest.join("l1")).unwrap(), b"hello");
            assert_eq!(fs::read(dest.join("d/l2")).unwrap(), b"hello");
            assert_eq!(report.skipped_symlinks.len(), 2);
        }
        eprintln!(
            "windows real creator: permitted={permitted} mode={mode:?} skipped={}",
            report.skipped_symlinks.len()
        );
    }
}

/// Real junction on Windows (creatable without privilege): push refuses it
/// with a clear message instead of following it.
#[cfg(windows)]
#[test]
fn windows_push_refuses_junctions_without_following_them() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("secret.txt"), b"secret").unwrap();
    let status = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(root.path().join("junc"))
        .arg(outside.path())
        .status()
        .unwrap();
    assert!(status.success());
    let pinned = SourceRoot::open(root.path()).unwrap();
    let err = pinned.read_symlink("junc").unwrap_err();
    let text = format!("{err:#}");
    assert!(
        text.contains("`junc`") && text.contains(".wsspignore"),
        "{text}"
    );
}

/// Refuses only links to `x.txt`; creates every other link for real.
#[cfg(unix)]
fn refuse_x_txt(target: &str, link: &Path, is_dir: bool) -> Result<(), LinkError> {
    if target == "x.txt" {
        return not_permitted(target, link, is_dir);
    }
    links::create_os_symlink(target, link, is_dir)
}

/// A link skipped over a destination link leaves that link in place, so the
/// namespace that will exist is verified again before publishing (I10).
#[cfg(unix)]
#[test]
fn skipped_link_over_a_destination_link_is_verified_as_it_will_remain() {
    use std::os::unix::fs::symlink;
    let fresh = |root: &Path| {
        let dest = root.join("out");
        fs::create_dir(&dest).unwrap();
        symlink("../outside", dest.join("l")).unwrap();
        dest
    };
    let gz = archive(&[
        entry("new.txt", b'0', b"new", None),
        entry("l", b'2', b"", Some("new.txt")),
    ]);
    // Created for real it replaces the escaping link: fine, as before.
    let root = tempfile::tempdir().unwrap();
    let dest = fresh(root.path());
    pull(
        &gz,
        &dest,
        ExtractLimits::default(),
        ExtractOptions::default(),
    )
    .unwrap();
    assert_eq!(
        fs::read_link(dest.join("l")).unwrap(),
        PathBuf::from("new.txt")
    );
    // Copied, it replaces it too.
    let root = tempfile::tempdir().unwrap();
    let dest = fresh(root.path());
    pull(
        &gz,
        &dest,
        ExtractLimits::default(),
        opts(SymlinkFallback::CopyTarget, not_permitted),
    )
    .unwrap();
    assert_eq!(fs::read(dest.join("l")).unwrap(), b"new");
    // Skipped (or not copyable), the escaping link would remain: refused, and
    // nothing of the archive is published.
    let dangling = archive(&[
        entry("new.txt", b'0', b"new", None),
        entry("l", b'2', b"", Some("missing")),
    ]);
    for (gz, mode) in [
        (&gz, SymlinkFallback::Skip),
        (&dangling, SymlinkFallback::CopyTarget),
    ] {
        let root = tempfile::tempdir().unwrap();
        let dest = fresh(root.path());
        let err = pull(
            gz,
            &dest,
            ExtractLimits::default(),
            opts(mode, not_permitted),
        )
        .map(|_| ())
        .unwrap_err();
        assert!(format!("{err:#}").contains("escapes"), "{mode:?}: {err:#}");
        assert!(!dest.join("new.txt").exists(), "{mode:?}");
        assert_eq!(
            fs::read_link(dest.join("l")).unwrap(),
            PathBuf::from("../outside")
        );
    }
}

/// Chain through a surviving destination link: `jump -> a/b/..` is safe while
/// `a/b -> x.txt` replaces the destination's `a/b -> ..`, and would escape
/// once that replacement is skipped. One refusal makes `jump` fall back too,
/// so it is never published through the surviving link.
#[cfg(unix)]
#[test]
fn skipped_link_never_leaves_a_chain_through_the_surviving_destination_link() {
    let root = tempfile::tempdir().unwrap();
    let dest = root.path().join("out");
    fs::create_dir_all(dest.join("a")).unwrap();
    std::os::unix::fs::symlink("..", dest.join("a/b")).unwrap();
    let gz = archive(&[
        entry("a", b'5', b"", None),
        entry("a/x.txt", b'0', b"x", None),
        entry("a/b", b'2', b"", Some("x.txt")),
        entry("jump", b'2', b"", Some("a/b/..")),
    ]);
    let report = pull(
        &gz,
        &dest,
        ExtractLimits::default(),
        opts(SymlinkFallback::Skip, refuse_x_txt),
    )
    .unwrap();
    assert_eq!(report.skipped_symlinks.len(), 2);
    assert!(fs::symlink_metadata(dest.join("jump")).is_err());
    assert_eq!(fs::read(dest.join("a/x.txt")).unwrap(), b"x");
    assert_eq!(
        fs::read_link(dest.join("a/b")).unwrap(),
        PathBuf::from("..")
    );
}

/// An empty destination that gets content before the commit is merged, and
/// the combined namespace is verified before any fallback runs.
#[test]
fn empty_destination_filled_before_commit_is_merged_and_verified_first() {
    let gz = archive(&[
        entry("f.txt", b'0', b"0123456789", None),
        entry("l1", b'2', b"", Some("f.txt")),
        entry("l2", b'2', b"", Some("f.txt")),
    ]);
    // Benign concurrent file: merged, copies still bounded and made.
    let root = tempfile::tempdir().unwrap();
    let dest = dest_for(root.path(), Placement::Empty);
    let staged = extract_tar_gz_staged_with(
        &gz[..],
        &dest,
        ExtractLimits::default(),
        opts(SymlinkFallback::CopyTarget, not_permitted),
        |_| {},
    )
    .unwrap();
    fs::write(dest.join("late.txt"), b"late").unwrap();
    let report = staged.commit_report().unwrap();
    assert_eq!(fs::read(dest.join("late.txt")).unwrap(), b"late");
    assert_eq!(fs::read(dest.join("l2")).unwrap(), b"0123456789");
    assert_eq!(report.stats.copied_symlinks, 2);
    assert_no_stage_left(root.path(), &dest);

    // A concurrent escaping link: refused as an escape (combined namespace
    // first), not as an over-budget copy.
    #[cfg(unix)]
    {
        let gz = archive(&[
            entry("f.txt", b'0', b"0123456789", None),
            entry("l1", b'2', b"", Some("f.txt")),
            entry("x", b'2', b"", Some("a/b/..")),
        ]);
        let root = tempfile::tempdir().unwrap();
        let dest = dest_for(root.path(), Placement::Empty);
        let limits = ExtractLimits {
            max_bytes: 15,
            max_entries: DEFAULT_PULL_MAX_ENTRIES,
        };
        let staged = extract_tar_gz_staged_with(
            &gz[..],
            &dest,
            limits,
            opts(SymlinkFallback::CopyTarget, not_permitted),
            |_| {},
        )
        .unwrap();
        fs::create_dir(dest.join("a")).unwrap();
        std::os::unix::fs::symlink("..", dest.join("a/b")).unwrap();
        let err = staged.commit_report().map(|_| ()).unwrap_err();
        assert!(format!("{err:#}").contains("escapes"), "{err:#}");
        assert!(!dest.join("f.txt").exists());
    }
}

#[test]
fn links_typed_for_an_empty_swap_are_retyped_for_the_merged_namespace() {
    let staged_links = BTreeMap::from([("l".to_owned(), "d".to_owned())]);
    let created = vec![(("l".to_owned(), PathBuf::from("l"), "d".to_owned()), false)];
    // Staged only: `d` does not exist, a file link is right.
    let staged_dirs = BTreeSet::new();
    assert!(
        links_to_retype(
            &created,
            &LinkTyping::new(&staged_links, &staged_dirs, &mut ChainWork::default()).unwrap()
        )
        .is_empty()
    );
    // The destination gained directory `d` before the swap fell back.
    let combined_dirs = BTreeSet::from(["d".to_owned()]);
    assert_eq!(
        links_to_retype(
            &created,
            &LinkTyping::new(&staged_links, &combined_dirs, &mut ChainWork::default()).unwrap()
        ),
        [0]
    );
}

#[test]
fn deep_retained_directories_type_links_as_directories() {
    let deep = vec!["d"; 70].join("/");
    let links = BTreeMap::from([("l".to_owned(), deep.clone())]);
    let dirs = BTreeSet::from([deep]);
    assert!(
        LinkTyping::new(&links, &dirs, &mut ChainWork::default())
            .unwrap()
            .is_dir("l", &links["l"])
    );
}

fn fake_link(_: &str, link: &Path, is_dir: bool) -> Result<(), LinkError> {
    let made = if is_dir {
        fs::create_dir(link)
    } else {
        fs::write(link, b"")
    };
    made.map_err(LinkError::Other)
}

/// Stage `x` (a file) plus a link `l -> x` recorded as created with the wrong
/// (directory) type, the state an empty swap that fell back leaves behind.
fn staged_with_mistyped_link(root: &Path, create_link: LinkCreator) -> StagedExtract {
    let gz = archive(&[entry("x", b'0', b"xx", None)]);
    let mut staged = extract_tar_gz_staged_with(
        &gz[..],
        &root.join("out"),
        ExtractLimits::default(),
        opts(SymlinkFallback::CopyTarget, create_link),
        |_| {},
    )
    .unwrap();
    let link_path = staged.stage.path().join("l");
    fs::create_dir(&link_path).unwrap();
    staged
        .staged_symlinks
        .insert("l".to_owned(), "x".to_owned());
    staged.staged_entries.insert("l".to_owned());
    staged
        .created_links
        .push((("l".to_owned(), link_path, "x".to_owned()), true));
    staged
}

#[test]
fn retyping_recreates_or_falls_back_like_any_link() {
    let typing_links = BTreeMap::from([("l".to_owned(), "x".to_owned())]);
    let no_dirs = BTreeSet::new();

    // Recreated with the right type.
    let root = tempfile::tempdir().unwrap();
    let mut staged = staged_with_mistyped_link(root.path(), fake_link);
    staged
        .retype_created_links(&typing_links, &no_dirs, &mut ChainWork::default())
        .unwrap();
    assert!(
        fs::metadata(staged.stage.path().join("l"))
            .unwrap()
            .is_file()
    );
    assert!(!staged.created_links[0].1);
    assert!(staged.refused_symlinks.is_empty());

    // Refused for lack of privilege: settled by the fallback (copied here).
    let root = tempfile::tempdir().unwrap();
    let mut staged = staged_with_mistyped_link(root.path(), not_permitted);
    staged
        .retype_created_links(&typing_links, &no_dirs, &mut ChainWork::default())
        .unwrap();
    assert!(staged.created_links.is_empty());
    assert_eq!(staged.refused_symlinks.len(), 1);
    staged
        .materialize_links(&typing_links, &no_dirs, &mut ChainWork::default())
        .unwrap();
    assert_eq!(staged.settled.copied, ["l"]);
    assert_eq!(fs::read(staged.stage.path().join("l")).unwrap(), b"xx");

    // Any other error fails.
    let root = tempfile::tempdir().unwrap();
    let mut staged = staged_with_mistyped_link(root.path(), other_error);
    let err = staged
        .retype_created_links(&typing_links, &no_dirs, &mut ChainWork::default())
        .unwrap_err();
    assert!(
        format!("{err:#}").contains("creating symlink `l`"),
        "{err:#}"
    );
}

/// Creates a stand-in for every link except those to `x.txt`, which it
/// refuses for lack of privilege.
fn fake_unless_x_txt(target: &str, link: &Path, is_dir: bool) -> Result<(), LinkError> {
    if target == "x.txt" {
        return not_permitted(target, link, is_dir);
    }
    fake_link(target, link, is_dir)
}

/// May-create-symlinks is one answer per pull: after one refusal, links
/// already created are removed again and every link falls back.
#[test]
fn one_refusal_makes_every_link_of_the_pull_fall_back() {
    let gz = archive(&[
        entry("f.txt", b'0', b"f", None),
        entry("x.txt", b'0', b"x", None),
        entry("a", b'2', b"", Some("f.txt")),
        entry("b", b'2', b"", Some("x.txt")),
        entry("c", b'2', b"", Some("f.txt")),
    ]);
    for placement in [Placement::New, Placement::Empty, Placement::NonEmpty] {
        let root = tempfile::tempdir().unwrap();
        let dest = dest_for(root.path(), placement);
        let report = pull(
            &gz,
            &dest,
            ExtractLimits::default(),
            opts(SymlinkFallback::Skip, fake_unless_x_txt),
        )
        .unwrap();
        let mut skipped: Vec<_> = report
            .skipped_symlinks
            .iter()
            .map(|s| s.path.as_str())
            .collect();
        skipped.sort_unstable();
        assert_eq!(skipped, ["a", "b", "c"], "{placement:?}");
        for link in ["a", "b", "c"] {
            assert!(
                fs::symlink_metadata(dest.join(link)).is_err(),
                "{placement:?}: {link}"
            );
        }
        assert_eq!(report.stats.symlinks, 0);

        let root = tempfile::tempdir().unwrap();
        let dest = dest_for(root.path(), placement);
        let report = pull(
            &gz,
            &dest,
            ExtractLimits::default(),
            opts(SymlinkFallback::CopyTarget, fake_unless_x_txt),
        )
        .unwrap();
        assert!(report.skipped_symlinks.is_empty());
        assert_eq!(report.stats.copied_symlinks, 3);
        assert_eq!(fs::read(dest.join("a")).unwrap(), b"f");
        assert_eq!(fs::read(dest.join("b")).unwrap(), b"x");
        assert_eq!(fs::read(dest.join("c")).unwrap(), b"f");
        assert_no_stage_left(root.path(), &dest);
    }
}

/// A link created before a later refusal never survives pointing through a
/// link that fell back: here `y -> x` would resolve to the destination's
/// `x -> d` once the incoming `x -> f.txt` is skipped.
#[cfg(unix)]
#[test]
fn created_link_never_depends_on_a_link_that_fell_back() {
    let root = tempfile::tempdir().unwrap();
    let dest = root.path().join("out");
    fs::create_dir_all(dest.join("d")).unwrap();
    std::os::unix::fs::symlink("d", dest.join("x")).unwrap();
    let gz = archive(&[
        entry("f.txt", b'0', b"f", None),
        entry("y", b'2', b"", Some("x")),
        entry("x", b'2', b"", Some("x.txt")),
    ]);
    let report = pull(
        &gz,
        &dest,
        ExtractLimits::default(),
        opts(SymlinkFallback::Skip, refuse_x_txt),
    )
    .unwrap();
    assert_eq!(report.skipped_symlinks.len(), 2);
    assert!(fs::symlink_metadata(dest.join("y")).is_err());
    assert_eq!(fs::read_link(dest.join("x")).unwrap(), PathBuf::from("d"));
    assert_eq!(fs::read(dest.join("f.txt")).unwrap(), b"f");
}

/// Windows with symlink privilege (GitHub runners): links `pull` creates are
/// stored with `\\` and a later merge pull into the same directory keeps
/// verifying them. Without the privilege this checks the skip path instead.
#[cfg(windows)]
#[test]
fn windows_repeat_pull_into_the_same_directory() {
    let root = tempfile::tempdir().unwrap();
    let dest = root.path().join("out");
    pull(
        &mixed_tree(),
        &dest,
        ExtractLimits::default(),
        ExtractOptions::default(),
    )
    .unwrap();
    let second = archive(&[entry("other.txt", b'0', b"other", None)]);
    pull(
        &second,
        &dest,
        ExtractLimits::default(),
        ExtractOptions::default(),
    )
    .unwrap();
    assert_eq!(fs::read(dest.join("other.txt")).unwrap(), b"other");
    if fs::symlink_metadata(dest.join("l1")).is_ok_and(|m| m.file_type().is_symlink()) {
        assert_eq!(fs::read(dest.join("d/l2")).unwrap(), b"hello");
    }
}

fn assert_no_stage_left(root: &Path, dest: &Path) {
    let leftovers = |dir: &Path| -> Vec<String> {
        fs::read_dir(dir)
            .map(|it| {
                it.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.starts_with(".wssp-pull-"))
                    .collect()
            })
            .unwrap_or_default()
    };
    assert!(leftovers(root).is_empty(), "{:?}", leftovers(root));
    assert!(leftovers(dest).is_empty(), "{:?}", leftovers(dest));
}
