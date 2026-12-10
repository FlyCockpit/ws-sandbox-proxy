use super::*;

fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

#[test]
fn only_privilege_not_held_selects_the_fallback() {
    let held = io::Error::from_raw_os_error(ERROR_PRIVILEGE_NOT_HELD);
    assert_eq!(is_privilege_not_held(&held), cfg!(windows));
    assert!(!is_privilege_not_held(&io::Error::from(
        io::ErrorKind::PermissionDenied
    )));
    assert!(!is_privilege_not_held(&io::Error::from(
        io::ErrorKind::AlreadyExists
    )));
}

fn final_path(r: Option<Resolved>) -> Option<String> {
    r.map(|r| r.path)
}

#[test]
fn resolve_link_follows_chains_and_refuses_climbing_out() {
    let links = map(&[
        ("a", "d"),
        ("b", "a/f.txt"),
        ("slash", "d/"),
        ("loop1", "loop2"),
        ("loop2", "loop1"),
    ]);
    let exact = LinkIndex::exact(&links, &mut ChainWork::default()).unwrap();
    let folded = LinkIndex::folded(&links, &mut ChainWork::default()).unwrap();
    let r = |entry: &str, target: &str| resolve_link(entry, target, &exact, None);
    assert_eq!(final_path(r("b", "a/f.txt")), Some("d/f.txt".into()));
    assert_eq!(final_path(r("x/y/z", "../../d")), Some("d".into()));
    assert_eq!(r("x", ".."), None);
    assert_eq!(r("x/y", "../../d"), None);
    assert_eq!(r("loop1", "loop2"), None);
    let root = r("c", ".").unwrap();
    assert!(root.path.is_empty() && root.must_be_dir);
    // Exact case unless folding is asked for (Windows link typing).
    assert_eq!(final_path(r("c", "A/f.txt")), Some("A/f.txt".into()));
    assert_eq!(
        final_path(resolve_link("c", "A/f.txt", &folded, None)),
        Some("d/f.txt".into())
    );
    // A trailing `/` (also through a chained tail) requires a directory.
    assert!(r("c", "f.txt/").unwrap().must_be_dir);
    assert!(r("c", "slash").unwrap().must_be_dir);
    assert!(!r("c", "slash/f.txt").unwrap().must_be_dir);
    // `..` out of something not in the directory set is recorded.
    let dirs = DirIndex::new(&BTreeSet::from(["d".to_owned()]), &mut ChainWork::default()).unwrap();
    let up = resolve_link("c", "f.txt/../g.txt", &exact, Some(&dirs)).unwrap();
    assert!(up.crossed_non_dir);
    assert_eq!(up.path, "g.txt");
    assert!(
        !resolve_link("c", "d/../g.txt", &exact, Some(&dirs))
            .unwrap()
            .crossed_non_dir
    );
    assert!(!r("c", "f.txt/../g.txt").unwrap().crossed_non_dir);
}

/// No work budget changes an answer: long redundant targets and paths deeper
/// than any archive entry resolve exactly.
#[test]
fn resolve_link_is_exact_for_long_and_deep_paths() {
    let pad = "./".repeat(1500);
    let links = map(&[
        ("l1", &format!("{pad}l2")),
        ("l2", &format!("{pad}l3")),
        ("l3", &format!("{pad}f.txt")),
    ]);
    let exact = LinkIndex::exact(&links, &mut ChainWork::default()).unwrap();
    assert_eq!(
        final_path(resolve_link("l0", "l1", &exact, None)),
        Some("f.txt".into())
    );
    let deep = vec!["d"; 100].join("/");
    assert_eq!(
        final_path(resolve_link("l", &deep, &exact, None)),
        Some(deep.clone())
    );
    // Case-folded cursor stays aligned through pops.
    let links = map(&[("Dir/Λink", "../T.txt")]);
    let folded = LinkIndex::folded(&links, &mut ChainWork::default()).unwrap();
    assert_eq!(
        final_path(resolve_link("x", "dir/λINK", &folded, None)),
        Some("T.txt".into())
    );
}

#[test]
fn native_targets_convert_only_when_relative() {
    assert_eq!(
        native_relative_target(r"..\d\f.txt").as_deref(),
        Some("../d/f.txt")
    );
    assert_eq!(
        native_relative_target("d/f.txt").as_deref(),
        Some("d/f.txt")
    );
    for raw in [
        r"C:\x",
        r"\x",
        r"\\?\C:\x",
        r"\??\C:\x",
        "/x",
        "a:b",
        "",
        "a\0b",
    ] {
        assert_eq!(native_relative_target(raw), None, "{raw:?}");
    }
}

#[test]
fn windows_targets_become_relative_slash_paths_or_are_refused() {
    assert_eq!(
        push_link_target("l", r"sub\file.txt").unwrap(),
        "sub/file.txt"
    );
    assert_eq!(push_link_target("d/l", r"..\x").unwrap(), "../x");
    assert_eq!(push_link_target("l", "plain").unwrap(), "plain");
    for raw in [
        r"C:\Users\x",
        "C:x",
        r"\rooted",
        "/rooted",
        r"\\server\share\x",
        r"\\?\C:\x",
        r"\??\C:\x",
        "a:b",
        "",
    ] {
        let err = push_link_target("junc", raw).unwrap_err();
        let text = format!("{err:#}");
        assert!(text.contains("`junc`"), "{text}");
        assert!(text.contains(".wsspignore"), "{text}");
    }
}

#[test]
fn warning_is_single_capped_and_names_the_fix() {
    assert!(skipped_warning(&[], SymlinkFallback::Skip).is_none());
    let skipped: Vec<SkippedSymlink> = (0..12)
        .map(|i| SkippedSymlink {
            path: format!("l{i}"),
            target: format!("t{i}"),
            reason: SkipReason::NotPermitted,
        })
        .collect();
    let text = skipped_warning(&skipped, SymlinkFallback::Skip)
        .unwrap()
        .to_string();
    assert!(text.starts_with("skipped 12 symlinks"), "{text}");
    assert!(text.contains("Developer Mode"), "{text}");
    assert!(text.contains("--symlinks copy-target"), "{text}");
    assert_eq!(
        text.lines().filter(|l| l.contains(" -> ")).count(),
        WARNING_LIST_CAP
    );
    assert!(
        text.contains("l0 -> t0") && text.contains("l9 -> t9"),
        "{text}"
    );
    assert!(!text.contains("l10 -> t10"), "{text}");
    assert!(text.ends_with("… and 2 more"), "{text}");

    let hostile = [SkippedSymlink {
        path: "a\u{1b}[31m\nb".to_owned(),
        target: "t\rx".to_owned(),
        reason: SkipReason::NotPermitted,
    }];
    // Raw guest names (data); each printed line is escaped as one line.
    let listing = skipped_warning(&hostile, SymlinkFallback::Skip).unwrap();
    assert_eq!(listing.items, ["a\u{1b}[31m\nb -> t\rx"]);
    let line = crate::output::one_line(&format!("  {}", listing.items[0]));
    assert_eq!(line, "  a\\u001b[31m\\u000ab -> t\\u000dx\n");

    let one = [SkippedSymlink {
        path: "dl".to_owned(),
        target: "dir".to_owned(),
        reason: SkipReason::TargetIsDirectory,
    }];
    let text = skipped_warning(&one, SymlinkFallback::CopyTarget)
        .unwrap()
        .to_string();
    assert!(text.starts_with("skipped 1 symlink "), "{text}");
    assert!(text.contains("dl -> dir (target is a directory)"), "{text}");
}

#[test]
fn skipped_symlinks_serialize_with_snake_case_reasons() {
    let item = SkippedSymlink {
        path: "a".to_owned(),
        target: "b".to_owned(),
        reason: SkipReason::TargetNotInPulledTree,
    };
    assert_eq!(
        serde_json::to_string(&item).unwrap(),
        r#"{"path":"a","target":"b","reason":"target_not_in_pulled_tree"}"#
    );
}

/// A stage holding `files` (with their parent directories) and `links`,
/// described the way `extract_tar_stream` records it.
struct Stage {
    dir: tempfile::TempDir,
    links: BTreeMap<String, String>,
    entries: BTreeSet<String>,
    dirs: BTreeSet<String>,
}

impl Stage {
    fn new(files: &[(&str, &[u8])], links: &[(&str, &str)]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut entries = BTreeSet::new();
        let mut dirs = BTreeSet::new();
        for (rel, body) in files {
            let mut prefix = String::new();
            let parts: Vec<&str> = rel.split('/').collect();
            for part in &parts[..parts.len() - 1] {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(part);
                fs::create_dir_all(dir.path().join(&prefix)).unwrap();
                dirs.insert(prefix.clone());
                entries.insert(prefix.clone());
            }
            fs::write(dir.path().join(rel), body).unwrap();
            entries.insert((*rel).to_owned());
        }
        let links = map(links);
        entries.extend(links.keys().cloned());
        Self {
            dir,
            links,
            entries,
            dirs,
        }
    }

    fn settle(&self, mode: SymlinkFallback, budget: u64) -> Result<Settled> {
        self.settle_only(
            &self.links.keys().cloned().collect::<Vec<_>>(),
            mode,
            budget,
        )
    }

    fn settle_only(&self, rels: &[String], mode: SymlinkFallback, budget: u64) -> Result<Settled> {
        let refused: Vec<PendingLink> = rels
            .iter()
            .map(|rel| {
                (
                    rel.clone(),
                    self.dir.path().join(rel),
                    self.links[rel].clone(),
                )
            })
            .collect();
        let ns = StagedNamespace {
            symlinks: &self.links,
            entries: &self.entries,
            dirs: &self.dirs,
        };
        settle(
            &refused,
            self.dir.path(),
            &ns,
            mode,
            budget,
            || anyhow::anyhow!("over budget"),
            &mut ChainWork::default(),
        )
    }
}

fn reasons(out: &Settled) -> BTreeMap<&str, SkipReason> {
    out.skipped
        .iter()
        .map(|s| (s.path.as_str(), s.reason))
        .collect()
}

#[test]
fn settle_skip_writes_nothing() {
    let stage = Stage::new(&[("f.txt", b"hello")], &[("l", "f.txt")]);
    let out = stage.settle(SymlinkFallback::Skip, 100).unwrap();
    assert!(out.copied.is_empty());
    assert_eq!(
        reasons(&out),
        BTreeMap::from([("l", SkipReason::NotPermitted)])
    );
    assert!(fs::symlink_metadata(stage.dir.path().join("l")).is_err());
}

#[test]
fn settle_copy_target_copies_only_files_the_guest_would_resolve() {
    let stage = Stage::new(
        &[("d/f.txt", b"hello"), ("g.txt", b"g")],
        &[
            ("l1", "d/f.txt"),
            ("l2", "l1"),
            ("ld", "d"),
            ("dang", "missing"),
            ("root", "."),
            ("case", "D/f.txt"),
            ("slash", "g.txt/"),
            ("through", "g.txt/../g.txt"),
            ("tail", "ldslash"),
            ("ldslash", "d/"),
            ("upok", "d/../g.txt"),
            ("fup", "g.txt/.."),
            ("mup", "missing/.."),
            ("dup", "d/.."),
        ],
    );
    let out = stage.settle(SymlinkFallback::CopyTarget, 100).unwrap();
    let mut copied = out.copied.clone();
    copied.sort();
    assert_eq!(copied, ["l1", "l2", "upok"]);
    assert_eq!(out.copied_bytes, 11);
    assert_eq!(fs::read(stage.dir.path().join("l1")).unwrap(), b"hello");
    assert_eq!(fs::read(stage.dir.path().join("l2")).unwrap(), b"hello");
    assert_eq!(fs::read(stage.dir.path().join("upok")).unwrap(), b"g");
    use SkipReason::*;
    assert_eq!(
        reasons(&out),
        BTreeMap::from([
            ("case", TargetNotInPulledTree),
            ("dang", TargetNotInPulledTree),
            ("ld", TargetIsDirectory),
            ("ldslash", TargetIsDirectory),
            ("root", TargetIsDirectory),
            ("slash", TargetNotInPulledTree),
            ("tail", TargetIsDirectory),
            ("through", TargetNotInPulledTree),
            ("fup", TargetNotInPulledTree),
            ("mup", TargetNotInPulledTree),
            ("dup", TargetIsDirectory),
        ])
    );
}

#[test]
fn settle_copy_target_follows_long_redundant_chains() {
    let pad = "./".repeat(1500);
    let (t1, t2, t3) = (
        format!("{pad}l2"),
        format!("{pad}l3"),
        format!("{pad}f.txt"),
    );
    let stage = Stage::new(
        &[("f.txt", b"far")],
        &[("l1", &t1), ("l2", &t2), ("l3", &t3)],
    );
    let out = stage
        .settle_only(&["l1".into()], SymlinkFallback::CopyTarget, 100)
        .unwrap();
    assert_eq!(out.copied, ["l1"]);
    assert_eq!(fs::read(stage.dir.path().join("l1")).unwrap(), b"far");
}

#[test]
fn settle_copy_target_never_crosses_a_link_on_disk() {
    let stage = Stage::new(&[("real/f.txt", b"x")], &[("l", "alias/f.txt")]);
    // `alias` claims to be a staged directory but is a link (or a file) on
    // disk: it must not be followed.
    let mut stage = stage;
    #[cfg(unix)]
    std::os::unix::fs::symlink("real", stage.dir.path().join("alias")).unwrap();
    #[cfg(not(unix))]
    fs::write(stage.dir.path().join("alias"), b"not a dir").unwrap();
    stage.dirs.insert("alias".into());
    stage.entries.insert("alias".into());
    stage.entries.insert("alias/f.txt".into());
    let out = stage.settle(SymlinkFallback::CopyTarget, 100).unwrap();
    assert!(out.copied.is_empty());
    assert_eq!(reasons(&out)["l"], SkipReason::TargetNotInPulledTree);
}

#[test]
fn settle_copy_target_counts_copies_against_the_byte_budget() {
    let links = [("a", "f.txt"), ("b", "f.txt"), ("c", "f.txt")];
    let stage = Stage::new(&[("f.txt", b"0123456789")], &links);
    let err = stage.settle(SymlinkFallback::CopyTarget, 25).unwrap_err();
    assert_eq!(err.to_string(), "over budget");
    // The copy that crossed the budget is removed.
    assert!(fs::symlink_metadata(stage.dir.path().join("c")).is_err());

    // Exactly at the budget is fine.
    let stage = Stage::new(&[("f.txt", b"0123456789")], &links);
    let out = stage
        .settle_only(&["a".into(), "b".into()], SymlinkFallback::CopyTarget, 20)
        .unwrap();
    assert_eq!(out.copied_bytes, 20);
}

/// Indexes over a pulled namespace pay for themselves before they are built.
#[test]
fn link_and_directory_indexes_are_paid_before_building() {
    use super::super::chains::MAX_CHAIN_COMPONENTS;
    let links = map(&[("a", "b")]);
    let dirs = BTreeSet::from(["d".to_owned()]);
    let exhausted = || ChainWork {
        components: MAX_CHAIN_COMPONENTS,
        ..ChainWork::default()
    };
    assert!(LinkIndex::exact(&links, &mut exhausted()).is_err());
    assert!(LinkIndex::folded(&links, &mut exhausted()).is_err());
    assert!(DirIndex::new(&dirs, &mut exhausted()).is_err());
    let mut work = ChainWork::default();
    LinkIndex::folded(&links, &mut work).unwrap();
    DirIndex::new(&dirs, &mut work).unwrap();
    assert!(work.bytes >= 4 * 2 + 2, "{work:?}");
}
