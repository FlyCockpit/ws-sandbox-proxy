use std::collections::BTreeMap;

use super::*;

fn links(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn work_of(symlinks: &BTreeMap<String, String>) -> (Result<()>, ChainWork) {
    let mut work = ChainWork::default();
    let res = verify_symlink_chains_with(symlinks, &mut work);
    (res, work)
}

/// A chain `l0 -> l1 -> … -> l{len-1} -> leaf` (`len - 1` hops from `l0`)
/// whose every target first takes `pad` extra components down and back up:
/// `deep` goes `pad` components deep then climbs (`x/x/…/../..`), otherwise it
/// stays shallow (`x/../x/../…`). Both cost the same components and bytes.
fn padded_chain(len: usize, pad: usize, deep: bool) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for i in 0..len {
        let next = if i + 1 < len {
            format!("l{}", i + 1)
        } else {
            "leaf".to_owned()
        };
        let padding = if deep {
            format!("{}{}", "x/".repeat(pad), "../".repeat(pad))
        } else {
            "x/../".repeat(pad)
        };
        let target = format!("{padding}{next}");
        assert!(target.len() <= 4096);
        out.insert(format!("l{i}"), target);
    }
    out
}

#[test]
fn next_segment_yields_split_segments() {
    for target in ["a", "a/b", "a//b", "./a/", "../..", "/", "", "a/b/", "x//"] {
        let mut frames = vec![target];
        let mut got = Vec::new();
        while let Some(seg) = next_segment(&mut frames) {
            got.push(seg);
        }
        let mut want: Vec<&str> = target.split('/').collect();
        if want.len() > 1 && want.last() == Some(&"") {
            want.pop();
        }
        assert_eq!(got, want, "target `{target}`");
    }
}

#[test]
fn escapes_are_still_found_through_exact_folded_and_bucket_lookups() {
    // Exact chain out of the root.
    let (res, _) = work_of(&links(&[("a/up", ".."), ("jump", "a/up/..")]));
    assert!(res.unwrap_err().to_string().contains("escapes"));
    // Case-folded only.
    let (res, _) = work_of(&links(&[("A/up", ".."), ("jump", "a/up/..")]));
    assert!(res.unwrap_err().to_string().contains("escapes"));
    // A segment made only of HFS+-ignorable characters folds to an empty one.
    let (res, _) = work_of(&links(&[
        ("a/\u{200b}/up", ".."),
        ("jump", "a/\u{200c}/up/../../.."),
    ]));
    assert!(res.unwrap_err().to_string().contains("escapes"));
    // NFC link reached through an NFD spelling (non-ASCII bucket).
    let (res, _) = work_of(&links(&[
        ("\u{00e9}t\u{00e9}/up", ".."),
        ("jump", "e\u{0301}te\u{0301}/up/.."),
    ]));
    assert!(res.unwrap_err().to_string().contains("escapes"));
    // A path only an alias matches may be a plain directory on the real
    // filesystem: the walk also continues through it. Here `ü` and `a` are
    // directories whose folded/bucket keys collide with links elsewhere,
    // shadowing `ü/SUB -> ..` / `a/SUB -> ..` from the old verifier.
    let (res, _) = work_of(&links(&[
        ("\u{00e9}", "safe"),
        ("\u{00fc}/SUB", ".."),
        ("x", "\u{00fc}/sub/.."),
    ]));
    assert!(res.unwrap_err().to_string().contains("escapes"));
    let (res, _) = work_of(&links(&[
        ("a\u{200b}", "safe"),
        ("a/SUB", ".."),
        ("x", "a/sub/.."),
    ]));
    assert!(res.unwrap_err().to_string().contains("escapes"));
    // Linux casefolding drops every default-ignorable code point.
    for ignorable in ['\u{200b}', '\u{1bca0}', '\u{e0001}'] {
        let (res, _) = work_of(&links(&[
            (&format!("a{ignorable}/up"), ".."),
            ("jump", "a/up/.."),
        ]));
        assert!(res.unwrap_err().to_string().contains("escapes"));
    }
    let (res, _) = work_of(&links(&[("A", "safe"), ("a/SUB", ".."), ("x", "a/sub/..")]));
    assert!(res.unwrap_err().to_string().contains("escapes"));
    // The same shapes without the alias stay inside.
    let (res, _) = work_of(&links(&[("b/up", ".."), ("jump", "a/up/..")]));
    res.unwrap();
    let (res, _) = work_of(&links(&[("A", "safe"), ("x", "a/sub/..")]));
    res.unwrap();
    // Hop limit unchanged: 41 hops refused, 40 allowed.
    let (res, _) = work_of(&padded_chain(42, 0, false));
    assert!(res.unwrap_err().to_string().contains("40 hops"));
    let (res, _) = work_of(&padded_chain(41, 0, false));
    res.unwrap();
}

#[test]
fn step_cost_does_not_grow_with_resolved_depth() {
    // Same components and bytes per target; one chain stays shallow, the
    // other goes ~800 components deep before climbing back. Re-joining the
    // resolved path per step made the deep one quadratic in bytes.
    let shallow = padded_chain(41, 800, false);
    let deep = padded_chain(41, 800, true);
    let (res_s, work_s) = work_of(&shallow);
    let (res_d, work_d) = work_of(&deep);
    res_s.unwrap();
    res_d.unwrap();
    assert_eq!(work_s.components, work_d.components);
    assert!(
        work_d.bytes <= work_s.bytes,
        "deep {work_d:?} shallow {work_s:?}"
    );
    // Linear in what the chains hold: each of the 41 entries walks at most the
    // targets after it, once per lookup kind, plus small branch copies.
    let chain_components: u64 = deep.values().map(|t| t.split('/').count() as u64).sum();
    let chain_bytes: u64 = deep.values().map(|t| t.len() as u64).sum();
    assert!(work_d.components <= 3 * 41 * chain_components, "{work_d:?}");
    assert!(work_d.bytes <= 4 * 41 * chain_bytes, "{work_d:?}");
}

#[test]
fn hostile_long_chained_links_exhaust_the_budget_and_fail_closed() {
    // 40-hop chains of 4 KiB targets, entered from many links: the work the
    // old verifier did grew with every link; now it stops at the budget.
    let mut hostile = padded_chain(40, 817, true);
    for i in 0..400 {
        hostile.insert(format!("e{i}"), "l0".to_owned());
    }
    let (res, work) = work_of(&hostile);
    let err = res.unwrap_err().to_string();
    assert!(err.contains("work budget"), "got: {err}");
    assert!(
        work.components > MAX_CHAIN_COMPONENTS || work.bytes > MAX_CHAIN_BYTES,
        "{work:?}"
    );
    // Charged before the work: overshoot is at most one charge.
    assert!(work.components <= MAX_CHAIN_COMPONENTS + 4096, "{work:?}");
    assert!(work.bytes <= MAX_CHAIN_BYTES + 32 * 1024, "{work:?}");
}

#[test]
fn ambiguous_alias_branching_is_bounded_by_the_budget() {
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
    let (res, work) = work_of(&exp);
    assert!(res.unwrap_err().to_string().contains("work budget"));
    assert!(work.components <= MAX_CHAIN_COMPONENTS + 4096, "{work:?}");
}

#[test]
fn many_links_and_deep_trees_pass() {
    // pnpm-style store: far more links than the old 10,000-state budget
    // (two states per link) allowed.
    let mut tree = BTreeMap::new();
    for i in 0..60_000 {
        let dep = i % 997;
        tree.insert(
            format!("node_modules/.pnpm/pkg{i}@1.0.0/node_modules/dep{dep}"),
            format!("../../dep{dep}@1.0.0/node_modules/dep{dep}"),
        );
    }
    // Links at the maximum depth climbing back to the root.
    let deep_dir = (0..63)
        .map(|i| format!("d{i}"))
        .collect::<Vec<_>>()
        .join("/");
    for i in 0..200 {
        tree.insert(
            format!("{deep_dir}/up{i}"),
            format!("{}node_modules", "../".repeat(63)),
        );
    }
    let (res, work) = work_of(&tree);
    res.unwrap();
    assert!(
        work.components < MAX_CHAIN_COMPONENTS / 4 && work.bytes < MAX_CHAIN_BYTES / 4,
        "{work:?}"
    );
}

#[test]
fn non_ascii_names_that_casefold_to_ascii_alias_their_ascii_spelling() {
    // Linux casefolding directories compare NFD(casefold(NFD(name))): `ß`
    // equals `ss`, the `ﬁ` ligature `fi`, the Kelvin sign `k`.
    for (link, spelled) in [
        ("stra\u{00df}e", "strasse"),
        ("\u{fb01}le", "file"),
        ("\u{212a}ey", "key"),
    ] {
        let (res, _) = work_of(&links(&[
            (&format!("{link}/up"), ".."),
            ("jump", &format!("{spelled}/up/..")),
        ]));
        assert!(res.unwrap_err().to_string().contains("escapes"), "{link}");
    }
    for (c, ascii) in ASCII_FOLDS {
        assert_eq!(hfs_folded_key(&c.to_string()), ascii);
    }
}

#[test]
fn long_alias_targets_and_alias_only_paths_keep_work_and_live_walks_bounded() {
    // 64 links whose names all fold to `a` (HFS+-ignorable padding), each with
    // a ~4 KiB target sharing a long prefix; `x` walks `a` 40 times (so no
    // chain passes the hop limit). Every `a` is an alias-only match: 64
    // branches plus the directory continuation, and each branch carries the
    // rest of `x`, far more work than the budget allows.
    let mut tree = BTreeMap::new();
    for i in 0..64 {
        tree.insert(
            format!("a{}", "\u{200b}".repeat(i + 1)),
            format!("{}{}{i:06}", "b/../".repeat(600), "z".repeat(480)),
        );
    }
    tree.insert("x".to_owned(), "a/../".repeat(MAX_SYMLINK_HOPS));
    let (res, work) = work_of(&tree);
    let err = res.unwrap_err().to_string();
    assert!(err.contains("work budget"), "got: {err}");
    let bound = (MAX_SYMLINK_HOPS + 1) * (2 * MAX_ALIAS_BUCKET + 2);
    assert!(work.peak_live <= bound, "{work:?} vs {bound}");
    assert!(work.components <= MAX_CHAIN_COMPONENTS + 4096, "{work:?}");
    assert!(work.bytes <= MAX_CHAIN_BYTES + 32 * 1024, "{work:?}");
}

#[test]
fn indexing_is_charged_before_any_walk() {
    let tree = links(&[("a", "b"), ("b", "c")]);
    let mut work = ChainWork {
        components: MAX_CHAIN_COMPONENTS - 1,
        ..ChainWork::default()
    };
    let err = verify_symlink_chains_with(&tree, &mut work).unwrap_err();
    assert!(err.to_string().contains("work budget"), "got: {err}");
    let mut work = ChainWork::default();
    verify_symlink_chains_with(&tree, &mut work).unwrap();
    let input: usize = tree.iter().map(|(k, v)| k.len() + v.len()).sum();
    assert!(work.bytes >= input as u64, "{work:?}");
}

#[test]
fn realistic_pnpm_store_fits_with_headroom() {
    // pnpm-style names about 120 bytes long, at the pull's 200,000-entry cap
    // scale (120,000 links plus their directories).
    let mut tree = BTreeMap::new();
    for i in 0..120_000 {
        let dep = i % 3001;
        let pkg = format!(
            "@scope-{:03}/package-name-number-{i:06}@1.{}.{}",
            i % 500,
            i % 37,
            i % 11
        );
        let dep_pkg = format!("@scope-{:03}/dependency-name-{dep:05}", dep % 500);
        tree.insert(
            format!(
                "node_modules/.pnpm/{}/node_modules/{dep_pkg}",
                pkg.replace('/', "+")
            ),
            format!(
                "../../../{}@2.{}.0/node_modules/{dep_pkg}",
                dep_pkg.replace('/', "+"),
                dep % 7
            ),
        );
    }
    let (res, work) = work_of(&tree);
    res.unwrap();
    assert!(
        work.components < MAX_CHAIN_COMPONENTS / 2 && work.bytes < MAX_CHAIN_BYTES * 3 / 5,
        "{work:?}"
    );
}

/// The ASCII fast path folds exactly like the general rule: controls dropped,
/// everything else lowercased.
#[test]
fn ascii_folding_matches_the_general_rule() {
    for b in 0_u8..0x80 {
        let c = char::from(b);
        let reference: String = if is_ignorable_format_char(c) {
            String::new()
        } else {
            c.to_lowercase().collect()
        };
        assert_eq!(
            hfs_folded_key(&format!("a{c}b")),
            format!("a{reference}b"),
            "{b:#x}"
        );
    }
}
