//! Symlink-chain escape verification for a pulled namespace.
//!
//! Invariants:
//! - No chain of symlinks in the namespace resolves above its root within
//!   [`MAX_SYMLINK_HOPS`] hops on any filesystem the pull may land on: exact
//!   names, and names that only match after case folding, HFS+ ignorable
//!   stripping or Unicode normalization. Folded and bucket keys
//!   over-approximate those filesystems, so a path only they match is walked
//!   both as the aliased link and as a plain directory.
//! - Verifying one namespace (indexing it and walking every chain) costs at
//!   most [`MAX_CHAIN_COMPONENTS`] components and [`MAX_CHAIN_BYTES`] bytes,
//!   whatever the target lengths, hop counts, depths or alias branching. Work
//!   is charged before it is done, and exhausting the budget fails closed.
//!   Live walks stay below `(hops + 1) x (branches + 1)`.
//!
//! Lookups walk component tries with a cursor instead of re-joining the
//! resolved path, and branch sets hold interned target ids, so one step costs
//! only its segment.

use std::collections::{BTreeMap, HashMap};

use anyhow::{Result, bail};

use super::archive::{MAX_ALIAS_BUCKET, MAX_SYMLINK_HOPS, safe_text, validate_symlink_target};

/// Components one namespace verification may process (segments indexed,
/// walked or scanned, branch ids collected, cursor entries copied).
pub(super) const MAX_CHAIN_COMPONENTS: u64 = 16 * 1024 * 1024;
/// Bytes one namespace verification may scan, fold, hash or copy.
pub(super) const MAX_CHAIN_BYTES: u64 = 512 * 1024 * 1024;

/// Work charged so far by one namespace verification.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct ChainWork {
    pub components: u64,
    pub bytes: u64,
    /// Most partially resolved chains alive at once.
    pub peak_live: usize,
}

impl ChainWork {
    pub(super) fn charge(&mut self, components: usize, bytes: usize, at: &str) -> Result<()> {
        self.components = self.components.saturating_add(components as u64);
        self.bytes = self.bytes.saturating_add(bytes as u64);
        if self.components > MAX_CHAIN_COMPONENTS || self.bytes > MAX_CHAIN_BYTES {
            bail!(
                "symlink safety check exceeded its work budget ({MAX_CHAIN_COMPONENTS} path components or {} MiB) at `{}`: the namespace's symlinks are too many, too long, too deeply chained or too ambiguous to verify",
                MAX_CHAIN_BYTES / (1024 * 1024),
                safe_text(at)
            );
        }
        Ok(())
    }
}

/// Unicode 16 `Default_Ignorable_Code_Point` (DerivedCoreProperties.txt),
/// as inclusive ranges: Linux casefolding directories drop these when
/// comparing names (NFDICF), and HFS+ ignores most of them. The guest
/// unpackers carry the same list (`guest_ignorable_ranges_match_the_client`);
/// `guest_ascii_fold_table_matches_unicode` checks it against Python's data.
pub(super) const IGNORABLE_RANGES: [(u32, u32); 17] = [
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
];

/// Characters dropped from folded keys: default ignorables and controls.
fn is_ignorable_format_char(c: char) -> bool {
    let cp = u32::from(c);
    c.is_control()
        || IGNORABLE_RANGES
            .iter()
            .any(|&(lo, hi)| lo <= cp && cp <= hi)
}

/// Every non-ASCII, non-ignorable scalar whose canonical caseless form
/// (`NFD(casefold(NFD(c)))`; Linux NFDICF also drops [`IGNORABLE_RANGES`])
/// is ASCII, with that form. The non-ASCII bucket cannot see these, because
/// the equal name is ASCII. Folding is per scalar here: canonical reordering
/// and composition touch only non-ASCII marks, so a name folds to ASCII only
/// if each scalar does. Unicode 16; `guest_ascii_fold_table_matches_unicode`
/// re-derives the list.
pub(super) const ASCII_FOLDS: [(char, &str); 13] = [
    ('\u{00DF}', "ss"),
    ('\u{017F}', "s"),
    ('\u{037E}', ";"),
    ('\u{1E9E}', "ss"),
    ('\u{1FEF}', "`"),
    ('\u{212A}', "k"),
    ('\u{FB00}', "ff"),
    ('\u{FB01}', "fi"),
    ('\u{FB02}', "fl"),
    ('\u{FB03}', "ffi"),
    ('\u{FB04}', "ffl"),
    ('\u{FB05}', "st"),
    ('\u{FB06}', "st"),
];

/// Fold one segment: strip HFS+-ignorable characters, map [`ASCII_FOLDS`],
/// lowercase the rest. Per character and `/` maps to itself, so folding the
/// segments of a path equals folding the path. Output is at most twice the
/// input bytes.
pub(super) fn hfs_folded_key(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for c in seg.chars() {
        if c.is_ascii() && !c.is_ascii_control() {
            out.push(c.to_ascii_lowercase());
        } else if is_ignorable_format_char(c) {
        } else if let Some((_, ascii)) = ASCII_FOLDS.iter().find(|(k, _)| *k == c) {
            out.push_str(ascii);
        } else {
            out.extend(c.to_lowercase());
        }
    }
    out
}

/// Bucket key of a folded segment: itself if ASCII, else one sentinel shared
/// by every non-ASCII segment, so all macOS NFC/NFD/HFS+ and Windows Unicode
/// equivalences between non-ASCII names collide. A folded segment never holds
/// a control character, so the sentinel cannot be a real name.
fn bucket_key(folded: &str) -> &str {
    if folded.is_ascii() { folded } else { "\0na" }
}

#[derive(Default)]
struct Node {
    children: HashMap<String, u32>,
    /// Sorted distinct target ids of the links at this key.
    links: Vec<u32>,
}

/// Paths of one lookup kind as a component trie; each node holds the ids
/// stored at that exact key.
pub(super) struct Trie {
    nodes: Vec<Node>,
}

impl Trie {
    pub(super) fn new() -> Self {
        Self {
            nodes: vec![Node::default()],
        }
    }

    fn child(&self, node: u32, key: &str) -> Option<u32> {
        self.nodes[node as usize].children.get(key).copied()
    }

    /// The node for the path `keys`, created if missing.
    fn node<'k>(&mut self, keys: impl Iterator<Item = &'k str>) -> &mut Node {
        let mut node = 0_u32;
        for key in keys {
            node = match self.child(node, key) {
                Some(child) => child,
                None => {
                    let child = self.nodes.len() as u32;
                    self.nodes.push(Node::default());
                    self.nodes[node as usize]
                        .children
                        .insert(key.to_owned(), child);
                    child
                }
            };
        }
        &mut self.nodes[node as usize]
    }

    /// Add `id` at the path `keys`; returns how many distinct ids share it.
    pub(super) fn insert<'k>(&mut self, keys: impl Iterator<Item = &'k str>, id: u32) -> usize {
        let links = &mut self.node(keys).links;
        if let Err(at) = links.binary_search(&id) {
            links.insert(at, id);
        }
        links.len()
    }

    /// Store `id` alone at the path `keys` (a later key replaces an earlier).
    pub(super) fn set<'k>(&mut self, keys: impl Iterator<Item = &'k str>, id: u32) {
        self.node(keys).links = vec![id];
    }
}

/// The namespace indexed once: interned targets plus the exact, folded and
/// bucket tries (bucket only for paths with a non-ASCII folded segment).
struct Namespace<'a> {
    targets: Vec<&'a str>,
    tries: [Trie; 3],
}

const EXACT: usize = 0;
const FOLDED: usize = 1;
const BUCKET: usize = 2;

impl<'a> Namespace<'a> {
    fn index(symlinks: &'a BTreeMap<String, String>, work: &mut ChainWork) -> Result<Self> {
        // Every direct target is checked before any chain is walked through it.
        for (path, target) in symlinks {
            work.charge(1, path.len() + target.len(), path)?;
            validate_symlink_target(path, target)?;
        }
        let mut ids: HashMap<&'a str, u32> = HashMap::new();
        let mut ns = Namespace {
            targets: Vec::new(),
            tries: [Trie::new(), Trie::new(), Trie::new()],
        };
        for (path, target) in symlinks {
            work.charge(1, target.len(), path)?;
            let id = *ids.entry(target.as_str()).or_insert_with(|| {
                ns.targets.push(target.as_str());
                (ns.targets.len() - 1) as u32
            });
            let segments = path.split('/').count();
            // Exact, folded (up to 2x) and bucket keys, hashed and stored.
            work.charge(3 * segments, 4 * path.len(), path)?;
            let folded: Vec<String> = path.split('/').map(hfs_folded_key).collect();
            ns.tries[EXACT].insert(path.split('/'), id);
            if ns.tries[FOLDED].insert(folded.iter().map(String::as_str), id) > MAX_ALIAS_BUCKET {
                bail!(
                    "symlink verification exceeded alias bucket cap ({MAX_ALIAS_BUCKET}) around `{}`",
                    safe_text(path)
                );
            }
            if !folded.iter().all(|f| f.is_ascii())
                && ns.tries[BUCKET].insert(folded.iter().map(|f| bucket_key(f)), id)
                    > MAX_ALIAS_BUCKET
            {
                bail!(
                    "symlink verification exceeded non-ASCII alias bucket cap ({MAX_ALIAS_BUCKET}) around `{}`",
                    safe_text(path)
                );
            }
        }
        Ok(ns)
    }
}

/// A position in a [`Trie`]: the on-trie prefix plus how many components the
/// walk has gone past the last matching node. Depth is `on.len() - 1 + off`.
#[derive(Clone)]
pub(super) struct Cursor {
    on: Vec<u32>,
    off: usize,
}

impl Cursor {
    pub(super) fn root() -> Self {
        Self {
            on: vec![0],
            off: 0,
        }
    }

    /// Whether some path in the trie may still extend the current one.
    pub(super) fn on_trie(&self) -> bool {
        self.off == 0
    }

    /// Enter a component whose key in `trie` is `key`.
    pub(super) fn push(&mut self, trie: &Trie, key: &str) {
        if self.off > 0 {
            self.off += 1;
            return;
        }
        match trie.child(self.on[self.on.len() - 1], key) {
            Some(child) => self.on.push(child),
            None => self.off = 1,
        }
    }

    /// Enter a component without its key: the cursor is past every path in
    /// its trie already.
    pub(super) fn push_off_trie(&mut self) {
        debug_assert!(!self.on_trie());
        self.off += 1;
    }

    /// Leave the last component; `false` at the root.
    pub(super) fn pop(&mut self) -> bool {
        if self.off > 0 {
            self.off -= 1;
            true
        } else if self.on.len() > 1 {
            self.on.pop();
            true
        } else {
            false
        }
    }

    /// Ids stored at the current path.
    pub(super) fn links<'t>(&self, trie: &'t Trie) -> &'t [u32] {
        if self.off > 0 {
            return &[];
        }
        &trie.nodes[self.on[self.on.len() - 1] as usize].links
    }
}

/// Enter `seg` on all three cursors, folding it only if a folded or bucket
/// cursor can still match.
fn push_segment(
    cursors: &mut [Cursor; 3],
    ns: &Namespace<'_>,
    seg: &str,
    work: &mut ChainWork,
    at: &str,
) -> Result<()> {
    work.charge(0, seg.len(), at)?;
    cursors[EXACT].push(&ns.tries[EXACT], seg);
    if cursors[FOLDED].on_trie() || cursors[BUCKET].on_trie() {
        work.charge(0, 3 * seg.len(), at)?;
        let folded = hfs_folded_key(seg);
        cursors[FOLDED].push(&ns.tries[FOLDED], &folded);
        cursors[BUCKET].push(&ns.tries[BUCKET], bucket_key(&folded));
    } else {
        cursors[FOLDED].push_off_trie();
        cursors[BUCKET].push_off_trie();
    }
    Ok(())
}

/// Take the next `/`-separated segment from the innermost pending target.
/// Yields exactly the segments `str::split('/')` would, minus a trailing empty
/// one (which resolution skips anyway).
fn next_segment<'a>(frames: &mut Vec<&'a str>) -> Option<&'a str> {
    let rest = frames.last_mut()?;
    let seg = match rest.find('/') {
        Some(i) => {
            let seg = &rest[..i];
            *rest = &rest[i + 1..];
            if rest.is_empty() {
                frames.pop();
            }
            seg
        }
        None => {
            let seg = *rest;
            frames.pop();
            seg
        }
    };
    Some(seg)
}

/// One partially resolved chain.
struct Walk<'a> {
    cursors: [Cursor; 3],
    /// Pending targets, innermost (consumed first) last.
    frames: Vec<&'a str>,
    hops: usize,
}

impl Walk<'_> {
    /// Components a copy of this walk holds.
    fn size(&self) -> usize {
        self.cursors.iter().map(|c| c.on.len()).sum::<usize>() + self.frames.len() + 1
    }

    /// Bytes a copy of this walk allocates, with one more pending target.
    fn copy_bytes(&self) -> usize {
        size_of::<Self>()
            + self.cursors.iter().map(|c| c.on.len()).sum::<usize>() * size_of::<u32>()
            + (self.frames.len() + 1) * size_of::<&str>()
    }
}

/// Verify every symlink in `symlinks` (see the module invariants).
pub(super) fn verify_symlink_chains(symlinks: &BTreeMap<String, String>) -> Result<()> {
    verify_symlink_chains_with(symlinks, &mut ChainWork::default())
}

pub(super) fn verify_symlink_chains_with(
    symlinks: &BTreeMap<String, String>,
    work: &mut ChainWork,
) -> Result<()> {
    let ns = Namespace::index(symlinks, work)?;
    for (entry_path, target) in symlinks {
        verify_one_chain(entry_path, target, &ns, work)?;
    }
    Ok(())
}

/// Resolve `entry_path -> target` depth-first through every way a supported
/// filesystem could resolve it, failing on an escape, a chain over
/// [`MAX_SYMLINK_HOPS`] or an exhausted budget.
///
/// A path that is exactly a link is that link everywhere. A path only the
/// folded or bucket keys match may be the aliased link or a plain directory,
/// so both are walked: without the directory walk, `x -> ü/sub/..` would skip
/// `ü/SUB -> ..` whenever `ü` also aliases some unrelated link.
fn verify_one_chain<'a>(
    entry_path: &str,
    target: &'a str,
    ns: &Namespace<'a>,
    work: &mut ChainWork,
) -> Result<()> {
    let mut base = [Cursor::root(), Cursor::root(), Cursor::root()];
    if let Some((parent, _)) = entry_path.rsplit_once('/') {
        for seg in parent.split('/') {
            work.charge(1, 0, entry_path)?;
            push_segment(&mut base, ns, seg, work, entry_path)?;
        }
    }
    let escape = || {
        anyhow::anyhow!(
            "hostile symlink chain from `{}` -> `{}` escapes destination directory",
            safe_text(entry_path),
            safe_text(target)
        )
    };
    // Scanning a target's segments is paid when it becomes pending.
    work.charge(1, target.len(), entry_path)?;
    let mut stack = vec![Walk {
        cursors: base,
        frames: vec![target],
        hops: 0,
    }];
    let mut next: Vec<u32> = Vec::new();
    while let Some(mut walk) = stack.pop() {
        while let Some(seg) = next_segment(&mut walk.frames) {
            work.charge(1, 0, entry_path)?;
            match seg {
                "" | "." => continue,
                ".." => {
                    for cursor in &mut walk.cursors {
                        if !cursor.pop() {
                            return Err(escape());
                        }
                    }
                    continue;
                }
                _ => push_segment(&mut walk.cursors, ns, seg, work, entry_path)?,
            }
            let matched: usize = walk
                .cursors
                .iter()
                .zip(&ns.tries)
                .map(|(c, t)| c.links(t).len())
                .sum();
            if matched == 0 {
                continue;
            }
            work.charge(matched, 0, entry_path)?;
            next.clear();
            for (cursor, trie) in walk.cursors.iter().zip(&ns.tries) {
                next.extend_from_slice(cursor.links(trie));
            }
            next.sort_unstable();
            next.dedup();
            if walk.hops + 1 > MAX_SYMLINK_HOPS {
                bail!(
                    "hostile symlink `{}`: symlink chain exceeds {MAX_SYMLINK_HOPS} hops",
                    safe_text(entry_path)
                );
            }
            let exact_link = !walk.cursors[EXACT].links(&ns.tries[EXACT]).is_empty();
            let below = stack.len();
            for &id in &next {
                let next_target = ns.targets[id as usize];
                // Copying this walk, then scanning the new target.
                work.charge(
                    walk.size(),
                    walk.copy_bytes() + next_target.len(),
                    entry_path,
                )?;
                let mut cursors = walk.cursors.clone();
                for cursor in &mut cursors {
                    // Leave the link component itself.
                    cursor.pop();
                }
                let mut frames = Vec::with_capacity(walk.frames.len() + 1);
                frames.extend_from_slice(&walk.frames);
                frames.push(next_target);
                stack.push(Walk {
                    cursors,
                    frames,
                    hops: walk.hops + 1,
                });
            }
            if !exact_link {
                // Only an alias matched: the path may also be a directory.
                // Continue through it after the alias branches, so live
                // walks stay bounded by hops x branches.
                work.charge(next.len() + 1, 0, entry_path)?;
                stack.insert(below, walk);
            }
            work.peak_live = work.peak_live.max(stack.len());
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "chains_tests.rs"]
mod tests;
