//! `.wsspignore` parser and matcher for non-git `wssp sandbox push` transfers.
//!
//! Follows the core gitignore semantics:
//! - Blank lines and `#` comments are ignored (escape leading `#` or `!` with `\`).
//! - Trailing unescaped spaces are trimmed.
//! - Leading `!` negates an earlier ignore rule.
//! - Trailing `/` matches directories only.
//! - Leading `/` or an internal `/` anchors the pattern to the directory that
//!   holds the `.wsspignore` file; a pattern without `/` matches the basename
//!   at any depth beneath that directory.
//! - `*` matches any characters except `/`; `?` matches one character except
//!   `/`; `**` matches zero or more path segments; `[...]` matches character
//!   classes (`[!...]` / `[^...]` negates).

use std::path::Path;

pub const IGNORE_FILE: &str = ".wsspignore";

#[derive(Debug, Clone)]
struct Rule {
    pattern: String,
    negated: bool,
    dir_only: bool,
    anchored: bool,
}

/// Rules parsed from one `.wsspignore` file, scoped to its directory prefix
/// (empty string for the push root, else `"sub/dir"` with forward slashes).
#[derive(Debug, Clone)]
pub struct IgnoreFile {
    prefix: String,
    rules: Vec<Rule>,
}

/// Stack of `.wsspignore` files discovered from root down to the current
/// directory during a walk.
#[derive(Debug, Clone, Default)]
pub struct IgnoreStack {
    files: Vec<IgnoreFile>,
}

impl IgnoreStack {
    pub fn new() -> Self {
        Self::default()
    }

    /// Push a parsed `.wsspignore` scoped to `prefix` (relative forward-slash
    /// directory path from push root; `""` for root).
    pub fn push_str(&mut self, prefix: &str, contents: &str) {
        let rules = parse_rules(contents);
        if !rules.is_empty() {
            self.files.push(IgnoreFile {
                prefix: prefix.trim_matches('/').to_owned(),
                rules,
            });
        }
    }

    /// Load `<dir>/.wsspignore` if it exists as a regular file and push it.
    /// Returns `true` if a file was pushed (caller should `pop` when leaving `dir`).
    pub fn push_dir(&mut self, dir: &Path, prefix: &str) -> std::io::Result<bool> {
        let path = dir.join(IGNORE_FILE);
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err),
        };
        if !meta.is_file() {
            return Ok(false);
        }
        let contents = std::fs::read_to_string(&path)?;
        let before = self.files.len();
        self.push_str(prefix, &contents);
        Ok(self.files.len() > before)
    }

    pub fn pop(&mut self) {
        self.files.pop();
    }

    /// Whether `rel_path` (forward-slash path relative to push root, no leading
    /// `/`) is ignored. Last matching rule across the stack wins.
    pub fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        let rel_path = rel_path.trim_matches('/');
        if rel_path.is_empty() {
            return false;
        }
        let mut ignored = false;
        for file in &self.files {
            let scoped = if file.prefix.is_empty() {
                rel_path
            } else if let Some(rest) = rel_path
                .strip_prefix(&file.prefix)
                .and_then(|s| s.strip_prefix('/'))
            {
                rest
            } else {
                continue;
            };
            for rule in &file.rules {
                if rule.matches(scoped, is_dir) {
                    ignored = !rule.negated;
                }
            }
        }
        ignored
    }
}

impl Rule {
    fn matches(&self, scoped_path: &str, is_dir: bool) -> bool {
        if self.dir_only && !is_dir {
            return false;
        }
        if self.anchored {
            // A trailing `/**` matches descendants inside the directory, not
            // the directory itself, so traversal can still enter and evaluate
            // child negation rules such as `!build/keep.txt`.
            if let Some(prefix) = self.pattern.strip_suffix("/**") {
                return matches_descendant(prefix, scoped_path);
            }
            glob_match(&self.pattern, scoped_path)
        } else {
            let basename = scoped_path.rsplit('/').next().unwrap_or(scoped_path);
            glob_match(&self.pattern, basename)
        }
    }
}

fn matches_descendant(prefix: &str, path: &str) -> bool {
    if prefix.is_empty() {
        return !path.is_empty();
    }
    let mut start = 0;
    while let Some(rel) = path[start..].find('/') {
        let split = start + rel;
        let head = &path[..split];
        let tail = &path[split + 1..];
        if !tail.is_empty() && glob_match(prefix, head) {
            return true;
        }
        start = split + 1;
    }
    false
}

fn parse_rules(contents: &str) -> Vec<Rule> {
    let mut rules = Vec::new();
    for raw_line in contents.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line = trim_trailing_unescaped_spaces(line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (negated, rest) = if let Some(after) = line.strip_prefix('!') {
            (true, after)
        } else {
            (false, line)
        };
        if rest.is_empty() {
            continue;
        }
        let rest = if rest.starts_with("\\#") || rest.starts_with("\\!") {
            &rest[1..]
        } else {
            rest
        };
        let (dir_only, rest) = if let Some(stripped) = rest.strip_suffix('/') {
            (true, stripped)
        } else {
            (false, rest)
        };
        if rest.is_empty() {
            continue;
        }
        let (leading_slash, rest) = if let Some(stripped) = rest.strip_prefix('/') {
            (true, stripped)
        } else {
            (false, rest)
        };
        if rest.is_empty() {
            continue;
        }
        let anchored = leading_slash || rest.contains('/');
        rules.push(Rule {
            pattern: rest.to_owned(),
            negated,
            dir_only,
            anchored,
        });
    }
    rules
}

fn trim_trailing_unescaped_spaces(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b' ' {
        let mut backslashes = 0;
        let mut i = end - 1;
        while i > 0 && bytes[i - 1] == b'\\' {
            backslashes += 1;
            i -= 1;
        }
        if backslashes % 2 == 1 {
            break;
        }
        end -= 1;
    }
    &s[..end]
}

/// Segment-aware glob match supporting `*`, `?`, `**`, `[...]`, and `\x`.
/// Runs in O(|pattern| * |text|) time with no backtracking blow-up.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p_segs: Vec<&str> = pattern.split('/').collect();
    let t_segs: Vec<&str> = text.split('/').collect();
    let pat_len = p_segs.len();
    let text_len = t_segs.len();
    let mut dp = vec![vec![false; text_len + 1]; pat_len + 1];
    dp[0][0] = true;
    for i in 1..=pat_len {
        if p_segs[i - 1] == "**" {
            dp[i][0] = dp[i - 1][0];
            for j in 1..=text_len {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            }
        } else {
            for j in 1..=text_len {
                if dp[i - 1][j - 1] && seg_match(p_segs[i - 1], t_segs[j - 1]) {
                    dp[i][j] = true;
                }
            }
        }
    }
    dp[pat_len][text_len]
}

/// Match one path segment (no `/`) against a glob segment.
fn seg_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    // Parse pattern into tokens so character classes and escapes are atomic.
    #[derive(Clone)]
    enum Tok {
        Star,
        Any,
        Lit(char),
        Class {
            negated: bool,
            ranges: Vec<(char, char)>,
        },
    }
    let mut toks = Vec::with_capacity(p.len());
    let mut i = 0;
    while i < p.len() {
        match p[i] {
            '*' => {
                if !matches!(toks.last(), Some(Tok::Star)) {
                    toks.push(Tok::Star);
                }
                i += 1;
            }
            '?' => {
                toks.push(Tok::Any);
                i += 1;
            }
            '\\' => {
                if i + 1 < p.len() {
                    toks.push(Tok::Lit(p[i + 1]));
                    i += 2;
                } else {
                    toks.push(Tok::Lit('\\'));
                    i += 1;
                }
            }
            '[' => {
                if let Some((tok, next_i)) = parse_class(&p, i) {
                    toks.push(tok);
                    i = next_i;
                } else {
                    toks.push(Tok::Lit('['));
                    i += 1;
                }
            }
            c => {
                toks.push(Tok::Lit(c));
                i += 1;
            }
        }
    }

    fn parse_class(p: &[char], start: usize) -> Option<(Tok, usize)> {
        let mut idx = start + 1;
        if idx >= p.len() {
            return None;
        }
        let negated = matches!(p[idx], '!' | '^');
        if negated {
            idx += 1;
        }
        let mut ranges = Vec::new();
        let first = idx;
        while idx < p.len() {
            if p[idx] == ']' && idx > first {
                return Some((Tok::Class { negated, ranges }, idx + 1));
            }
            let c = if p[idx] == '\\' && idx + 1 < p.len() {
                idx += 1;
                p[idx]
            } else {
                p[idx]
            };
            if idx + 2 < p.len() && p[idx + 1] == '-' && p[idx + 2] != ']' {
                let hi = if p[idx + 2] == '\\' && idx + 3 < p.len() {
                    idx += 3;
                    p[idx]
                } else {
                    idx += 2;
                    p[idx]
                };
                ranges.push((c, hi));
            } else {
                ranges.push((c, c));
            }
            idx += 1;
        }
        None
    }

    let text_len = t.len();
    let mut prev = vec![false; text_len + 1];
    let mut curr = vec![false; text_len + 1];
    prev[0] = true;
    for tok in &toks {
        curr.fill(false);
        match tok {
            Tok::Star => {
                curr[0] = prev[0];
                for j in 1..=text_len {
                    curr[j] = prev[j] || curr[j - 1];
                }
            }
            Tok::Any => {
                curr[1..=text_len].copy_from_slice(&prev[..text_len]);
            }
            Tok::Lit(c) => {
                for j in 1..=text_len {
                    curr[j] = prev[j - 1] && t[j - 1] == *c;
                }
            }
            Tok::Class { negated, ranges } => {
                for j in 1..=text_len {
                    let ch = t[j - 1];
                    let hit = ranges.iter().any(|&(lo, hi)| ch >= lo && ch <= hi);
                    curr[j] = prev[j - 1] && (hit != *negated);
                }
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[text_len]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_ignore_rules_and_negation() {
        let mut stack = IgnoreStack::new();
        stack.push_str(
            "",
            "\
# comment
*.log
!important.log
build/
/root-only.txt
docs/**/*.tmp
\\#literal
",
        );

        assert!(stack.is_ignored("app.log", false));
        assert!(stack.is_ignored("nested/app.log", false));
        assert!(!stack.is_ignored("important.log", false));
        assert!(!stack.is_ignored("nested/important.log", false));

        assert!(stack.is_ignored("build", true));
        assert!(stack.is_ignored("sub/build", true));
        assert!(!stack.is_ignored("build", false));

        assert!(stack.is_ignored("root-only.txt", false));
        assert!(!stack.is_ignored("sub/root-only.txt", false));

        assert!(stack.is_ignored("docs/a.tmp", false));
        assert!(stack.is_ignored("docs/a/b/c.tmp", false));
        assert!(!stack.is_ignored("other/a.tmp", false));

        assert!(stack.is_ignored("#literal", false));
        assert!(!stack.is_ignored("src/main.rs", false));
    }

    #[test]
    fn nested_wsspignore_overrides_parent_in_scope() {
        let mut stack = IgnoreStack::new();
        stack.push_str("", "*.bin\n");
        stack.push_str("assets", "!keep.bin\nlocal.tmp\n");

        assert!(stack.is_ignored("a.bin", false));
        assert!(stack.is_ignored("assets/drop.bin", false));
        assert!(!stack.is_ignored("assets/keep.bin", false));
        assert!(stack.is_ignored("assets/local.tmp", false));
        assert!(!stack.is_ignored("local.tmp", false));
    }

    #[test]
    fn glob_character_classes_and_escapes() {
        assert!(glob_match("file[0-9].txt", "file4.txt"));
        assert!(!glob_match("file[0-9].txt", "filea.txt"));
        assert!(glob_match("file[!0-9].txt", "filea.txt"));
        assert!(glob_match("a/**/b", "a/b"));
        assert!(glob_match("a/**/b", "a/x/y/b"));
        assert!(glob_match("**/target", "target"));
        assert!(glob_match("**/target", "a/b/target"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "abbc"));
    }

    #[test]
    fn trailing_double_star_matches_descendants_not_parent_dir() {
        let mut stack = IgnoreStack::new();
        stack.push_str("", "build/**\n!build/keep.txt\n");
        // Directory itself is NOT ignored so traversal enters it for `!build/keep.txt`.
        assert!(!stack.is_ignored("build", true));
        assert!(stack.is_ignored("build/drop.txt", false));
        assert!(stack.is_ignored("build/sub/drop.txt", false));
        assert!(!stack.is_ignored("build/keep.txt", false));
    }
}
