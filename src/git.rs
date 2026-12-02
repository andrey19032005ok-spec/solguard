//! Incremental PR scans backed by the system `git` binary.
//!
//! The scanner always builds the full semantic model, then keeps only findings
//! that touch lines changed by a diff. This module only answers "which new
//! lines does this revision introduce?"; it never changes how files are parsed.

use std::collections::HashMap;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::detector::Finding;
use crate::workspace;

/// Changed line ranges for every file in a diff, keyed by a normalized path
/// relative to the git repository root.
#[derive(Debug, Clone)]
pub struct DiffMap {
    /// Git repository root used to relativize finding paths.
    pub root: PathBuf,
    /// Normalized relative path -> changed ranges (1-based, inclusive).
    pub modified_lines: HashMap<PathBuf, Vec<RangeInclusive<usize>>>,
}

impl DiffMap {
    /// Loads `git diff <rev>` from the repository that contains `scan_root`.
    ///
    /// A missing git binary, a non-repository directory or an unknown revision
    /// is a hard error: silently returning an empty map would hide every
    /// finding and turn a broken PR check into a false green.
    pub fn load(scan_root: &Path, rev: &str) -> Result<Self> {
        let rev = rev.trim();
        if rev.is_empty() {
            bail!("--git-diff requires a non-empty git revision");
        }

        let start = if scan_root.is_file() {
            scan_root.parent().unwrap_or(scan_root)
        } else {
            scan_root
        };

        let top = git_output(start, &["rev-parse", "--show-toplevel"]).with_context(|| {
            format!(
                "'{}' is not inside a git repository (required by --git-diff)",
                start.display()
            )
        })?;
        let root = PathBuf::from(top.trim());
        if root.as_os_str().is_empty() {
            bail!("git rev-parse returned an empty repository root");
        }

        let diff = git_output(
            &root,
            &["diff", "--unified=0", "--no-color", "--no-ext-diff", rev],
        )
        .with_context(|| format!("cannot diff against '{rev}'"))?;

        Ok(Self {
            root,
            modified_lines: parse_diff(&diff),
        })
    }

    /// Returns true when the finding's primary span or one of its related
    /// spans touches a changed line.
    ///
    /// Related spans currently belong to the same file as the finding; the
    /// semantic model only emits same-file flow locations.
    pub fn matches_finding(&self, finding: &Finding) -> bool {
        let Some(relative) = self.relative_path(&finding.file) else {
            return false;
        };
        let Some(ranges) = self.modified_lines.get(&relative) else {
            return false;
        };

        intersects(ranges, finding.line, finding.end_line)
            || finding
                .secondary_spans
                .iter()
                .any(|span| intersects(ranges, span.line, span.end_line))
    }

    fn relative_path(&self, file: &str) -> Option<PathBuf> {
        let path = Path::new(file);
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir().ok()?.join(path)
        };

        let relative = absolute
            .strip_prefix(&self.root)
            .ok()
            .map(Path::to_path_buf)
            .or_else(|| {
                let root = workspace::normalize_path(&self.root);
                let file = workspace::normalize_path(&absolute);
                file.strip_prefix(&root).ok().map(Path::to_path_buf)
            })
            .or_else(|| {
                let root = std::fs::canonicalize(&self.root).ok()?;
                let file = std::fs::canonicalize(&absolute).ok()?;
                file.strip_prefix(&root).ok().map(Path::to_path_buf)
            })?;

        Some(normalize_key(&relative))
    }
}

pub(crate) fn git_output(dir: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .with_context(|| "failed to run `git`; install git or drop --git-diff")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();
        if stderr.is_empty() {
            bail!("git {} failed with {}", args.join(" "), output.status);
        }
        bail!("git {} failed: {stderr}", args.join(" "));
    }

    String::from_utf8(output.stdout).context("git produced non-UTF-8 output")
}

fn parse_diff(diff: &str) -> HashMap<PathBuf, Vec<RangeInclusive<usize>>> {
    let mut modified = HashMap::new();
    let mut current: Option<PathBuf> = None;

    for line in diff.lines() {
        if let Some(raw) = line.strip_prefix("+++ ") {
            current = parse_new_path(raw);
            continue;
        }

        if line.starts_with("@@ ") {
            let (Some(path), Some(range)) = (current.as_ref(), parse_hunk_range(line)) else {
                continue;
            };
            modified
                .entry(path.clone())
                .or_insert_with(Vec::new)
                .push(range);
        }
    }

    modified
}

fn parse_new_path(raw: &str) -> Option<PathBuf> {
    let raw = raw.trim_end_matches('\r');
    if raw == "/dev/null" {
        return None;
    }

    let unquoted = unquote_git_path(raw)?;
    let relative = unquoted.strip_prefix("b/")?;
    Some(normalize_key(Path::new(relative)))
}

fn unquote_git_path(raw: &str) -> Option<String> {
    if !raw.starts_with('"') {
        return Some(raw.to_owned());
    }
    if !raw.ends_with('"') || raw.len() < 2 {
        return None;
    }

    let mut result = String::new();
    let mut chars = raw[1..raw.len() - 1].chars();
    while let Some(character) = chars.next() {
        if character != '\\' {
            result.push(character);
            continue;
        }
        match chars.next()? {
            'a' => result.push('\x07'),
            'b' => result.push('\x08'),
            'f' => result.push('\x0c'),
            'n' => result.push('\n'),
            'r' => result.push('\r'),
            't' => result.push('\t'),
            'v' => result.push('\x0b'),
            '"' => result.push('"'),
            '\\' => result.push('\\'),
            other => result.push(other),
        }
    }
    Some(result)
}

/// Parses `@@ -old[,count] +new[,count] @@` and returns the new-file range.
/// An omitted count means exactly one line; a zero count means a pure deletion
/// and contributes no range.
fn parse_hunk_range(line: &str) -> Option<RangeInclusive<usize>> {
    let rest = line.strip_prefix("@@ ")?;
    let new_spec = rest
        .split_whitespace()
        .find(|part| part.starts_with('+'))?
        .strip_prefix('+')?;

    let (start, count) = match new_spec.split_once(',') {
        Some((start, count)) => (start.parse::<usize>().ok()?, count.parse::<usize>().ok()?),
        None => (new_spec.parse::<usize>().ok()?, 1),
    };

    if count == 0 {
        return None;
    }
    Some(start..=(start + count - 1))
}

fn intersects(ranges: &[RangeInclusive<usize>], start: usize, end: usize) -> bool {
    let (start, end) = if start <= end {
        (start, end)
    } else {
        (end, start)
    };
    ranges
        .iter()
        .any(|range| *range.start() <= end && start <= *range.end())
}

fn normalize_key(path: &Path) -> PathBuf {
    let text = path.to_string_lossy().replace('\\', "/");
    #[cfg(windows)]
    let text = text.to_ascii_lowercase();
    PathBuf::from(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_zero_context_hunks() {
        let diff = "\
diff --git a/src/Vault.sol b/src/Vault.sol
--- a/src/Vault.sol
+++ b/src/Vault.sol
@@ -10,2 +10,3 @@
-old
+new
+newer
@@ -40 +41 @@
-old
+new
";
        let map = parse_diff(diff);
        let ranges = map
            .get(&normalize_key(Path::new("src/Vault.sol")))
            .expect("Vault.sol ranges");
        assert_eq!(ranges, &vec![10..=12, 41..=41]);
    }

    #[test]
    fn skips_pure_deletions_and_dev_null() {
        let diff = "\
diff --git a/src/Old.sol b/src/Old.sol
--- a/src/Old.sol
+++ /dev/null
@@ -1,3 +0,0 @@
-gone
-gone
-gone
diff --git a/src/Kept.sol b/src/Kept.sol
--- a/src/Kept.sol
+++ b/src/Kept.sol
@@ -1,4 +1,0 @@
-gone
";
        let map = parse_diff(diff);
        assert!(!map.contains_key(&normalize_key(Path::new("src/Old.sol"))));
        assert!(!map.contains_key(&normalize_key(Path::new("src/Kept.sol"))));
    }

    #[test]
    fn parses_quoted_paths_and_single_line_counts() {
        let diff = "\
diff --git \"a/src/My Vault.sol\" \"b/src/My Vault.sol\"
--- \"a/src/My Vault.sol\"
+++ \"b/src/My Vault.sol\"
@@ -5 +5 @@
-old
+new
";
        let map = parse_diff(diff);
        let ranges = map
            .get(&normalize_key(Path::new("src/My Vault.sol")))
            .expect("quoted path");
        assert_eq!(ranges.len(), 1);
        assert_eq!(ranges[0], 5..=5);
    }
}
