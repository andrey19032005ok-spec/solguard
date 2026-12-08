//! Strict scope-file handling for contest and bug-bounty audits.
//!
//! A scope file contains one relative `.sol` path per line. Blank lines and
//! `#` / `//` comments are ignored. Every entry must exist inside the project
//! root; missing and out-of-root paths are hard errors.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};

#[derive(Debug, Clone)]
pub struct Scope {
    files: BTreeSet<PathBuf>,
}

impl Scope {
    pub fn from_file(scope_file: &Path, project_root: &Path) -> Result<Self> {
        let root = project_root
            .canonicalize()
            .with_context(|| format!("cannot resolve project root '{}'", project_root.display()))?;
        let text = fs::read_to_string(scope_file)
            .with_context(|| format!("cannot read scope file '{}'", scope_file.display()))?;
        let mut files = BTreeSet::new();
        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim_start_matches('\u{feff}').trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            let path = Path::new(line);
            if path.is_absolute()
                || path.components().any(|component| {
                    matches!(
                        component,
                        Component::ParentDir | Component::RootDir | Component::Prefix(_)
                    )
                })
            {
                bail!(
                    "scope file {}:{} must be a relative path inside the project: {}",
                    scope_file.display(),
                    index + 1,
                    line
                );
            }
            if path.extension().and_then(|ext| ext.to_str()) != Some("sol") {
                bail!(
                    "scope file {}:{} is not a .sol file: {}",
                    scope_file.display(),
                    index + 1,
                    line
                );
            }
            let full = root.join(path);
            if !full.is_file() {
                bail!(
                    "scope file {}:{} does not exist: {}",
                    scope_file.display(),
                    index + 1,
                    line
                );
            }
            let canonical = full
                .canonicalize()
                .with_context(|| format!("cannot resolve scoped file '{}'", full.display()))?;
            if !canonical.starts_with(&root) {
                bail!(
                    "scope file {}:{} escapes the project root: {}",
                    scope_file.display(),
                    index + 1,
                    line
                );
            }
            files.insert(canonical);
        }
        if files.is_empty() {
            bail!(
                "scope file '{}' contains no .sol paths",
                scope_file.display()
            );
        }
        Ok(Self { files })
    }

    pub fn contains(&self, path: &Path) -> bool {
        let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        self.files.contains(&canonical)
    }
}

#[cfg(test)]
mod tests {
    use super::Scope;
    use std::fs;
    use std::path::PathBuf;

    fn project(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("solguard-scope-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).expect("src");
        fs::write(
            dir.join("src/A.sol"),
            "pragma solidity ^0.8.20; contract A {}",
        )
        .expect("A");
        fs::write(
            dir.join("src/B.sol"),
            "pragma solidity ^0.8.20; contract B {}",
        )
        .expect("B");
        dir
    }

    #[test]
    fn parses_comments_blank_lines_and_relative_paths() {
        let root = project("parse");
        let scope_file = root.join("scope.txt");
        fs::write(
            &scope_file,
            "# in scope\n\nsrc/A.sol\n// libs are parsed but not reported\n",
        )
        .expect("scope");
        let scope = Scope::from_file(&scope_file, &root).expect("scope");
        assert!(scope.contains(&root.join("src/A.sol")));
        assert!(!scope.contains(&root.join("src/B.sol")));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn rejects_missing_and_out_of_root_paths() {
        let root = project("reject");
        let missing = root.join("missing.txt");
        fs::write(&missing, "src/Missing.sol\n").expect("scope");
        assert!(Scope::from_file(&missing, &root).is_err());
        let escape = root.join("escape.txt");
        fs::write(&escape, "../Outside.sol\n").expect("scope");
        assert!(Scope::from_file(&escape, &root).is_err());
        let _ = fs::remove_dir_all(root);
    }
}
