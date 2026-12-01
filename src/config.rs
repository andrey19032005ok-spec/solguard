//! `solguard.toml` configuration and stable baseline fingerprints.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::ai::AiProvider;
use crate::detector::{Confidence, Finding, Severity};
use crate::workspace;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Ci,
    Default,
    Audit,
}

impl Profile {
    pub fn preset(self) -> (Severity, Confidence) {
        match self {
            Self::Ci => (Severity::High, Confidence::High),
            Self::Default => (Severity::Medium, Confidence::Medium),
            Self::Audit => (Severity::Low, Confidence::Low),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct AiConfig {
    /// `deepseek`, `gemini`, `ollama`, or `custom`.
    pub provider: Option<AiProvider>,
    /// Provider model override. When absent the provider default is used.
    pub model: Option<String>,
    /// Provider-specific OpenAI-compatible base URL.
    pub base_url: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct SolguardConfig {
    /// `ci`, `default`, or `audit`.
    pub profile: Option<Profile>,
    /// `low`, `medium`, `high`, or `critical`.
    pub min_severity: Option<String>,
    /// `low`, `medium`, or `high`.
    pub min_confidence: Option<String>,
    pub disabled_rules: Vec<String>,
    pub exclude_paths: Vec<String>,
    pub remappings: Vec<String>,
    pub ai: AiConfig,
}

impl SolguardConfig {
    pub fn load(root: &Path) -> Result<Self> {
        let path = root.join("solguard.toml");
        if !path.is_file() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(&path)
            .with_context(|| format!("cannot read '{}'", path.display()))?;
        toml::from_str::<SolguardConfig>(&text)
            .with_context(|| format!("invalid config '{}'", path.display()))
    }

    pub fn min_severity(&self) -> Result<Option<Severity>> {
        let Some(value) = &self.min_severity else {
            return Ok(None);
        };
        Ok(Some(match value.to_ascii_lowercase().as_str() {
            "low" => Severity::Low,
            "medium" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            other => bail!(
                "invalid min_severity '{other}' in solguard.toml (expected low/medium/high/critical)"
            ),
        }))
    }

    pub fn disabled_rules(&self) -> BTreeSet<String> {
        self.disabled_rules
            .iter()
            .map(|rule| rule.to_ascii_uppercase())
            .collect()
    }

    pub fn min_confidence(&self) -> Result<Option<Confidence>> {
        let Some(value) = &self.min_confidence else {
            return Ok(None);
        };
        Ok(Some(match value.to_ascii_lowercase().as_str() {
            "low" => Confidence::Low,
            "medium" => Confidence::Medium,
            "high" => Confidence::High,
            other => bail!(
                "invalid min_confidence '{other}' in solguard.toml (expected low/medium/high)"
            ),
        }))
    }
}

/// Finds the project root used for `solguard.toml` discovery.
pub fn root_for(input: &Path) -> PathBuf {
    workspace::project_root(input)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Baseline {
    pub version: u32,
    pub fingerprints: BTreeSet<String>,
}

impl Baseline {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("cannot read baseline '{}'", path.display()))?;
        let baseline: Baseline = serde_json::from_str(&text)
            .with_context(|| format!("invalid baseline JSON '{}'", path.display()))?;
        Ok(baseline)
    }

    pub fn write<'a>(
        path: &Path,
        findings: impl IntoIterator<Item = &'a Finding>,
    ) -> Result<usize> {
        let fingerprints = findings
            .into_iter()
            .filter_map(|finding| finding.fingerprint.clone())
            .collect::<BTreeSet<_>>();
        let baseline = Baseline {
            version: 1,
            fingerprints,
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("cannot create '{}'", parent.display()))?;
        }
        fs::write(path, serde_json::to_string_pretty(&baseline)?)
            .with_context(|| format!("cannot write baseline '{}'", path.display()))?;
        Ok(baseline.fingerprints.len())
    }
}

/// Fingerprint deliberately excludes line numbers/byte offsets. Blank lines or
/// code moved above the finding do not change it.
pub fn fingerprint(finding: &Finding, root: &Path) -> String {
    let relative = Path::new(&finding.file)
        .strip_prefix(root)
        .map(|path| path.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| {
            Path::new(&finding.file)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| finding.file.clone())
        });
    format!(
        "v1|{}|{}|{}|{}|{}",
        finding.rule_id,
        relative,
        finding.contract.as_deref().unwrap_or(""),
        finding.function.as_deref().unwrap_or(""),
        finding.snippet.as_deref().unwrap_or("")
    )
}

pub fn normalize_snippet(line: &str) -> String {
    let line = line.split("//").next().unwrap_or(line);
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{fingerprint, Baseline};
    use crate::detector::{Finding, Severity};
    use solang_parser::pt::Loc;

    #[test]
    fn fingerprint_ignores_offsets_and_line_numbers() {
        let mut finding = Finding::new(
            "SOL-104",
            "test",
            Severity::High,
            "desc",
            "rec",
            Loc::File(0, 10, 20),
            "contract C { function f() external {} }",
        );
        finding.file = "src/Vault.sol".to_owned();
        finding.contract = Some("Vault".to_owned());
        finding.function = Some("f".to_owned());
        finding.snippet = Some("target.call(data);".to_owned());
        let first = fingerprint(&finding, Path::new("."));

        finding.byte_offset = 500;
        finding.line = 99;
        let second = fingerprint(&finding, Path::new("."));
        assert_eq!(first, second);
    }

    #[test]
    fn baseline_round_trip_is_json() {
        let baseline = Baseline {
            version: 1,
            fingerprints: ["a".to_owned(), "b".to_owned()].into_iter().collect(),
        };
        let encoded = serde_json::to_string(&baseline).expect("serialize");
        let decoded: Baseline = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(baseline.fingerprints, decoded.fingerprints);
    }
}
