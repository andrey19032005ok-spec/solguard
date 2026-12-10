//! Shared scan pipeline used by the CLI, on-chain scanner, LSP and HTTP server.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context, Result};
use rayon::prelude::*;

use crate::ai::{self, AiOptions};
use crate::config::{self, AiConfig, Baseline, Profile, SolguardConfig};
use crate::detector::{Confidence, Detector, Finding, Severity, Summary};
use crate::detectors;
use crate::git::DiffMap;
use crate::poc_runner::{self, PocVerifyOptions};
use crate::reporter::ScannedFile;
use crate::sema::AnalysisContext;
use crate::source;
use crate::workspace::Workspace;

#[derive(Debug, Clone)]
pub struct ScanConfig {
    /// CLI override; when `None`, `solguard.toml` (or profile) is used.
    pub min_severity: Option<Severity>,
    /// CLI override; when `None`, `solguard.toml` (or profile) is used.
    pub min_confidence: Option<Confidence>,
    /// CLI override; when `None`, `solguard.toml` (or `default`) is used.
    pub profile: Option<Profile>,
    pub include_libs: bool,
    pub include_tests: bool,
    pub ai: AiOptions,
    pub baseline: Option<PathBuf>,
    pub save_baseline: Option<PathBuf>,
    /// Only report findings that touch lines changed since this git revision.
    pub git_diff: Option<String>,
    /// Strict contest scope; dependencies remain parsed but are not reported.
    pub scope: Option<crate::scope::Scope>,
    /// Run `forge test` against generated/cached PoCs.
    pub verify_poc: bool,
    /// Drop findings whose PoC is not verified.
    pub only_verified_poc: bool,
    /// Optional RPC URL for fork-mode PoC verification.
    pub fork_url: Option<String>,
}

pub struct ScanOutput {
    pub scanned: Vec<ScannedFile>,
    pub summary: Summary,
    pub elapsed_ms: f64,
    pub root: PathBuf,
    pub detectors: Vec<Box<dyn Detector>>,
    pub profile: Profile,
}

pub fn scan_workspace(path: &Path, config: &ScanConfig) -> Result<ScanOutput> {
    let started = Instant::now();
    let root = config::root_for(path);
    let file_config = SolguardConfig::load(&root)?;
    let mut config = config.clone();
    merge_ai_config(&mut config.ai, &file_config.ai);
    let profile = config
        .profile
        .or(file_config.profile)
        .unwrap_or(Profile::Default);
    let (profile_severity, profile_confidence) = profile.preset();
    let config_min = file_config.min_severity()?;
    let config_confidence = file_config.min_confidence()?;
    let min_severity = config
        .min_severity
        .or(config_min)
        .unwrap_or(profile_severity);
    let min_confidence = config
        .min_confidence
        .or(config_confidence)
        .unwrap_or(profile_confidence);
    let disabled = file_config.disabled_rules();
    let workspace = Workspace::discover_with_scope(
        path,
        config.include_libs,
        config.include_tests,
        &file_config.remappings,
        &file_config.exclude_paths,
        config.scope.as_ref(),
    )?;
    let detectors = detectors::default_detectors();
    let git_diff = config
        .git_diff
        .as_deref()
        .map(|rev| DiffMap::load(&workspace.root, rev))
        .transpose()?;

    let mut scanned = workspace
        .report_files
        .par_iter()
        .map(|path| scan_workspace_file(&workspace, path, &detectors, min_severity, min_confidence))
        .collect::<Result<Vec<_>>>()?;

    finalize(
        &mut scanned,
        &FinalizeOptions {
            config: &config,
            min_severity,
            min_confidence,
            disabled: &disabled,
            root: &workspace.root,
            started,
            profile,
            git_diff: git_diff.as_ref(),
        },
        detectors,
    )
}

pub fn scan_source(name: &str, source_text: &str, config: &ScanConfig) -> Result<ScanOutput> {
    let started = Instant::now();
    let path = source_path(name)?;
    let context = context_from_source(&path, source_text)?;
    let detectors = detectors::default_detectors();
    let profile = config.profile.unwrap_or(Profile::Default);
    let (profile_severity, profile_confidence) = profile.preset();
    let min_severity = config.min_severity.unwrap_or(profile_severity);
    let min_confidence = config.min_confidence.unwrap_or(profile_confidence);
    let findings = run_detectors(&context, &detectors, min_severity, min_confidence);

    let mut scanned = vec![ScannedFile {
        path: context.path.clone(),
        source: context.source.clone(),
        findings,
        context,
    }];
    let root = path.parent().unwrap_or(Path::new(".")).to_path_buf();

    finalize(
        &mut scanned,
        &FinalizeOptions {
            config,
            min_severity,
            min_confidence,
            disabled: &BTreeSet::new(),
            root: &root,
            started,
            profile,
            git_diff: None,
        },
        detectors,
    )
}

struct FinalizeOptions<'a> {
    config: &'a ScanConfig,
    min_severity: Severity,
    min_confidence: Confidence,
    disabled: &'a BTreeSet<String>,
    root: &'a Path,
    started: Instant,
    profile: Profile,
    git_diff: Option<&'a DiffMap>,
}

fn merge_ai_config(ai: &mut AiOptions, file: &AiConfig) {
    if ai.provider.is_none() {
        ai.provider = file.provider;
    }
    if ai.model.trim().is_empty() {
        if let Some(model) = &file.model {
            ai.model = model.clone();
        }
    }
    if ai.base_url.is_none() {
        ai.base_url = file.base_url.clone();
    }
}

fn finalize(
    scanned: &mut Vec<ScannedFile>,
    options: &FinalizeOptions<'_>,
    detectors: Vec<Box<dyn Detector>>,
) -> Result<ScanOutput> {
    enrich_findings(scanned, options.root);
    let mut ai_options = options.config.ai.clone();
    ai_options.model = ai::resolved_model(ai_options.provider, &ai_options.model);
    if ai_options.cache_root.is_none() {
        ai_options.cache_root = Some(options.root.to_path_buf());
    }
    ai::run(scanned, &ai_options)?;

    if options.config.verify_poc || options.config.only_verified_poc {
        let poc_options = PocVerifyOptions {
            root: options.root.to_path_buf(),
            model: ai_options.model.clone(),
            provider: ai_options.provider,
            base_url: ai_options.base_url.clone(),
            fork_url: options.config.fork_url.clone(),
            cache_root: Some(options.root.to_path_buf()),
            ..PocVerifyOptions::default()
        };
        poc_runner::verify_findings(scanned, &poc_options)?;
    }

    apply_final_filters(
        scanned,
        options.min_severity,
        options.min_confidence,
        options.disabled,
    );

    if options.config.only_verified_poc {
        for file in scanned.iter_mut() {
            file.findings
                .retain(|finding| finding.poc_verified == Some(true));
        }
    }

    if let Some(diff) = options.git_diff {
        for file in scanned.iter_mut() {
            file.findings
                .retain(|finding| diff.matches_finding(finding));
        }
    }

    if let Some(scope) = &options.config.scope {
        scanned.retain(|file| scope.contains(&file.path));
    }

    let old_baseline = options
        .config
        .baseline
        .as_deref()
        .map(Baseline::load)
        .transpose()?;

    if let Some(path) = &options.config.save_baseline {
        let saved = Baseline::write(path, scanned.iter().flat_map(|file| file.findings.iter()))?;
        eprintln!(
            "baseline saved: {} ({} fingerprint(s))",
            path.display(),
            saved
        );
    }

    if let Some(baseline) = old_baseline {
        for file in scanned.iter_mut() {
            file.findings.retain(|finding| {
                finding.fingerprint.as_ref().map_or(true, |fingerprint| {
                    !baseline.fingerprints.contains(fingerprint)
                })
            });
        }
    }

    let summary = Summary::tally(scanned.iter().flat_map(|file| file.findings.iter()));
    Ok(ScanOutput {
        summary,
        elapsed_ms: options.started.elapsed().as_secs_f64() * 1000.0,
        root: options.root.to_path_buf(),
        detectors,
        scanned: std::mem::take(scanned),
        profile: options.profile,
    })
}

/// Builds a semantic context for a single pasted source file.
pub fn context_from_source(path: &Path, source_text: &str) -> Result<AnalysisContext> {
    let text = source_text
        .strip_prefix('\u{feff}')
        .unwrap_or(source_text)
        .to_owned();
    let parse_text = source::prepare_for_parser(&text);
    let (source_unit, comments) = solang_parser::parse(&parse_text, 0).map_err(|diagnostics| {
        anyhow::anyhow!(
            "failed to parse '{}':\n{}",
            path.display(),
            source::format_diagnostics(path, &text, &diagnostics)
        )
    })?;
    Ok(AnalysisContext::new(
        path.to_path_buf(),
        text,
        source_unit,
        comments,
    ))
}

fn scan_workspace_file(
    workspace: &Workspace,
    path: &Path,
    detectors: &[Box<dyn Detector>],
    min_severity: Severity,
    min_confidence: Confidence,
) -> Result<ScannedFile> {
    let context = workspace.context_for(path)?;
    let findings = run_detectors(&context, detectors, min_severity, min_confidence);
    Ok(ScannedFile {
        path: context.path.clone(),
        source: context.source.clone(),
        findings,
        context,
    })
}

fn run_detectors(
    context: &AnalysisContext,
    detectors: &[Box<dyn Detector>],
    min_severity: Severity,
    min_confidence: Confidence,
) -> Vec<Finding> {
    let mut findings = detectors
        .iter()
        .flat_map(|detector| detector.check(context))
        .filter(|finding| finding.severity >= min_severity)
        .filter(|finding| finding.confidence >= min_confidence)
        .filter(|finding| !context.is_suppressed(finding))
        .collect::<Vec<_>>();

    sort_findings(&mut findings);
    findings
}

/// Runs the detector set against an already-built semantic context.
///
/// Used by the LSP workspace mode, which builds context from cached imports and
/// an in-memory overlay instead of the CLI scan pipeline.
pub(crate) fn detect_context(
    context: &AnalysisContext,
    min_severity: Severity,
    min_confidence: Confidence,
    disabled: &BTreeSet<String>,
) -> Vec<Finding> {
    let detectors = detectors::default_detectors();
    let mut findings = run_detectors(context, &detectors, min_severity, min_confidence);
    findings.retain(|finding| !disabled.contains(&finding.rule_id.to_ascii_uppercase()));
    findings
}

fn apply_final_filters(
    scanned: &mut [ScannedFile],
    min_severity: Severity,
    min_confidence: Confidence,
    disabled: &BTreeSet<String>,
) {
    for file in scanned {
        let (context, findings) = (&file.context, &mut file.findings);
        findings.retain(|finding| {
            finding.severity >= min_severity
                && finding.confidence >= min_confidence
                && !disabled.contains(&finding.rule_id.to_ascii_uppercase())
                && !context.is_suppressed(finding)
        });
        sort_findings(findings);
    }
}

fn enrich_findings(scanned: &mut [ScannedFile], root: &Path) {
    for file in scanned {
        let functions = file
            .context
            .functions
            .iter()
            .enumerate()
            .filter(|(_, function)| !function.inherited)
            .filter_map(|(index, function)| {
                let (start, end) = source::loc_span(function.loc)?;
                Some((index, start, end))
            })
            .collect::<Vec<_>>();

        for finding in &mut file.findings {
            if let Some((index, _, _)) = functions
                .iter()
                .filter(|(_, start, end)| {
                    *start <= finding.byte_offset && finding.byte_offset <= *end
                })
                .min_by_key(|(_, start, end)| end.saturating_sub(*start))
            {
                let function = &file.context.functions[*index];
                finding.contract = function.contract_name.clone().or_else(|| {
                    file.context
                        .contracts
                        .first()
                        .map(|contract| contract.name.clone())
                });
                finding.function = Some(function.name.clone());
            }
            finding.snippet = file
                .source
                .lines()
                .nth(finding.line.saturating_sub(1))
                .map(config::normalize_snippet)
                .filter(|snippet| !snippet.is_empty());
            finding.fingerprint = Some(config::fingerprint(finding, root));
        }
    }
}

fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|left, right| {
        left.byte_offset
            .cmp(&right.byte_offset)
            .then_with(|| right.severity.cmp(&left.severity))
            .then_with(|| left.rule_id.cmp(&right.rule_id))
    });
}

fn source_path(name: &str) -> Result<PathBuf> {
    let name = name.trim();
    let name = if name.is_empty() {
        "Pasted.sol"
    } else if name.ends_with(".sol") {
        name
    } else {
        return Ok(std::env::current_dir()
            .context("cannot determine current directory")?
            .join(format!("{name}.sol")));
    };
    let path = Path::new(name);
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .context("cannot determine current directory")?
            .join(path))
    }
}
