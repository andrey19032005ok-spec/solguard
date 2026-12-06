//! Hybrid DeepSeek auditor: verification, deep logic hunting, and auto-patches.
//!
//! All AI features are opt-in. A normal scan never reads the API key and never
//! performs network I/O. HTTP uses `ureq` + `rustls` (no OpenSSL/C toolchain
//! dependency beyond the Rust target's own linker).

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::thread::sleep;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use solang_parser::pt::Loc;

use crate::detector::{Finding, Severity};
use crate::reporter::ScannedFile;
use crate::sema::AnalysisContext;
use crate::source;

const DEFAULT_BASE_URL: &str = "https://api.deepseek.com/v1";
const DEFAULT_MODEL: &str = "deepseek-chat";
const GEMINI_BASE_URL: &str = "https://generativelanguage.googleapis.com/v1beta/openai";
const GEMINI_DEFAULT_MODEL: &str = "gemini-3.1-flash-lite-preview";
const OLLAMA_BASE_URL: &str = "http://127.0.0.1:11434/v1";
const OLLAMA_DEFAULT_MODEL: &str = "llama3.1";
const OLLAMA_PREFERRED_MODELS: &[&str] = &[
    "centurion-deep",
    "centurion-fast",
    "qwen2.5-coder:7b",
    "qwen2.5-coder:3b",
    "qwen2.5-coder",
    "qwen2.5:3b",
    "qwen2.5",
    "llama3.1",
    "llama3",
];
const CACHE_VERSION: u32 = 1;

static OLLAMA_DISCOVERY: OnceLock<Option<(String, String)>> = OnceLock::new();

#[derive(Debug, Deserialize)]
struct OllamaTags {
    #[serde(default)]
    models: Vec<OllamaModel>,
}

#[derive(Debug, Deserialize)]
struct OllamaModel {
    #[serde(default)]
    name: String,
}

fn ollama_env_base_url() -> Option<String> {
    env::var("SOLGUARD_OLLAMA_BASE_URL")
        .ok()
        .or_else(|| env::var("OLLAMA_HOST").ok())
        .map(|host| {
            let host = host.trim();
            if host.starts_with("http://") || host.starts_with("https://") {
                host.to_owned()
            } else {
                format!("http://{host}")
            }
        })
}

/// Probe a local Ollama daemon once and pick a model that is actually installed.
fn discover_ollama() -> Option<(String, String)> {
    if env::var_os("SOLGUARD_DISABLE_OLLAMA").is_some() {
        return None;
    }
    OLLAMA_DISCOVERY
        .get_or_init(|| {
            let base = ollama_env_base_url().unwrap_or_else(|| OLLAMA_BASE_URL.to_owned());
            let root = base
                .trim_end_matches('/')
                .trim_end_matches("/v1")
                .to_owned();
            let response = ureq::get(&format!("{root}/api/tags"))
                .timeout(Duration::from_millis(800))
                .call()
                .ok()?;
            let tags: OllamaTags = response.into_json().ok()?;
            let names: Vec<String> = tags
                .models
                .into_iter()
                .map(|model| model.name)
                .filter(|name| !name.is_empty())
                .collect();
            let model = OLLAMA_PREFERRED_MODELS
                .iter()
                .find_map(|preferred| {
                    names
                        .iter()
                        .find(|name| {
                            *name == preferred || name.starts_with(&format!("{preferred}:"))
                        })
                        .cloned()
                })
                .or_else(|| names.first().cloned())?;
            Some((format!("{root}/v1"), model))
        })
        .clone()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum AiProvider {
    Deepseek,
    Gemini,
    Ollama,
    Custom,
}

impl AiProvider {
    pub fn default_model(self) -> &'static str {
        match self {
            Self::Deepseek => DEFAULT_MODEL,
            Self::Gemini => GEMINI_DEFAULT_MODEL,
            Self::Ollama => OLLAMA_DEFAULT_MODEL,
            Self::Custom => DEFAULT_MODEL,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Deepseek => "DeepSeek",
            Self::Gemini => "Gemini",
            Self::Ollama => "Ollama",
            Self::Custom => "custom AI",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AiOptions {
    pub verify: bool,
    pub deep: bool,
    pub fix: bool,
    pub poc: bool,
    /// `None` selects Gemini when only `GEMINI_API_KEY` is present, otherwise
    /// DeepSeek.
    pub provider: Option<AiProvider>,
    /// Provider-specific base URL override. Environment overrides are still
    /// consulted when this is `None`.
    pub base_url: Option<String>,
    pub model: String,
    pub show_filtered: bool,
    /// Read cached AI responses. When false, responses are refreshed and the
    /// cache is still updated.
    pub cache: bool,
    /// Project root used for `.solguard-cache/ai.json`.
    pub cache_root: Option<PathBuf>,
}

impl AiOptions {
    fn active(&self) -> bool {
        self.verify || self.deep || self.fix || self.poc
    }
}

pub fn run(files: &mut [ScannedFile], options: &AiOptions) -> Result<()> {
    if !options.active() {
        return Ok(());
    }

    let mut cache = AiCache::load(options);
    let result = run_with_cache(files, options, &mut cache);
    if let Err(error) = cache.save() {
        eprintln!("solguard ai cache: {error:#}");
    }
    result
}

fn run_with_cache(
    files: &mut [ScannedFile],
    options: &AiOptions,
    cache: &mut AiCache,
) -> Result<()> {
    let client = client_from_options(options)?;

    if options.deep {
        for file in files.iter_mut() {
            deep_scan(&client, file)?;
        }
    }

    if options.verify {
        verify_files(&client, files, cache)?;
    }

    if options.fix {
        for file in files.iter_mut() {
            let (context, findings) = (&file.context, &mut file.findings);
            for finding in findings.iter_mut() {
                if finding.is_ai_filtered() {
                    continue;
                }
                generate_fix(&client, context, finding, cache)?;
            }
        }
    }

    if options.poc {
        for file in files.iter_mut() {
            let (context, findings) = (&file.context, &mut file.findings);
            for finding in findings.iter_mut() {
                if finding.severity < Severity::High || finding.is_ai_filtered() {
                    continue;
                }
                if options.verify && finding.ai_status.as_deref() != Some("confirmed") {
                    continue;
                }
                generate_poc(&client, context, finding, cache)?;
            }
        }
    }

    if options.verify && !options.show_filtered {
        for file in files.iter_mut() {
            file.findings.retain(|finding| !finding.is_ai_filtered());
        }
    }

    for file in files.iter_mut() {
        file.findings.sort_by(|left, right| {
            left.byte_offset
                .cmp(&right.byte_offset)
                .then_with(|| right.severity.cmp(&left.severity))
        });
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Persistent response cache
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Serialize, Deserialize)]
struct AiCacheDisk {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    entries: BTreeMap<String, String>,
}

struct AiCache {
    path: Option<PathBuf>,
    entries: BTreeMap<String, String>,
    use_cache: bool,
    dirty: bool,
}

impl AiCache {
    fn load(options: &AiOptions) -> Self {
        let path = cache_path(options);
        let entries = path
            .as_ref()
            .and_then(|path| fs::read_to_string(path).ok())
            .and_then(|text| serde_json::from_str::<AiCacheDisk>(&text).ok())
            .map(|disk| disk.entries)
            .unwrap_or_default();
        Self {
            path,
            entries,
            use_cache: options.cache,
            dirty: false,
        }
    }

    fn get(&self, key: &str) -> Option<String> {
        if !self.use_cache {
            return None;
        }
        self.entries.get(key).cloned()
    }

    fn put(&mut self, key: String, content: String) {
        self.entries.insert(key, content);
        self.dirty = true;
    }

    fn save(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if !self.dirty {
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("cannot create '{}'", parent.display()))?;
        }
        let disk = AiCacheDisk {
            version: CACHE_VERSION,
            entries: self.entries.clone(),
        };
        fs::write(path, serde_json::to_vec_pretty(&disk)?)
            .with_context(|| format!("cannot write '{}'", path.display()))
    }
}

fn cache_path(options: &AiOptions) -> Option<PathBuf> {
    if let Ok(directory) = env::var("SOLGUARD_AI_CACHE_DIR") {
        let directory = directory.trim();
        if !directory.is_empty() {
            return Some(PathBuf::from(directory).join("ai.json"));
        }
    }
    options
        .cache_root
        .as_ref()
        .map(|root| cache_path_for_root(root))
}

fn cache_path_for_root(root: &Path) -> PathBuf {
    root.join(".solguard-cache").join("ai.json")
}

fn cache_key(context: &AnalysisContext, finding: &Finding, mode: &str, model: &str) -> String {
    let fingerprint = finding
        .fingerprint
        .clone()
        .unwrap_or_else(|| format!("{}|{}|{}", finding.rule_id, finding.file, finding.title));
    let body = normalized_function_body(context, finding);
    let mut hasher = Sha256::new();
    for part in [fingerprint.as_str(), mode, model, body.as_str()] {
        hasher.update(part.as_bytes());
        hasher.update([0u8]);
    }
    format!("{:x}", hasher.finalize())
}

fn normalized_function_body(context: &AnalysisContext, finding: &Finding) -> String {
    let body = containing_function(context, finding.byte_offset)
        .and_then(|index| context.function(index))
        .and_then(|function| source::loc_span(function.loc))
        .and_then(|(start, end)| context.source.get(start..end))
        .or_else(|| {
            let (start, end) = source::line_span(&context.source, finding.line);
            context.source.get(start..end)
        })
        .unwrap_or_default();
    body.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn cached_chat(
    client: &AiClient,
    cache: &mut AiCache,
    key: &str,
    system: &str,
    user: &str,
) -> Result<String> {
    if let Some(content) = cache.get(key) {
        return Ok(content);
    }
    let content = client.chat(system, user)?;
    cache.put(key.to_owned(), content.clone());
    Ok(content)
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

const VERIFY_SYSTEM: &str =
    "You are a senior Solidity security auditor. Decide whether the supplied \
                  static-analysis finding is a real exploitable issue. Be conservative: reject \
                  findings already mitigated by the shown modifiers/checks. Reply with STRICT \
                  JSON only, no markdown: {\"confirmed\": true|false, \"reason\": \"...\"}.";

struct VerifyJob {
    file: usize,
    finding: usize,
    key: String,
    user: String,
}

/// Verifies all findings with a bounded rayon pool. Cached verdicts are applied
/// immediately; only cache misses run in parallel. Findings are mutated
/// afterwards in their original order.
fn verify_files(client: &AiClient, files: &mut [ScannedFile], cache: &mut AiCache) -> Result<()> {
    let mut jobs = Vec::new();
    for (file_index, file) in files.iter().enumerate() {
        for (finding_index, finding) in file.findings.iter().enumerate() {
            if finding.rule_id == "AI-LOGIC" {
                continue;
            }
            jobs.push(VerifyJob {
                file: file_index,
                finding: finding_index,
                key: cache_key(&file.context, finding, "verify", &client.model),
                user: verify_user(&file.context, finding)?,
            });
        }
    }
    if jobs.is_empty() {
        return Ok(());
    }

    let mut contents = jobs
        .iter()
        .map(|job| cache.get(&job.key))
        .collect::<Vec<_>>();
    let missing = contents
        .iter()
        .enumerate()
        .filter_map(|(index, content)| content.is_none().then_some(index))
        .collect::<Vec<_>>();

    if !missing.is_empty() {
        let threads = verify_threads(missing.len());
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .context("cannot start the AI verification pool")?;
        let fetched = pool.install(|| {
            missing
                .par_iter()
                .map(|index| client.chat(VERIFY_SYSTEM, &jobs[*index].user))
                .collect::<Vec<_>>()
        });
        for (slot, content) in missing.iter().zip(fetched) {
            let content = content?;
            cache.put(jobs[*slot].key.clone(), content.clone());
            contents[*slot] = Some(content);
        }
    }

    for (job, content) in jobs.iter().zip(contents) {
        let content = content.context("cached AI verification response is missing")?;
        let (confirmed, reason) = parse_verdict(&content)?;
        let finding = &mut files[job.file].findings[job.finding];
        finding.ai_status = Some(if confirmed { "confirmed" } else { "filtered" }.to_owned());
        finding.ai_reason = Some(reason);
    }
    Ok(())
}

fn verify_threads(jobs: usize) -> usize {
    let configured = env::var("SOLGUARD_AI_THREADS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(4);
    configured.clamp(1, 8).min(jobs.max(1))
}

fn verify_user(context: &AnalysisContext, finding: &Finding) -> Result<String> {
    let payload = json!({
        "finding": {
            "rule": finding.rule_id,
            "title": finding.title,
            "severity": finding.severity.to_string(),
            "description": finding.description,
            "location": { "file": finding.file, "line": finding.line, "column": finding.column },
        },
        "context": finding_context(context, finding),
    });
    Ok(format!(
        "Validate this finding using the semantic context. The `function` source is authoritative.\n{}",
        serde_json::to_string_pretty(&payload)?
    ))
}

fn parse_verdict(content: &str) -> Result<(bool, String)> {
    let value = parse_json_text(content)?;
    let confirmed = value
        .get("confirmed")
        .and_then(Value::as_bool)
        .context("AI verdict is missing boolean `confirmed`")?;
    let reason = value
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("no reason returned")
        .to_owned();
    Ok((confirmed, reason))
}

fn verify_finding(
    client: &AiClient,
    context: &AnalysisContext,
    finding: &mut Finding,
    cache: &mut AiCache,
) -> Result<()> {
    let key = cache_key(context, finding, "verify", &client.model);
    let content = cached_chat(
        client,
        cache,
        &key,
        VERIFY_SYSTEM,
        &verify_user(context, finding)?,
    )?;
    let (confirmed, reason) = parse_verdict(&content)?;
    finding.ai_status = Some(if confirmed { "confirmed" } else { "filtered" }.to_owned());
    finding.ai_reason = Some(reason);
    Ok(())
}

fn finding_context(context: &AnalysisContext, finding: &Finding) -> Value {
    let function_index = containing_function(context, finding.byte_offset);
    let function = function_index.and_then(|index| context.function(index));
    let (callers, callees) = function_index
        .map(|index| {
            (
                context
                    .call_graph
                    .callers(index)
                    .iter()
                    .filter_map(|index| context.function(*index))
                    .map(|function| function.display_name.clone())
                    .collect::<Vec<_>>(),
                context
                    .call_graph
                    .callees(index)
                    .iter()
                    .filter_map(|index| context.function(*index))
                    .map(|function| function.display_name.clone())
                    .collect::<Vec<_>>(),
            )
        })
        .unwrap_or_default();

    let state_variables = function
        .and_then(|function| function.contract_index)
        .and_then(|contract| context.contract(contract))
        .map(|contract| {
            contract
                .state_variables
                .iter()
                .filter_map(|index| context.state_variables.get(*index))
                .map(|variable| {
                    let written = function.is_some_and(|function| {
                        function.writes_state.contains(&variable.name)
                            || function.transitive_writes.contains(&variable.name)
                    });
                    json!({
                        "name": variable.name,
                        "type": variable.type_name,
                        "is_mutable": variable.is_mutable,
                        "written": written,
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let code = function
        .and_then(|function| source_of_function(context, function))
        .unwrap_or_else(|| {
            let (start, end) = source::line_span(&context.source, finding.line);
            context
                .source
                .get(start..end)
                .unwrap_or_default()
                .to_owned()
        });

    json!({
        "file": finding.file,
        "function": function.map(|function| json!({
            "name": function.display_name,
            "visibility": format!("{:?}", function.visibility),
            "mutability": format!("{:?}", function.mutability),
            "modifiers": function.modifiers,
            "inherited": function.inherited,
            "reads_state": function.reads_state,
            "writes_state": function.writes_state,
            "transitive_writes": function.transitive_writes,
            "external_calls": function.external_calls.iter().map(|call| json!({
                "method": call.method,
                "yul": call.yul,
                "transfers_eth": call.transfers_eth,
            })).collect::<Vec<_>>(),
        })),
        "state_variables": state_variables,
        "call_graph": { "callers": callers, "callees": callees },
        "code": code,
    })
}

fn containing_function(context: &AnalysisContext, byte: usize) -> Option<usize> {
    context
        .functions
        .iter()
        .enumerate()
        .filter(|(_, function)| !function.inherited)
        .filter_map(|(index, function)| {
            let (start, end) = source::loc_span(function.loc)?;
            (start <= byte && byte <= end).then_some((index, end.saturating_sub(start)))
        })
        .min_by_key(|(_, length)| *length)
        .map(|(index, _)| index)
}

fn source_of_function(
    context: &AnalysisContext,
    function: &crate::sema::FunctionInfo,
) -> Option<String> {
    let (start, end) = source::loc_span(function.loc)?;
    let source = context.source.get(start..end)?.to_owned();
    Some(truncate(source, 12_000))
}

// ---------------------------------------------------------------------------
// Deep logic hunting
// ---------------------------------------------------------------------------

fn deep_scan(client: &AiClient, file: &mut ScannedFile) -> Result<()> {
    if file.source.trim().is_empty() {
        return Ok(());
    }

    let system = "You are a DeFi security auditor. Find high-signal logic and economic bugs: \
                  ERC-4626 share inflation, missing slippage/deadline protection, fee/accounting \
                  errors, oracle manipulation, donation attacks, rounding directions. Ignore \
                  style. Reply with STRICT JSON only: {\"findings\":[{\"line\":N,\
                  \"severity\":\"critical|high|medium|low\",\"title\":\"...\",\
                  \"description\":\"...\",\"recommendation\":\"...\"}]}. If nothing is found, \
                  return {\"findings\":[]}.";
    let user = format!(
        "File: {}\nContracts: {}\n\nSource:\n{}",
        file.path.display(),
        file.context
            .contracts
            .iter()
            .map(|contract| contract.name.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        truncate(file.source.clone(), 40_000)
    );
    let content = client.chat(system, &user)?;
    let value = parse_json_text(&content)?;
    let items = value
        .get("findings")
        .and_then(Value::as_array)
        .or_else(|| value.as_array())
        .cloned()
        .unwrap_or_default();

    let mut seen = std::collections::BTreeSet::new();
    for item in items {
        let title = item
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("AI-discovered logic issue")
            .to_owned();
        let line = item.get("line").and_then(Value::as_u64).unwrap_or(1).max(1) as usize;
        if !seen.insert((line, title.clone())) {
            continue;
        }
        let severity = item
            .get("severity")
            .and_then(Value::as_str)
            .map(parse_severity)
            .unwrap_or(Severity::High);
        let description = item
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("The AI auditor identified a potential logic or economic vulnerability.")
            .to_owned();
        let recommendation = item
            .get("recommendation")
            .and_then(Value::as_str)
            .unwrap_or("Review the accounting and validation paths identified by the auditor.")
            .to_owned();

        let (start, end) = source::line_span(&file.context.source, line);
        let loc = Loc::File(0, start, end);
        let finding = file
            .context
            .finding(
                "AI-LOGIC",
                title,
                severity,
                description,
                recommendation,
                loc,
            )
            .with_ai_verdict("confirmed", "AI deep analysis");
        file.findings.push(finding);
    }

    Ok(())
}

fn parse_severity(value: &str) -> Severity {
    match value.to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" | "moderate" => Severity::Medium,
        _ => Severity::Low,
    }
}

// ---------------------------------------------------------------------------
// Auto-patch
// ---------------------------------------------------------------------------

fn generate_fix(
    client: &AiClient,
    context: &AnalysisContext,
    finding: &mut Finding,
    cache: &mut AiCache,
) -> Result<()> {
    let system = "You are a Solidity security engineer. Produce a minimal, correct unified diff \
                  that fixes the finding without breaking the contract's interface. Reply with \
                  STRICT JSON only: {\"patch\":\"--- a/File.sol\\n+++ b/File.sol\\n@@ ...\"}. \
                  Do not wrap the diff in markdown.";
    let payload = json!({
        "finding": {
            "rule": finding.rule_id,
            "title": finding.title,
            "severity": finding.severity.to_string(),
            "description": finding.description,
            "recommendation": finding.recommendation,
            "file": finding.file,
            "line": finding.line,
        },
        "context": finding_context(context, finding),
    });
    let user = format!(
        "Return the smallest safe patch for this finding.\n{}",
        serde_json::to_string_pretty(&payload)?
    );
    let key = cache_key(context, finding, "fix", &client.model);
    let content = cached_chat(client, cache, &key, system, &user)?;
    let patch = parse_patch(&content)?;
    finding.set_ai_patch(patch);
    Ok(())
}

fn parse_patch(content: &str) -> Result<String> {
    if let Ok(value) = parse_json_text(content) {
        if let Some(patch) = value.get("patch").and_then(Value::as_str) {
            if !patch.trim().is_empty() {
                return Ok(patch.to_owned());
            }
        }
    }
    let cleaned = strip_code_fence(content.trim());
    if let Ok(value) = serde_json::from_str::<Value>(&cleaned) {
        if let Some(patch) = value.get("patch").and_then(Value::as_str) {
            if !patch.trim().is_empty() {
                return Ok(patch.to_owned());
            }
        }
    }
    if cleaned.contains("@@") || cleaned.contains("--- ") {
        return Ok(cleaned);
    }
    bail!("AI fix response did not contain a unified diff")
}

// ---------------------------------------------------------------------------
// Foundry PoC generation
// ---------------------------------------------------------------------------

fn generate_poc(
    client: &AiClient,
    context: &AnalysisContext,
    finding: &mut Finding,
    cache: &mut AiCache,
) -> Result<()> {
    if finding.severity < Severity::High {
        bail!("Foundry PoCs are generated only for High/Critical findings");
    }

    let system = "You are a senior smart-contract exploit developer. Write a complete, \
                  compilable Foundry test that demonstrates the finding step by step. Use \
                  `pragma solidity ^0.8.20;`, `import \"forge-std/Test.sol\";`, and \
                  `contract ExploitTest is Test { ... }`. Include the vulnerable interface, \
                  a setUp() with the victim deployment, the attack function, and assertions \
                  proving the impact. Reply with STRICT JSON only: {\"poc\":\"...solidity...\"}.";
    let payload = json!({
        "finding": {
            "rule": finding.rule_id,
            "title": finding.title,
            "severity": finding.severity.to_string(),
            "description": finding.description,
            "recommendation": finding.recommendation,
            "file": finding.file,
            "line": finding.line,
        },
        "context": finding_context(context, finding),
    });
    let user = format!(
        "Generate a Foundry PoC for this exact finding. Do not invent unrelated contracts.\n{}",
        serde_json::to_string_pretty(&payload)?
    );
    let key = cache_key(context, finding, "poc", &client.model);
    let content = cached_chat(client, cache, &key, system, &user)?;
    let poc = parse_poc(&content)?;
    finding.set_ai_poc(poc);
    Ok(())
}

fn parse_poc(content: &str) -> Result<String> {
    if let Ok(value) = parse_json_text(content) {
        if let Some(poc) = value.get("poc").and_then(Value::as_str) {
            if !poc.trim().is_empty() {
                return Ok(poc.to_owned());
            }
        }
    }
    let cleaned = strip_code_fence(content.trim());
    if let Ok(value) = serde_json::from_str::<Value>(&cleaned) {
        if let Some(poc) = value.get("poc").and_then(Value::as_str) {
            if !poc.trim().is_empty() {
                return Ok(poc.to_owned());
            }
        }
    }
    if cleaned.contains("pragma solidity") && cleaned.contains("contract ") {
        return Ok(cleaned);
    }
    bail!("AI PoC response did not contain a Solidity Foundry test")
}

/// Loads a previously generated PoC from the persistent AI cache.
pub fn cached_poc(
    context: &AnalysisContext,
    finding: &Finding,
    model: &str,
    cache_root: Option<&Path>,
) -> Option<String> {
    let options = AiOptions {
        verify: false,
        deep: false,
        fix: false,
        poc: true,
        provider: None,
        base_url: None,
        model: model.to_owned(),
        show_filtered: false,
        cache: true,
        cache_root: cache_root.map(Path::to_path_buf),
    };
    let cache = AiCache::load(&options);
    let key = cache_key(context, finding, "poc", model);
    cache.get(&key).and_then(|content| parse_poc(&content).ok())
}

/// Sends one compact compiler-error repair request for a generated PoC.
pub fn repair_poc(
    model: &str,
    provider: Option<AiProvider>,
    base_url: Option<&str>,
    finding: &Finding,
    poc: &str,
    compiler_errors: &str,
) -> Result<String> {
    let options = AiOptions {
        verify: false,
        deep: false,
        fix: false,
        poc: true,
        provider,
        base_url: base_url.map(str::to_owned),
        model: model.to_owned(),
        show_filtered: false,
        cache: false,
        cache_root: None,
    };
    let client = client_from_options(&options)?;
    let system = "You repair Foundry exploit tests. Keep the assertion that proves the \
                  vulnerability, fix only compiler/import/type errors, and reply with STRICT \
                  JSON only: {\"poc\":\"...solidity...\"}. Do not add --ffi, network calls, or \
                  unrelated contracts.";
    let user = format!(
        "Finding: {} ({})\nDescription: {}\n\nCompiler errors:\n{}\n\nCurrent test:\n{}",
        finding.title, finding.rule_id, finding.description, compiler_errors, poc
    );
    let content = client.chat(system, &user)?;
    parse_poc(&content)
}

// ---------------------------------------------------------------------------
// One-shot action for the Web UI
// ---------------------------------------------------------------------------

pub fn apply_action(
    context: &AnalysisContext,
    finding: &mut Finding,
    action: &str,
    model: &str,
    cache_root: Option<&Path>,
) -> Result<()> {
    let options = AiOptions {
        verify: false,
        deep: false,
        fix: false,
        poc: false,
        provider: None,
        base_url: None,
        model: model.to_owned(),
        show_filtered: false,
        cache: true,
        cache_root: cache_root.map(Path::to_path_buf),
    };
    let mut cache = AiCache::load(&options);
    let client = client_from_options(&options)?;
    let result = match action {
        "verify" => verify_finding(&client, context, finding, &mut cache),
        "fix" => generate_fix(&client, context, finding, &mut cache),
        "poc" => generate_poc(&client, context, finding, &mut cache),
        other => bail!("unknown AI action '{other}' (expected verify, fix, or poc)"),
    };
    if let Err(error) = cache.save() {
        eprintln!("solguard ai cache: {error:#}");
    }
    result
}

fn client_from_options(options: &AiOptions) -> Result<AiClient> {
    let provider = resolve_provider(options.provider);
    let api_key = provider_api_key(provider)?;
    let base_url = provider_base_url(provider, options.base_url.as_deref())?;
    let model = resolved_model(options.provider, &options.model);
    AiClient::new(api_key, base_url, model, provider)
}

/// Resolves the provider default when no model was explicitly configured.
/// Cache keys use the resolved model so cached PoCs and verdicts survive
/// provider-default changes.
pub fn resolved_model(provider: Option<AiProvider>, model: &str) -> String {
    if !model.trim().is_empty() {
        return model.trim().to_owned();
    }
    let explicit_ollama = matches!(provider, Some(AiProvider::Ollama));
    let provider = resolve_provider(provider);
    if provider == AiProvider::Ollama {
        if explicit_ollama
            && (env::var_os("SOLGUARD_OLLAMA_BASE_URL").is_some()
                || env::var_os("OLLAMA_HOST").is_some())
        {
            return env::var("SOLGUARD_OLLAMA_MODEL")
                .ok()
                .or_else(|| env::var("SOLGUARD_AI_MODEL").ok())
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| OLLAMA_DEFAULT_MODEL.to_owned());
        }
        env::var("SOLGUARD_OLLAMA_MODEL")
            .ok()
            .or_else(|| env::var("SOLGUARD_AI_MODEL").ok())
            .filter(|value| !value.trim().is_empty())
            .or_else(|| discover_ollama().map(|(_, model)| model))
            .unwrap_or_else(|| OLLAMA_DEFAULT_MODEL.to_owned())
    } else {
        provider.default_model().to_owned()
    }
}

fn resolve_provider(explicit: Option<AiProvider>) -> AiProvider {
    let gemini_key = env::var_os("GEMINI_API_KEY").is_some();
    let deepseek_key = env::var_os("DEEPSEEK_API_KEY").is_some();
    let provider = select_provider(explicit, gemini_key, deepseek_key);
    if explicit.is_none() && !gemini_key && !deepseek_key && discover_ollama().is_some() {
        return AiProvider::Ollama;
    }
    provider
}

fn select_provider(
    explicit: Option<AiProvider>,
    gemini_key: bool,
    deepseek_key: bool,
) -> AiProvider {
    if let Some(provider) = explicit {
        return provider;
    }
    if gemini_key && !deepseek_key {
        AiProvider::Gemini
    } else {
        AiProvider::Deepseek
    }
}

fn provider_api_key(provider: AiProvider) -> Result<Option<String>> {
    match provider {
        AiProvider::Deepseek => env::var("DEEPSEEK_API_KEY").map(Some).map_err(|_| {
            anyhow::anyhow!(
                "AI actions require DEEPSEEK_API_KEY.\n\
                     Set it first, e.g. in PowerShell:\n\
                     $env:DEEPSEEK_API_KEY = \"sk-...\"\n\
                     Optional: $env:DEEPSEEK_BASE_URL = \"https://api.deepseek.com/v1\""
            )
        }),
        AiProvider::Gemini => env::var("GEMINI_API_KEY")
            .or_else(|_| env::var("GOOGLE_API_KEY"))
            .map(Some)
            .map_err(|_| {
                anyhow::anyhow!(
                    "Gemini actions require GEMINI_API_KEY.\n\
                     Set it first, e.g. in PowerShell:\n\
                     $env:GEMINI_API_KEY = \"...\""
                )
            }),
        AiProvider::Ollama => Ok(None),
        AiProvider::Custom => Ok(env::var("SOLGUARD_AI_API_KEY")
            .ok()
            .or_else(|| env::var("DEEPSEEK_API_KEY").ok())
            .filter(|key| !key.trim().is_empty())),
    }
}

fn provider_base_url(provider: AiProvider, override_url: Option<&str>) -> Result<String> {
    if let Some(url) = override_url.filter(|url| !url.trim().is_empty()) {
        return Ok(url.trim().to_owned());
    }
    let url = match provider {
        AiProvider::Deepseek => env::var("DEEPSEEK_BASE_URL").ok(),
        AiProvider::Gemini => env::var("SOLGUARD_GEMINI_BASE_URL")
            .ok()
            .or_else(|| env::var("GEMINI_BASE_URL").ok()),
        AiProvider::Ollama => env::var("SOLGUARD_OLLAMA_BASE_URL")
            .ok()
            .or_else(|| {
                env::var("OLLAMA_HOST").ok().map(|host| {
                    let host = host.trim();
                    let base = if host.starts_with("http://") || host.starts_with("https://") {
                        host.to_owned()
                    } else {
                        format!("http://{host}")
                    };
                    if base.ends_with("/v1") {
                        base
                    } else {
                        format!("{base}/v1")
                    }
                })
            })
            .or_else(|| discover_ollama().map(|(base, _)| base)),
        AiProvider::Custom => env::var("SOLGUARD_AI_BASE_URL")
            .ok()
            .or_else(|| env::var("DEEPSEEK_BASE_URL").ok()),
    };
    if let Some(url) = url {
        return Ok(url);
    }
    match provider {
        AiProvider::Deepseek => Ok(DEFAULT_BASE_URL.to_owned()),
        AiProvider::Gemini => Ok(GEMINI_BASE_URL.to_owned()),
        AiProvider::Ollama => Ok(OLLAMA_BASE_URL.to_owned()),
        AiProvider::Custom => {
            bail!("custom AI provider requires SOLGUARD_AI_BASE_URL (or DEEPSEEK_BASE_URL)")
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP client
// ---------------------------------------------------------------------------

struct AiClient {
    agent: ureq::Agent,
    api_key: Option<String>,
    endpoint: String,
    model: String,
    provider: AiProvider,
}

impl AiClient {
    fn new(
        api_key: Option<String>,
        base_url: String,
        model: String,
        provider: AiProvider,
    ) -> Result<Self> {
        let endpoint = format!("{}/chat/completions", base_url.trim_end_matches('/'));
        let timeout_secs = env::var("SOLGUARD_AI_TIMEOUT_SECS")
            .ok()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(60)
            .clamp(5, 300);
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(timeout_secs))
            .build();
        Ok(Self {
            agent,
            api_key,
            endpoint,
            model,
            provider,
        })
    }

    fn chat(&self, system: &str, user: &str) -> Result<String> {
        let payload = json!({
            "model": self.model,
            "temperature": 0,
            "messages": [
                { "role": "system", "content": system },
                { "role": "user", "content": user },
            ],
        });

        const MAX_ATTEMPTS: usize = 4;
        for attempt in 1..=MAX_ATTEMPTS {
            let mut request = self
                .agent
                .post(&self.endpoint)
                .set("Content-Type", "application/json");
            if let Some(api_key) = &self.api_key {
                request = request.set("Authorization", &format!("Bearer {api_key}"));
            }
            let response = request.send_json(payload.clone());

            match response {
                Ok(response) => {
                    let body = response.into_string().with_context(|| {
                        format!("cannot read {} response body", self.provider.label())
                    })?;
                    return chat_content(&body);
                }
                Err(ureq::Error::Status(code, response)) => {
                    let retryable = code == 429 || (500..600).contains(&code);
                    if retryable && attempt < MAX_ATTEMPTS {
                        let wait = retry_delay(&response, attempt);
                        eprintln!(
                            "solguard ai: HTTP {code}, retrying in {} ms",
                            wait.as_millis()
                        );
                        sleep(wait);
                        continue;
                    }
                    let body = response.into_string().unwrap_or_default();
                    bail!(
                        "{} API returned HTTP {code}: {}",
                        self.provider.label(),
                        truncate(body, 2_000)
                    );
                }
                Err(error) => bail!("{} request failed: {error}", self.provider.label()),
            }
        }
        bail!(
            "{} request failed after {MAX_ATTEMPTS} attempts",
            self.provider.label()
        )
    }
}

fn retry_delay(response: &ureq::Response, attempt: usize) -> Duration {
    let retry_after = response
        .header("Retry-After")
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(Duration::from_secs);
    retry_after
        .unwrap_or_else(|| Duration::from_millis(250 * (1u64 << (attempt - 1))))
        .min(Duration::from_secs(10))
}

fn chat_content(body: &str) -> Result<String> {
    let value: Value = serde_json::from_str(body).context("DeepSeek returned invalid JSON")?;
    value
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|choices| choices.first())
        .and_then(|choice| choice.get("message"))
        .and_then(|message| message.get("content"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .context("AI response is missing choices[0].message.content")
}

// ---------------------------------------------------------------------------
// JSON helpers
// ---------------------------------------------------------------------------

fn parse_json_text(content: &str) -> Result<Value> {
    let cleaned = strip_code_fence(content.trim());
    if let Ok(value) = serde_json::from_str(&cleaned) {
        return Ok(value);
    }

    let object = cleaned.find('{').zip(cleaned.rfind('}'));
    if let Some((start, end)) = object {
        if start <= end {
            if let Ok(value) = serde_json::from_str(&cleaned[start..=end]) {
                return Ok(value);
            }
        }
    }

    let array = cleaned.find('[').zip(cleaned.rfind(']'));
    if let Some((start, end)) = array {
        if start <= end {
            if let Ok(value) = serde_json::from_str(&cleaned[start..=end]) {
                return Ok(value);
            }
        }
    }

    bail!(
        "AI response did not contain valid JSON: {}",
        truncate(cleaned, 1_000)
    )
}

fn strip_code_fence(content: &str) -> String {
    let content = content.trim();
    let content = content
        .strip_prefix("```json")
        .or_else(|| content.strip_prefix("```JSON"))
        .or_else(|| content.strip_prefix("```"))
        .unwrap_or(content);
    content.trim_end_matches("```").trim().to_owned()
}

fn truncate(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str("\n... (truncated)");
    }
    text
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        cache_path_for_root, parse_json_text, parse_patch, parse_poc, parse_severity,
        select_provider, AiProvider,
    };
    use crate::detector::Severity;

    #[test]
    fn cache_path_lives_under_the_project_root() {
        assert_eq!(
            cache_path_for_root(Path::new("demo")),
            Path::new("demo").join(".solguard-cache").join("ai.json")
        );
    }

    #[test]
    fn provider_defaults_and_auto_detection() {
        assert_eq!(select_provider(None, true, false), AiProvider::Gemini);
        assert_eq!(select_provider(None, true, true), AiProvider::Deepseek);
        assert_eq!(select_provider(None, false, false), AiProvider::Deepseek);
        assert_eq!(
            select_provider(Some(AiProvider::Ollama), true, false),
            AiProvider::Ollama
        );
        assert_eq!(
            AiProvider::Gemini.default_model(),
            "gemini-3.1-flash-lite-preview"
        );
        assert_eq!(AiProvider::Ollama.default_model(), "llama3.1");
    }

    #[test]
    fn parses_json_fences_and_patches() {
        let value = parse_json_text("```json\n{\"confirmed\":true,\"reason\":\"ok\"}\n```")
            .expect("valid JSON");
        assert_eq!(value["confirmed"], true);

        let patch =
            parse_patch("{\"patch\":\"--- a/X.sol\\n+++ b/X.sol\\n@@ -1 +1 @@\\n- old\\n+ new\"}")
                .expect("valid patch");
        assert!(patch.starts_with("--- a/X.sol"));

        let patch_json = serde_json::json!({
            "patch": "--- a/X.sol\n+++ b/X.sol\n@@ -1 +1 @@\n- old\n+ new"
        })
        .to_string();
        let preamble = format!("Here is the patch:\n```json\n{patch_json}\n```");
        assert!(parse_patch(&preamble)
            .expect("patch with preamble")
            .starts_with("--- a/X.sol"));

        let poc_json = serde_json::json!({
            "poc": "pragma solidity ^0.8.20;\ncontract Exploit {}"
        })
        .to_string();
        let preamble = format!("Here is the PoC:\n```json\n{poc_json}\n```");
        assert!(parse_poc(&preamble)
            .expect("PoC with preamble")
            .contains("contract Exploit"));

        assert_eq!(parse_severity("CRITICAL"), Severity::Critical);
        assert_eq!(parse_severity("warning"), Severity::Low);
    }
}
