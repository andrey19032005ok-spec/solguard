//! Verified-contract source fetching from Sourcify and Etherscan.
//!
//! Sourcify is tried first (no API key). Etherscan V2 is used only when a key is
//! available and Sourcify did not return a source tree. Downloaded sources are
//! materialized into a stable cache workspace and scanned with the normal
//! workspace/sema/detector/AI pipeline.

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::Value;

use crate::engine::{self, ScanConfig, ScanOutput};

const DEFAULT_SOURCIFY_BASE: &str = "https://sourcify.dev/server";
const DEFAULT_ETHERSCAN_BASE: &str = "https://api.etherscan.io/v2/api";

#[derive(Debug, Clone, Deserialize)]
struct SourcifyFile {
    #[serde(default)]
    name: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    content: String,
}

#[derive(Debug, Clone, Deserialize)]
struct SourcifyResponse {
    #[serde(default)]
    status: String,
    #[serde(default)]
    files: Vec<SourcifyFile>,
}

pub struct OnchainScan {
    pub output: ScanOutput,
    pub address: String,
    pub chain_id: u64,
    pub source: &'static str,
}

pub fn scan_address(address: &str, chain: &str, config: &ScanConfig) -> Result<OnchainScan> {
    let address = normalize_address(address)?;
    let chain_id = chain_id(chain)?;
    let fetched = fetch_sources(&address, chain_id)?;
    let root = cache_root(chain_id, &address);
    materialize(&root, &fetched.files, &fetched.remappings)?;

    let mut config = config.clone();
    // On-chain source trees may put dependencies under lib/ or test paths; the
    // user already explicitly asked to scan this contract, so include them.
    config.include_libs = true;
    config.include_tests = true;
    let output = engine::scan_workspace(&root, &config)?;

    Ok(OnchainScan {
        output,
        address,
        chain_id,
        source: fetched.source,
    })
}

pub fn chain_id(input: &str) -> Result<u64> {
    let normalized = input.trim().to_ascii_lowercase();
    let value = match normalized.as_str() {
        "ethereum" | "mainnet" | "eth" | "1" => 1,
        "arbitrum" | "arb" | "42161" => 42161,
        "base" | "8453" => 8453,
        "bsc" | "bnb" | "56" => 56,
        "optimism" | "op" | "10" => 10,
        "polygon" | "matic" | "137" => 137,
        other => other
            .parse::<u64>()
            .with_context(|| format!("unsupported chain '{input}'"))?,
    };
    Ok(value)
}

pub fn normalize_address(address: &str) -> Result<String> {
    let trimmed = address.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.len() != 40 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("invalid EVM address '{address}' (expected 0x + 40 hex characters)");
    }
    Ok(format!("0x{}", hex.to_ascii_lowercase()))
}

// ---------------------------------------------------------------------------
// Fetching
// ---------------------------------------------------------------------------

struct FetchedSources {
    files: Vec<SourceFile>,
    remappings: Vec<String>,
    source: &'static str,
}

#[derive(Debug, Clone)]
struct SourceFile {
    path: PathBuf,
    content: String,
}

fn fetch_sources(address: &str, chain_id: u64) -> Result<FetchedSources> {
    let mut errors = Vec::new();

    match fetch_sourcify(address, chain_id) {
        Ok(Some(fetched)) => return Ok(fetched),
        Ok(None) => errors.push("Sourcify: no verified source found".to_owned()),
        Err(error) => errors.push(format!("Sourcify: {error:#}")),
    }

    let etherscan_key = std::env::var("ETHERSCAN_API_KEY").ok();
    if let Some(api_key) = etherscan_key.filter(|key| !key.trim().is_empty()) {
        match fetch_etherscan(address, chain_id, &api_key) {
            Ok(fetched) => return Ok(fetched),
            Err(error) => errors.push(format!("Etherscan: {error:#}")),
        }
    } else {
        errors.push(
            "Etherscan: ETHERSCAN_API_KEY is not set, so the fallback is unavailable".to_owned(),
        );
    }

    bail!(
        "could not fetch verified sources for {address} on chain {chain_id}:\n  {}",
        errors.join("\n  ")
    )
}

fn fetch_sourcify(address: &str, chain_id: u64) -> Result<Option<FetchedSources>> {
    let base =
        std::env::var("SOURCIFY_BASE_URL").unwrap_or_else(|_| DEFAULT_SOURCIFY_BASE.to_owned());
    let url = format!(
        "{}/files/any/{chain_id}/{address}",
        base.trim_end_matches('/')
    );
    let agent = http_agent();
    let response = match agent.get(&url).call() {
        Ok(response) => response,
        Err(ureq::Error::Status(404, _)) => return Ok(None),
        Err(ureq::Error::Status(code, response)) => {
            let body = response.into_string().unwrap_or_default();
            bail!("HTTP {code}: {}", truncate(body, 500));
        }
        Err(error) => return Err(error).context("Sourcify request failed"),
    };

    let body = response
        .into_string()
        .context("cannot read Sourcify response body")?;
    let parsed: SourcifyResponse = serde_json::from_str(&body).context("invalid Sourcify JSON")?;
    if parsed.files.is_empty() {
        return Ok(None);
    }

    let mut remappings = Vec::new();
    for file in &parsed.files {
        if is_metadata_file(&file.name) || is_metadata_file(&file.path) {
            if let Ok(metadata) = serde_json::from_str::<Value>(&file.content) {
                remappings = read_remappings(&metadata);
            }
        }
    }

    let mut files = Vec::new();
    for file in parsed.files {
        if !(file.name.to_ascii_lowercase().ends_with(".sol")
            || file.path.to_ascii_lowercase().ends_with(".sol"))
        {
            continue;
        }
        let path = sourcify_source_path(&file.name, &file.path, chain_id, address);
        if path.as_os_str().is_empty() {
            continue;
        }
        files.push(SourceFile {
            path,
            content: file.content,
        });
    }

    if files.is_empty() {
        return Ok(None);
    }

    Ok(Some(FetchedSources {
        files,
        remappings,
        source: if parsed.status == "partial" {
            "Sourcify (partial match)"
        } else {
            "Sourcify"
        },
    }))
}

fn fetch_etherscan(address: &str, chain_id: u64, api_key: &str) -> Result<FetchedSources> {
    let base =
        std::env::var("ETHERSCAN_BASE_URL").unwrap_or_else(|_| DEFAULT_ETHERSCAN_BASE.to_owned());
    let url = format!(
        "{}?chainid={chain_id}&module=contract&action=getsourcecode&address={address}&apikey={}",
        base.trim_end_matches('/'),
        api_key.trim()
    );
    let agent = http_agent();
    let body = agent
        .get(&url)
        .call()
        .map_err(|error| anyhow::anyhow!("Etherscan request failed: {error}"))?
        .into_string()
        .context("cannot read Etherscan response body")?;
    let value: Value = serde_json::from_str(&body).context("invalid Etherscan JSON")?;
    if value.get("status").and_then(Value::as_str) != Some("1") {
        bail!(
            "{}",
            value
                .get("result")
                .and_then(Value::as_str)
                .or_else(|| value.get("message").and_then(Value::as_str))
                .unwrap_or("Etherscan returned an error")
        );
    }

    let item = value
        .get("result")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
        .context("Etherscan result is empty")?;
    let source_code = item
        .get("SourceCode")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let contract_name = item
        .get("ContractName")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .unwrap_or("Contract");

    let (files, remappings) = parse_etherscan_sources(source_code, contract_name)?;
    if files.is_empty() {
        bail!("Etherscan source code is empty");
    }

    Ok(FetchedSources {
        files,
        remappings,
        source: "Etherscan V2",
    })
}

fn parse_etherscan_sources(
    source_code: &str,
    contract_name: &str,
) -> Result<(Vec<SourceFile>, Vec<String>)> {
    let trimmed = source_code.trim();
    if trimmed.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    for candidate in etherscan_json_candidates(trimmed) {
        if let Ok(value) = serde_json::from_str::<Value>(&candidate) {
            if let Some(files) = files_from_standard_json(&value)? {
                return Ok((files, read_remappings(&value)));
            }
            if let Value::String(inner) = value {
                if inner.trim() != trimmed {
                    return parse_etherscan_sources(&inner, contract_name);
                }
            }
        }
    }

    Ok((
        vec![SourceFile {
            path: PathBuf::from(format!("{contract_name}.sol")),
            content: trimmed.to_owned(),
        }],
        Vec::new(),
    ))
}

fn etherscan_json_candidates(source: &str) -> Vec<String> {
    let mut candidates = vec![source.to_owned()];
    if source.starts_with("{{") && source.ends_with("}}") && source.len() >= 4 {
        candidates.push(source[1..source.len() - 1].to_owned());
    }
    candidates
}

fn files_from_standard_json(value: &Value) -> Result<Option<Vec<SourceFile>>> {
    let Some(sources) = value.get("sources").and_then(Value::as_object) else {
        return Ok(None);
    };

    let mut files = Vec::new();
    for (path, source) in sources {
        let content = source
            .get("content")
            .and_then(Value::as_str)
            .or_else(|| source.as_str());
        if let Some(content) = content {
            files.push(SourceFile {
                path: safe_relative_path(path),
                content: content.to_owned(),
            });
        }
    }
    Ok(Some(files))
}

// ---------------------------------------------------------------------------
// Materialization
// ---------------------------------------------------------------------------

fn materialize(root: &Path, files: &[SourceFile], remappings: &[String]) -> Result<()> {
    if root.exists() {
        fs::remove_dir_all(root)
            .with_context(|| format!("cannot reset on-chain cache '{}'", root.display()))?;
    }
    fs::create_dir_all(root)
        .with_context(|| format!("cannot create on-chain cache '{}'", root.display()))?;

    for file in files {
        let relative = safe_relative_path(&file.path.to_string_lossy());
        let path = root.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("cannot create '{}'", parent.display()))?;
        }
        fs::write(&path, &file.content)
            .with_context(|| format!("cannot write '{}'", path.display()))?;
    }

    if !remappings.is_empty() {
        fs::write(root.join("remappings.txt"), remappings.join("\n") + "\n")
            .context("cannot write on-chain remappings.txt")?;
    }

    Ok(())
}

fn cache_root(chain_id: u64, address: &str) -> PathBuf {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir()
        .join("solguard-onchain-cache")
        .join(chain_id.to_string())
        .join(format!("{address}-{}-{nonce}", std::process::id()))
}

fn safe_relative_path(raw: &str) -> PathBuf {
    let mut result = PathBuf::new();
    for component in Path::new(raw).components() {
        match component {
            Component::Normal(part) => result.push(part),
            Component::CurDir => {}
            _ => {}
        }
    }
    if result.as_os_str().is_empty() {
        result.push("Contract.sol");
    }
    let mut path = result;
    if path.extension().is_none() {
        path.set_extension("sol");
    }
    path
}

fn sourcify_source_path(name: &str, path: &str, chain_id: u64, address: &str) -> PathBuf {
    let raw = if name.trim().is_empty() { path } else { name };
    let normalized = raw.replace('\\', "/");
    let prefixes = [
        format!("contracts/full_match/{chain_id}/{address}/"),
        format!("contracts/partial_match/{chain_id}/{address}/"),
    ];
    let mut stripped = normalized.as_str();
    for prefix in &prefixes {
        if let Some(rest) = stripped.strip_prefix(prefix) {
            stripped = rest;
            break;
        }
    }
    if let Some((_, rest)) = stripped.split_once("/sources/") {
        stripped = rest;
    } else if let Some(rest) = stripped.strip_prefix("sources/") {
        stripped = rest;
    }
    safe_relative_path(stripped)
}

fn is_metadata_file(name: &str) -> bool {
    name.replace('\\', "/").ends_with("metadata.json")
}

fn read_remappings(value: &Value) -> Vec<String> {
    value
        .get("settings")
        .and_then(|settings| settings.get("remappings"))
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn http_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(45))
        .user_agent(concat!("solguard/", env!("CARGO_PKG_VERSION")))
        .build()
}

fn truncate(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push('…');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::{chain_id, normalize_address, parse_etherscan_sources};

    #[test]
    fn parses_chain_aliases_and_addresses() {
        assert_eq!(chain_id("ethereum").expect("chain"), 1);
        assert_eq!(chain_id("arbitrum").expect("chain"), 42161);
        assert_eq!(chain_id("8453").expect("chain"), 8453);
        assert!(normalize_address("0x0000000000000000000000000000000000000001").is_ok());
        assert!(normalize_address("0x123").is_err());
    }

    #[test]
    fn parses_etherscan_standard_json_and_single_file() {
        let standard = r#"{"language":"Solidity","sources":{"src/A.sol":{"content":"contract A {}"}},"settings":{"remappings":["@oz/=lib/oz/"]}}"#;
        let (files, remappings) = parse_etherscan_sources(standard, "A").expect("standard JSON");
        assert_eq!(files.len(), 1);
        assert_eq!(
            files[0].path.to_string_lossy().replace('\\', "/"),
            "src/A.sol"
        );
        assert_eq!(remappings, vec!["@oz/=lib/oz/"]);

        let double_wrapped = format!("{{{standard}}}");
        let (files, _) =
            parse_etherscan_sources(&double_wrapped, "A").expect("double-wrapped JSON");
        assert_eq!(files.len(), 1);
        assert_eq!(
            files[0].path.to_string_lossy().replace('\\', "/"),
            "src/A.sol"
        );

        let (files, _) = parse_etherscan_sources("pragma solidity ^0.8.20; contract B {}", "B")
            .expect("single file");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path.to_string_lossy(), "B.sol");
    }
}
