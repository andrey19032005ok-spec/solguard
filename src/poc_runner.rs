//! Isolated Foundry PoC verification: Generate → Compile & Run → Repair (1x).

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::ai::{self, AiProvider};
use crate::detector::{Finding, Severity};
use crate::reporter::ScannedFile;
use crate::sema::AnalysisContext;

#[derive(Debug, Clone)]
pub struct PocVerifyOptions {
    pub root: PathBuf,
    pub model: String,
    pub provider: Option<AiProvider>,
    pub base_url: Option<String>,
    pub fork_url: Option<String>,
    pub cache_root: Option<PathBuf>,
    pub timeout_secs: u64,
    pub keep_sandbox: bool,
}

impl Default for PocVerifyOptions {
    fn default() -> Self {
        Self {
            root: PathBuf::new(),
            model: "deepseek-chat".to_owned(),
            provider: None,
            base_url: None,
            fork_url: None,
            cache_root: None,
            timeout_secs: std::env::var("SOLGUARD_FORGE_TIMEOUT_SECS")
                .ok()
                .and_then(|value| value.trim().parse().ok())
                .filter(|value| *value > 0)
                .unwrap_or(30),
            keep_sandbox: std::env::var("SOLGUARD_POC_KEEP").as_deref() == Ok("1"),
        }
    }
}

/// Verifies every High/Critical finding that already has a generated or cached PoC.
pub fn verify_findings(files: &mut [ScannedFile], options: &PocVerifyOptions) -> Result<()> {
    forge_available()?;

    for file in files.iter_mut() {
        for finding in &mut file.findings {
            if finding.severity < Severity::High {
                continue;
            }
            let poc = finding.ai_poc.clone().or_else(|| {
                ai::cached_poc(
                    &file.context,
                    finding,
                    &options.model,
                    options.cache_root.as_deref(),
                )
            });
            let Some(poc) = poc else {
                finding.set_poc_verification(
                    false,
                    None,
                    Some("no generated or cached Foundry PoC; run --ai-poc first".to_owned()),
                );
                continue;
            };

            match verify_one(finding, &poc, options) {
                Ok(outcome) => {
                    finding.set_poc_verification(outcome.verified, outcome.log, outcome.reason)
                }
                Err(error) => finding.set_poc_verification(
                    false,
                    None,
                    Some(format!("PoC sandbox failed: {error:#}")),
                ),
            }
        }
    }

    Ok(())
}

/// Verifies one selected finding (used by Studio's Run & Verify action).
pub fn verify_finding(
    context: &AnalysisContext,
    finding: &mut Finding,
    options: &PocVerifyOptions,
) -> Result<()> {
    forge_available()?;
    let poc = finding.ai_poc.clone().or_else(|| {
        ai::cached_poc(
            context,
            finding,
            &options.model,
            options.cache_root.as_deref(),
        )
    });
    let Some(poc) = poc else {
        bail!("no generated or cached Foundry PoC; generate one first");
    };
    let outcome = verify_one(finding, &poc, options)?;
    finding.set_poc_verification(outcome.verified, outcome.log, outcome.reason);
    Ok(())
}

/// Result returned to MCP clients for an agent-supplied Foundry test.
#[derive(Debug, Clone, Serialize)]
pub struct PocTestOutcome {
    pub passed: bool,
    pub compiler_error: Option<String>,
    pub stdout_trace: String,
    pub gas_used: Option<u64>,
}

/// Compiles and runs an arbitrary Foundry test in the same hardened sandbox as
/// generated PoCs. Never enables `--ffi`; the forge timeout is still enforced.
pub fn verify_test_code(
    root: &Path,
    test_name: &str,
    test_code: &str,
    fork_url: Option<&str>,
) -> Result<PocTestOutcome> {
    if !root.is_dir() {
        bail!("PoC root '{}' is not a directory", root.display());
    }
    forge_available()?;

    let options = PocVerifyOptions {
        root: root.to_path_buf(),
        fork_url: fork_url.map(str::to_owned),
        ..PocVerifyOptions::default()
    };
    let test_rel = mcp_test_path(test_name);
    let sandbox = create_sandbox_for_test(&options.root, &test_rel, test_code)?;
    let run = run_forge(&sandbox, &test_rel, &options)?;

    let compiler_error = is_compile_failure(&run).then(|| run.error_excerpt());
    let mut stdout_trace = run.log();
    if run.timed_out {
        stdout_trace = format!(
            "forge test timed out after {}s\n{}",
            options.timeout_secs, stdout_trace
        );
    }
    let outcome = PocTestOutcome {
        passed: run.passed(),
        compiler_error,
        stdout_trace,
        gas_used: parse_gas(&run.combined()),
    };
    cleanup(&sandbox, &options);
    Ok(outcome)
}

fn mcp_test_path(test_name: &str) -> String {
    let base = test_name
        .trim()
        .trim_end_matches(".sol")
        .trim_end_matches(".t")
        .trim();
    let base = if base.is_empty() { "SolGuardMCP" } else { base };
    let safe = base
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || character == '_' || character == '-' {
                character
            } else {
                '_'
            }
        })
        .collect::<String>();
    format!("test/{safe}.t.sol")
}

fn parse_gas(text: &str) -> Option<u64> {
    let parse_line = |line: &str| {
        let (_, after) = line.split_once("gas:")?;
        let digits = after
            .trim_start()
            .chars()
            .take_while(|character| character.is_ascii_digit())
            .collect::<String>();
        digits.parse::<u64>().ok()
    };
    for line in text.lines() {
        if (line.contains("[PASS]") || line.contains("[FAIL")) && line.contains("gas:") {
            if let Some(gas) = parse_line(line) {
                return Some(gas);
            }
        }
    }
    text.lines().find_map(parse_line)
}

struct PocOutcome {
    verified: bool,
    log: Option<String>,
    reason: Option<String>,
}

fn verify_one(finding: &Finding, poc: &str, options: &PocVerifyOptions) -> Result<PocOutcome> {
    let sandbox = create_sandbox(finding, poc, options)?;
    let test_rel = test_path(finding);
    let mut current = poc.to_owned();

    let first = run_forge(&sandbox, &test_rel, options)?;
    if first.passed() {
        let outcome = PocOutcome {
            verified: true,
            log: Some(first.log()),
            reason: None,
        };
        cleanup(&sandbox, options);
        return Ok(outcome);
    }

    if first.timed_out {
        let outcome = PocOutcome {
            verified: false,
            log: Some(first.log()),
            reason: Some(format!(
                "forge test timed out after {}s",
                options.timeout_secs
            )),
        };
        cleanup(&sandbox, options);
        return Ok(outcome);
    }

    if !is_compile_failure(&first) {
        let outcome = PocOutcome {
            verified: false,
            log: Some(first.log()),
            reason: Some(
                "forge test failed ([FAIL]); assertion did not prove the exploit".to_owned(),
            ),
        };
        cleanup(&sandbox, options);
        return Ok(outcome);
    }

    // Exactly one compiler-error repair attempt.
    let errors = first.error_excerpt();
    let repaired = ai::repair_poc(
        &options.model,
        options.provider,
        options.base_url.as_deref(),
        finding,
        &current,
        &errors,
    );
    let Ok(repaired) = repaired else {
        let outcome = PocOutcome {
            verified: false,
            log: Some(first.log()),
            reason: Some(format!(
                "compiler failure and AI repair unavailable: {}",
                repaired
                    .err()
                    .map(|error| format!("{error:#}"))
                    .unwrap_or_default()
            )),
        };
        cleanup(&sandbox, options);
        return Ok(outcome);
    };

    current = repaired;
    let test_file = sandbox.join(&test_rel);
    if let Err(error) = fs::write(&test_file, &current) {
        cleanup(&sandbox, options);
        return Err(error).context("cannot write repaired PoC");
    }
    let second = run_forge(&sandbox, &test_rel, options)?;
    let outcome = if second.passed() {
        PocOutcome {
            verified: true,
            log: Some(second.log()),
            reason: None,
        }
    } else {
        PocOutcome {
            verified: false,
            log: Some(second.log()),
            reason: Some(if second.timed_out {
                format!("forge test timed out after {}s", options.timeout_secs)
            } else {
                "forge test still failed after one compiler repair".to_owned()
            }),
        }
    };
    cleanup(&sandbox, options);
    Ok(outcome)
}

fn forge_available() -> Result<()> {
    let binary = forge_binary();
    let output = Command::new(&binary)
        .arg("--version")
        .output()
        .with_context(|| {
            format!(
                "`--verify-poc` requires Foundry: cannot run '{binary}'. Install forge or remove --verify-poc."
            )
        })?;
    if !output.status.success() {
        bail!(
            "`--verify-poc` requires Foundry: '{binary} --version' failed with {}",
            output.status
        );
    }
    Ok(())
}

fn forge_binary() -> String {
    std::env::var("SOLGUARD_FORGE_BIN")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "forge".to_owned())
}

struct ForgeRun {
    stdout: String,
    stderr: String,
    status: Option<std::process::ExitStatus>,
    timed_out: bool,
}

impl ForgeRun {
    fn passed(&self) -> bool {
        !self.timed_out && self.status.is_some_and(|status| status.success())
    }

    fn combined(&self) -> String {
        format!("{}\n{}", self.stdout, self.stderr)
    }

    fn log(&self) -> String {
        truncate(&self.combined(), 8_000)
    }

    fn error_excerpt(&self) -> String {
        let text = self.combined();
        let lines = text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .take(40)
            .collect::<Vec<_>>()
            .join("\n");
        truncate(&lines, 4_000)
    }
}

fn run_forge(sandbox: &Path, test_rel: &str, options: &PocVerifyOptions) -> Result<ForgeRun> {
    let mut command = Command::new(forge_binary());
    command
        .current_dir(sandbox)
        .arg("test")
        .arg("--match-path")
        .arg(test_rel)
        .arg("-vvv");
    if let Some(fork_url) = &options.fork_url {
        command.arg("--fork-url").arg(fork_url);
    } else {
        command.arg("--offline");
    }
    // Deliberately never add --ffi.
    run_with_timeout(command, Duration::from_secs(options.timeout_secs))
}

fn run_with_timeout(mut command: Command, timeout: Duration) -> Result<ForgeRun> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().context("cannot start forge test")?;
    let stdout = child.stdout.take().context("forge stdout missing")?;
    let stderr = child.stderr.take().context("forge stderr missing")?;
    let stdout_handle = thread::spawn(move || read_stream(stdout));
    let stderr_handle = thread::spawn(move || read_stream(stderr));

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        if let Some(status) = child.try_wait().context("cannot poll forge test")? {
            break Some(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            timed_out = true;
            break None;
        }
        thread::sleep(Duration::from_millis(50));
    };

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    Ok(ForgeRun {
        stdout,
        stderr,
        status,
        timed_out,
    })
}

fn read_stream(mut stream: impl Read) -> String {
    let mut text = String::new();
    let _ = stream.read_to_string(&mut text);
    text
}

fn is_compile_failure(run: &ForgeRun) -> bool {
    let text = run.combined().to_ascii_lowercase();
    if text.contains("[fail]") {
        return false;
    }
    [
        "compiler run failed",
        "parsererror",
        "typeerror",
        "declarationerror",
        "compilation failed",
        "error[",
        "not found",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}

fn test_path(finding: &Finding) -> String {
    let rule = finding.rule_id.replace(['/', '\\', ' '], "_");
    format!("test/SolGuardPoC_{rule}.t.sol")
}

fn create_sandbox(finding: &Finding, poc: &str, options: &PocVerifyOptions) -> Result<PathBuf> {
    let test_rel = test_path(finding);
    let mut hasher = Sha256::new();
    for part in [
        finding.fingerprint.as_deref().unwrap_or(""),
        finding.rule_id.as_str(),
        finding.file.as_str(),
        poc,
    ] {
        hasher.update(part.as_bytes());
    }
    let digest = format!("{:x}", hasher.finalize());
    let sandbox = create_sandbox_base(&options.root, &digest, &test_rel, poc)?;

    if let Some(relative) = relative_to_root(&finding.file, &options.root) {
        let source = options.root.join(&relative);
        let target = sandbox.join(&relative);
        if source.is_file() && !target.is_file() {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(&source, &target)
                .with_context(|| format!("cannot copy finding source {}", source.display()))?;
        }
    }
    Ok(sandbox)
}

fn create_sandbox_for_test(root: &Path, test_rel: &str, code: &str) -> Result<PathBuf> {
    let mut hasher = Sha256::new();
    hasher.update(root.to_string_lossy().as_bytes());
    hasher.update(test_rel.as_bytes());
    hasher.update(code.as_bytes());
    let digest = format!("{:x}", hasher.finalize());
    create_sandbox_base(root, &digest, test_rel, code)
}

fn create_sandbox_base(root: &Path, digest: &str, test_rel: &str, code: &str) -> Result<PathBuf> {
    let sandbox = std::env::temp_dir().join(format!("solguard-poc-{}", &digest[..12]));
    let _ = fs::remove_dir_all(&sandbox);
    fs::create_dir_all(sandbox.join("test")).context("cannot create PoC sandbox")?;

    for name in ["foundry.toml", "remappings.txt"] {
        let source = root.join(name);
        if source.is_file() {
            fs::copy(&source, sandbox.join(name))
                .with_context(|| format!("cannot copy {name} into PoC sandbox"))?;
        }
    }
    if !sandbox.join("foundry.toml").is_file() {
        fs::write(
            sandbox.join("foundry.toml"),
            "[profile.default]\nsrc = \"src\"\ntest = \"test\"\nlibs = [\"lib\"]\n",
        )
        .context("cannot write default foundry.toml")?;
    }

    copy_solidity_tree(root, &sandbox)?;

    let lib = root.join("lib");
    if lib.is_dir() {
        link_or_copy_dir(&lib, &sandbox.join("lib"))?;
    }

    let test_file = sandbox.join(test_rel);
    if let Some(parent) = test_file.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(&test_file, code).context("cannot write PoC test")?;
    Ok(sandbox)
}

fn copy_solidity_tree(root: &Path, sandbox: &Path) -> Result<()> {
    for entry in WalkDir::new(root).follow_links(false) {
        let entry = entry?;
        if !entry.file_type().is_file() {
            continue;
        }
        let relative = match entry.path().strip_prefix(root) {
            Ok(relative) => relative,
            Err(_) => continue,
        };
        if relative.components().any(|component| {
            component.as_os_str().to_str().is_some_and(|name| {
                matches!(
                    name,
                    "target"
                        | ".git"
                        | ".solguard-cache"
                        | "test"
                        | "tests"
                        | "script"
                        | "scripts"
                        | "lib"
                        | "node_modules"
                )
            })
        }) {
            continue;
        }
        if entry.path().extension().and_then(|value| value.to_str()) != Some("sol") {
            continue;
        }
        let target = sandbox.join(relative);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(entry.path(), &target)
            .with_context(|| format!("cannot copy {}", entry.path().display()))?;
    }
    Ok(())
}

fn relative_to_root(file: &str, root: &Path) -> Option<PathBuf> {
    let file = Path::new(file);
    file.strip_prefix(root).ok().map(Path::to_path_buf)
}

fn link_or_copy_dir(source: &Path, target: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        let output = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(target)
            .arg(source)
            .output();
        if output.is_ok_and(|output| output.status.success()) {
            return Ok(());
        }
    }
    #[cfg(unix)]
    {
        if std::os::unix::fs::symlink(source, target).is_ok() {
            return Ok(());
        }
    }
    copy_dir_all(source, target)
}

fn copy_dir_all(source: &Path, target: &Path) -> Result<()> {
    fs::create_dir_all(target)?;
    for entry in WalkDir::new(source).follow_links(false) {
        let entry = entry?;
        let relative = entry.path().strip_prefix(source)?;
        let destination = target.join(relative);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&destination)?;
        } else if entry.file_type().is_file() {
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(entry.path(), &destination)?;
        }
    }
    Ok(())
}

fn cleanup(sandbox: &Path, options: &PocVerifyOptions) {
    if !options.keep_sandbox {
        let _ = fs::remove_dir_all(sandbox);
    }
}

fn truncate(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_owned();
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n… truncated …", &text[..end])
}

#[cfg(test)]
mod tests {
    use super::{is_compile_failure, test_path, truncate, ForgeRun};
    use crate::detector::Finding;
    use solang_parser::pt::Loc;

    fn run(stdout: &str, stderr: &str, success: bool) -> ForgeRun {
        ForgeRun {
            stdout: stdout.to_owned(),
            stderr: stderr.to_owned(),
            status: None,
            timed_out: false,
        }
        .with_success(success)
    }

    impl ForgeRun {
        fn with_success(mut self, success: bool) -> Self {
            self.status = Some(if success {
                success_status()
            } else {
                failure_status()
            });
            self
        }
    }

    fn success_status() -> std::process::ExitStatus {
        #[cfg(windows)]
        {
            std::process::Command::new("cmd")
                .args(["/C", "exit", "0"])
                .status()
                .expect("status")
        }
        #[cfg(not(windows))]
        {
            std::process::Command::new("true").status().expect("status")
        }
    }

    fn failure_status() -> std::process::ExitStatus {
        #[cfg(windows)]
        {
            std::process::Command::new("cmd")
                .args(["/C", "exit", "1"])
                .status()
                .expect("status")
        }
        #[cfg(not(windows))]
        {
            std::process::Command::new("false")
                .status()
                .expect("status")
        }
    }

    #[test]
    fn classifies_compiler_and_test_failures() {
        assert!(is_compile_failure(&run(
            "",
            "Compiler run failed:\nError (1234): ParserError: expected ';'",
            false
        )));
        assert!(!is_compile_failure(&run(
            "[FAIL. Reason: assertion failed]",
            "",
            false
        )));
        assert!(!is_compile_failure(&run("[PASS] testExploit()", "", true)));
    }

    #[test]
    fn truncates_on_utf8_boundary() {
        let text = "a".repeat(20) + "😀";
        let cut = truncate(&text, 21);
        assert!(cut.contains("truncated"));
        assert!(cut.is_char_boundary(cut.len() - "… truncated …".len()));
    }

    #[test]
    fn creates_isolated_sandbox_with_sources_and_test() {
        let root =
            std::env::temp_dir().join(format!("solguard-poc-sandbox-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("src")).expect("src");
        std::fs::create_dir_all(root.join("lib")).expect("lib");
        std::fs::write(
            root.join("foundry.toml"),
            "[profile.default]\nsrc = \"src\"\ntest = \"test\"\nlibs = [\"lib\"]\n",
        )
        .expect("foundry");
        std::fs::write(root.join("remappings.txt"), "").expect("remappings");
        let source = "pragma solidity ^0.8.20; contract Vault { uint256 public x; }";
        std::fs::write(root.join("src/Vault.sol"), source).expect("vault");
        std::fs::write(root.join("lib/Lib.sol"), "pragma solidity ^0.8.20;").expect("lib file");

        let finding = Finding::new(
            "SOL-104",
            "test",
            crate::detector::Severity::High,
            "test",
            "test",
            Loc::default(),
            source,
        )
        .with_file(&root.join("src/Vault.sol"));
        let poc =
            "pragma solidity ^0.8.20; contract ExploitTest { function testExploit() public {} }";
        let options = super::PocVerifyOptions {
            root: root.clone(),
            ..super::PocVerifyOptions::default()
        };

        let sandbox = super::create_sandbox(&finding, poc, &options).expect("sandbox");
        assert!(sandbox.join("foundry.toml").is_file());
        assert!(sandbox.join("src/Vault.sol").is_file());
        assert!(sandbox.join("lib/Lib.sol").is_file());
        assert!(sandbox.join("test/SolGuardPoC_SOL-104.t.sol").is_file());
        let _ = std::fs::remove_dir_all(&sandbox);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn builds_rule_scoped_test_path() {
        let finding = Finding::new(
            "SOL-104",
            "test",
            crate::detector::Severity::High,
            "test",
            "test",
            Loc::default(),
            "",
        );
        assert_eq!(test_path(&finding), "test/SolGuardPoC_SOL-104.t.sol");
    }

    #[test]
    fn sanitizes_mcp_test_names() {
        assert_eq!(
            super::mcp_test_path("ExploitTest"),
            "test/ExploitTest.t.sol"
        );
        assert_eq!(
            super::mcp_test_path("ExploitTest.t.sol"),
            "test/ExploitTest.t.sol"
        );
        assert_eq!(
            super::mcp_test_path("../evil name"),
            "test/___evil_name.t.sol"
        );
    }

    #[test]
    fn parses_forge_gas_from_pass_and_fail_lines() {
        let output = "[PASS] testExploit() (gas: 123456)\n[FAIL. Reason: nope] testX() (gas: 7)";
        assert_eq!(super::parse_gas(output), Some(123456));
        assert_eq!(super::parse_gas("no gas here"), None);
    }
}
