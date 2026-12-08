mod ai;
mod ast;
mod config;
mod detector;
mod detectors;
mod engine;
mod fuzz;
mod git;
mod init;
mod lsp;
mod mcp;
mod onchain;
mod poc_runner;
mod reporter;
mod scope;
mod sema;
mod server;
mod source;
mod surface;
mod taint;
mod upgrade;
mod vsix;
mod workspace;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use colored::Colorize;

use crate::ai::{AiOptions, AiProvider};
use crate::config::Profile;
use crate::detector::{Confidence, Severity};
use crate::engine::{ScanConfig, ScanOutput};

#[derive(Debug, Parser)]
#[command(
    name = "solguard",
    bin_name = "solguard",
    version,
    about = "Semantic Solidity auditor, on-chain scanner and interactive studio",
    after_help = "Examples:\n  solguard scan test.sol\n  solguard scan . --format json\n  solguard scan . --include-libs --include-tests\n  solguard scan . --git-diff origin/main\n  solguard scan . --ai-poc --verify-poc\n  solguard scan . --fail-on high\n  solguard scan-address 0x... --chain base\n  solguard surface . --format json\n  solguard fuzz-gen src/Vault.sol --out test/invariants\n  solguard diff-upgrade VaultV1.sol VaultV2.sol\n  solguard diff-upgrade --from main:src/Vault.sol --to HEAD:src/Vault.sol\n  solguard serve --port 8080\n  solguard mcp --root .\n  solguard init all\n  solguard package-vsix"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Scan a Solidity file or a Foundry/Hardhat workspace
    Scan(ScanArgs),
    /// Fetch a verified contract from Sourcify/Etherscan and scan it
    ScanAddress(ScanAddressArgs),
    /// Build a semantic attack-surface map (state, value flow, access control)
    Surface(SurfaceArgs),
    /// Generate Foundry handler and invariant templates for a contract
    FuzzGen(FuzzGenArgs),
    /// Compare two contract versions for storage, gap and authorization regressions
    DiffUpgrade(DiffUpgradeArgs),
    /// Start SolGuard Studio (local web UI)
    Serve(ServeArgs),
    /// Start the JSON-RPC Language Server on stdin/stdout
    Lsp,
    /// Start the Model Context Protocol server on stdin/stdout
    Mcp(McpArgs),
    /// Configure SolGuard for OpenCode, Gemini CLI, Antigravity or git hooks
    Init(InitArgs),
    /// Build a VSIX package for the VS Code extension
    PackageVsix(PackageVsixArgs),
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// Path to a .sol file or a project directory
    #[arg(value_name = "PATH")]
    path: PathBuf,

    /// Include lib/ and node_modules/ Solidity files in the report
    #[arg(long)]
    include_libs: bool,

    /// Include test/ and script/ files (*.t.sol, *.s.sol) in the report
    #[arg(long)]
    include_tests: bool,

    /// Only report findings on lines changed since this git revision
    #[arg(long, value_name = "REV")]
    git_diff: Option<String>,

    /// Strict contest scope: relative .sol paths listed in this file
    #[arg(long, value_name = "FILE")]
    scope_file: Option<PathBuf>,

    #[command(flatten)]
    common: CommonScanArgs,
}

#[derive(Debug, Args)]
struct ScanAddressArgs {
    /// Verified contract address (0x...)
    #[arg(value_name = "ADDRESS")]
    address: String,

    /// Chain id or alias: ethereum/1, arbitrum/42161, base/8453, bsc/56, optimism/10, polygon/137
    #[arg(long, default_value = "1")]
    chain: String,

    #[command(flatten)]
    common: CommonScanArgs,
}

#[derive(Debug, Args)]
struct SurfaceArgs {
    /// Path to a .sol file or a project directory
    #[arg(value_name = "PATH")]
    path: PathBuf,

    /// Only include this contract
    #[arg(long, value_name = "NAME")]
    contract: Option<String>,

    /// Strict contest scope: relative .sol paths listed in this file
    #[arg(long, value_name = "FILE")]
    scope_file: Option<PathBuf>,

    /// Output format
    #[arg(long, value_enum, default_value = "json")]
    format: SurfaceFormat,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SurfaceFormat {
    Json,
    Markdown,
}

#[derive(Debug, Args)]
struct FuzzGenArgs {
    /// Contract name, .sol file or project directory
    #[arg(value_name = "CONTRACT_OR_FILE")]
    target: String,

    /// Contract to use when the target contains multiple contracts
    #[arg(long, value_name = "NAME")]
    contract: Option<String>,

    /// Output directory for Handler.t.sol and Invariant.t.sol
    #[arg(long, default_value = "test/invariants", value_name = "DIR")]
    out: PathBuf,
}

#[derive(Debug, Args)]
struct DiffUpgradeArgs {
    /// Old file or revision:path specification
    #[arg(value_name = "OLD")]
    old: Option<String>,

    /// New file or revision:path specification
    #[arg(value_name = "NEW")]
    new: Option<String>,

    /// Old git revision and path, for example main:src/Vault.sol
    #[arg(long, value_name = "SPEC")]
    from: Option<String>,

    /// New git revision and path, for example HEAD:src/Vault.sol
    #[arg(long, value_name = "SPEC")]
    to: Option<String>,

    /// Contract name when a file contains multiple contracts
    #[arg(long, value_name = "NAME")]
    contract: Option<String>,

    /// Output format
    #[arg(short, long, value_enum)]
    format: Option<DiffFormat>,

    /// Shorthand for --format json
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum DiffFormat {
    Pretty,
    Json,
    Markdown,
}

#[derive(Debug, Args)]
struct ServeArgs {
    /// Local HTTP port for SolGuard Studio
    #[arg(long, default_value_t = 8080)]
    port: u16,
}

#[derive(Debug, Args)]
struct McpArgs {
    /// Project root used to resolve relative tool paths
    #[arg(long, value_name = "PATH")]
    root: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct InitArgs {
    /// Client or hook to configure
    #[arg(value_enum, value_name = "TARGET")]
    target: crate::init::InitTarget,

    /// Write OpenCode/Gemini/Antigravity config to the user-level location
    #[arg(long)]
    global: bool,
}

#[derive(Debug, Args)]
struct PackageVsixArgs {
    /// Directory containing the VS Code extension manifest and payload
    #[arg(long, default_value = "editors/vscode")]
    source: PathBuf,

    /// Output path (defaults to solguard-<version>.vsix)
    #[arg(long)]
    output: Option<PathBuf>,
}

#[derive(Debug, Args, Clone)]
struct CommonScanArgs {
    /// Output format
    #[arg(short, long, value_enum, default_value = "pretty")]
    format: OutputFormat,

    /// Only report findings at or above this severity (overrides solguard.toml)
    #[arg(long, value_enum)]
    min_severity: Option<Severity>,

    /// Only report findings at or above this confidence
    #[arg(long, value_enum)]
    min_confidence: Option<Confidence>,

    /// Built-in preset: ci (high/high), default (medium/medium), audit (low/low)
    #[arg(long, value_enum)]
    profile: Option<Profile>,

    /// Exit with code 1 only for findings at or above this severity
    #[arg(long, value_enum)]
    fail_on: Option<FailOn>,

    /// Suppress findings recorded in an existing baseline file
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,

    /// Save all current findings as a baseline file
    #[arg(long, value_name = "FILE")]
    save_baseline: Option<PathBuf>,

    /// Verify each finding with the DeepSeek API
    #[arg(long)]
    ai_verify: bool,

    /// Ask the model to hunt for complex economic/logic bugs
    #[arg(long)]
    ai_deep: bool,

    /// Generate unified-diff patches for findings
    #[arg(long)]
    ai_fix: bool,

    /// Generate Foundry exploit tests for Critical/High findings
    #[arg(long)]
    ai_poc: bool,

    /// AI provider: deepseek, gemini, ollama, or custom
    #[arg(long, value_enum)]
    ai_provider: Option<AiProvider>,

    /// Model name (provider default when omitted)
    #[arg(long)]
    ai_model: Option<String>,

    /// Show findings rejected by AI verification
    #[arg(long)]
    show_filtered: bool,

    /// Ignore cached AI responses and refresh them
    #[arg(long)]
    no_ai_cache: bool,

    /// Run forge test against generated or cached Foundry PoCs
    #[arg(long)]
    verify_poc: bool,

    /// Keep only findings whose PoC passed forge test
    #[arg(long)]
    only_verified_poc: bool,

    /// Optional RPC URL for fork-mode PoC verification
    #[arg(long, value_name = "RPC_URL")]
    fork_url: Option<String>,
}

impl CommonScanArgs {
    fn config(&self, include_libs: bool, include_tests: bool) -> ScanConfig {
        ScanConfig {
            min_severity: self.min_severity,
            min_confidence: self.min_confidence,
            profile: self.profile,
            include_libs,
            include_tests,
            baseline: self.baseline.clone(),
            save_baseline: self.save_baseline.clone(),
            git_diff: None,
            scope: None,
            verify_poc: self.verify_poc || self.only_verified_poc,
            only_verified_poc: self.only_verified_poc,
            fork_url: self.fork_url.clone(),
            ai: AiOptions {
                verify: self.ai_verify,
                deep: self.ai_deep,
                fix: self.ai_fix,
                poc: self.ai_poc,
                provider: self.ai_provider,
                base_url: None,
                model: self.ai_model.clone().unwrap_or_default(),
                show_filtered: self.show_filtered,
                cache: !self.no_ai_cache,
                cache_root: None,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Pretty,
    Json,
    Sarif,
    Markdown,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum FailOn {
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl FailOn {
    fn severity(self) -> Option<Severity> {
        match self {
            Self::None => None,
            Self::Low => Some(Severity::Low),
            Self::Medium => Some(Severity::Medium),
            Self::High => Some(Severity::High),
            Self::Critical => Some(Severity::Critical),
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match run(cli) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{} {error:#}", "error:".red().bold());
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Command::Scan(args) => {
            let target = args.path.display().to_string();
            let mut config = args.common.config(args.include_libs, args.include_tests);
            config.git_diff = args.git_diff;
            if let Some(scope_file) = &args.scope_file {
                let root = config::root_for(&args.path);
                config.scope = Some(scope::Scope::from_file(scope_file, &root)?);
            }
            let output = engine::scan_workspace(&args.path, &config)?;
            finish(
                output,
                args.common.format,
                Some(target),
                args.common.fail_on,
            )
        }
        Command::ScanAddress(args) => {
            let config = args.common.config(true, true);
            let scan = onchain::scan_address(&args.address, &args.chain, &config)?;
            let target = format!(
                "{} on chain {} via {}",
                scan.address, scan.chain_id, scan.source
            );
            eprintln!(
                "{} {} on chain {} via {}",
                "onchain".bold().cyan(),
                scan.address,
                scan.chain_id,
                scan.source
            );
            finish(
                scan.output,
                args.common.format,
                Some(target),
                args.common.fail_on,
            )
        }
        Command::Surface(args) => {
            let scope = args
                .scope_file
                .as_ref()
                .map(|scope_file| {
                    scope::Scope::from_file(scope_file, &config::root_for(&args.path))
                })
                .transpose()?;
            let report =
                surface::analyze_with_scope(&args.path, args.contract.as_deref(), scope.as_ref())?;
            match args.format {
                SurfaceFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                }
                SurfaceFormat::Markdown => print!("{}", surface::render_markdown(&report)),
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::FuzzGen(args) => {
            let harness = fuzz::generate(&args.target, args.contract.as_deref(), &args.out)?;
            println!(
                "{} {} -> {}",
                "fuzz-gen".bold().cyan(),
                harness.contract,
                harness.out_dir.display()
            );
            println!("  handler:   {}", harness.handler_path.display());
            println!("  invariant: {}", harness.invariant_path.display());
            println!(
                "  functions: {}  state tokens: {}",
                harness.functions.len(),
                harness.state_tokens.len()
            );
            if !harness.skipped_functions.is_empty() {
                eprintln!(
                    "{} skipped {} function(s) with unsupported parameter types",
                    "warning:".yellow().bold(),
                    harness.skipped_functions.len()
                );
                for skipped in &harness.skipped_functions {
                    eprintln!("  - {skipped}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::DiffUpgrade(args) => {
            let (old, new) = match (&args.old, &args.new, &args.from, &args.to) {
                (Some(old), Some(new), None, None) => (old.clone(), new.clone()),
                (None, None, Some(from), Some(to)) => (from.clone(), to.clone()),
                _ => anyhow::bail!("provide two files (`OLD NEW`) or both `--from` and `--to`"),
            };
            let cwd = std::env::current_dir().context("cannot determine current directory")?;
            let report = upgrade::compare_specs(&old, &new, args.contract.as_deref(), &cwd)?;
            let format = if args.json {
                DiffFormat::Json
            } else {
                args.format.unwrap_or(DiffFormat::Pretty)
            };
            match format {
                DiffFormat::Pretty => print!("{}", upgrade::format_pretty(&report)),
                DiffFormat::Json => println!("{}", serde_json::to_string_pretty(&report)?),
                DiffFormat::Markdown => print!("{}", upgrade::format_markdown(&report)),
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Serve(args) => server::run(args.port).map(|()| ExitCode::SUCCESS),
        Command::Lsp => lsp::run().map(|()| ExitCode::SUCCESS),
        Command::Mcp(args) => mcp::run(args.root).map(|()| ExitCode::SUCCESS),
        Command::Init(args) => init::run(args.target, args.global).map(|()| ExitCode::SUCCESS),
        Command::PackageVsix(args) => {
            let path = vsix::package(&args.source, args.output.as_deref())?;
            println!("{}", path.display());
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn finish(
    output: ScanOutput,
    format: OutputFormat,
    target: Option<String>,
    fail_on: Option<FailOn>,
) -> Result<ExitCode> {
    let profile = output.profile;
    let summary = output.summary;
    let elapsed = Duration::from_secs_f64(output.elapsed_ms / 1000.0);

    match format {
        OutputFormat::Pretty => {
            reporter::print_pretty(&output.scanned, &summary, &output.detectors, elapsed)?
        }
        OutputFormat::Json => reporter::print_json(&output.scanned, &summary, Some(&output.root))?,
        OutputFormat::Sarif => {
            reporter::print_sarif(&output.scanned, &output.detectors, &output.root)?
        }
        OutputFormat::Markdown => reporter::print_markdown(
            &output.scanned,
            &summary,
            elapsed,
            target.as_deref(),
            Some(&output.root),
        )?,
    }

    let fail = match fail_on.or_else(|| (profile == Profile::Ci).then_some(FailOn::High)) {
        None => summary.total > 0,
        Some(FailOn::None) => false,
        Some(flag) => flag
            .severity()
            .is_some_and(|severity| summary.has_at_least(severity)),
    };

    Ok(if fail {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}
