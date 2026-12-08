# solguard

[![SolGuard Security Scan](https://github.com/andrey19032005ok-spec/solguard/actions/workflows/solguard-action.yml/badge.svg?branch=main)](https://github.com/andrey19032005ok-spec/solguard/actions/workflows/solguard-action.yml)

Semantic static analyzer for Solidity, written in Rust. It parses source with
`solang-parser` (no `solc` required), builds a per-file semantic model plus a
workspace-wide call graph with internal, cross-contract and external edges,
resolves Foundry/Hardhat imports and inheritance, and
reports findings with `ariadne`, JSON, SARIF v2.1.0, or client-ready Markdown.

## Phone access

Run Centurion from a phone on the same Wi-Fi:

```powershell
python scripts/phone_access.py
```

It prints a LAN URL with a required token and a QR code; add it to the phone's
home screen. For access outside the LAN, use `--download-tunnel` (Cloudflare
Quick Tunnel) or Tailscale. For the full project (all files, terminal, Git),
use the VS Code Tunnel:

```powershell
python scripts/phone_code.py --name solguard
# then open https://vscode.dev/tunnel/solguard
```

Details: [`PHONE_ACCESS.md`](PHONE_ACCESS.md). For an always-on VPS setup see
[`VPS_DEPLOY.md`](VPS_DEPLOY.md).

## v1.0.0 field validation (Uniswap v4-core)

On 2026-12-03 SolGuard `1.0.0` and Centurion were run against
`Uniswap/v4-core` at `bea7f6d` (46 production files). The first scan produced
3 findings: a false-critical `SOL-139` on `PoolManager` and two false-medium
`SOL-121` findings in `TickMath`. Both detector heuristics were tightened; the
final `ci`, `default` and `audit` profiles report **0 findings**. The low-level
scanner went from 62 findings (15 high) to 15 findings (**0 high**), and a live
fork run against the mainnet PoolManager finished `inconclusive` with **0
confirmed** hypotheses instead of exporting a false PoC. Full write-up:
[`FIELD_AUDIT_2026-12-03_UNISWAP_V4_CORE.md`](FIELD_AUDIT_2026-12-03_UNISWAP_V4_CORE.md).

## Field results (v0.4.0 benchmark; v1.0.8 keeps the same 28 detectors)

The 395-file benchmark below is the measured v0.4.0 baseline. The v1.0.x
release keeps the same detector registry and adds the Centurion KB/classifier,
MCP query/triage tooling, AI fork-PoC layer and local Ollama auto-detection; it
does not change the scanner's rule set for this corpus.

Control runs with `--include-libs`, no parser panics:

| Corpus | `default` (medium/medium) | `ci` (high/high) | `audit` (low/low) |
| --- | ---: | ---: | ---: |
| v0.3.0, 495 files | 27 | **1** | 28 |
| v0.4.0, 395 files | 30 | **1** | 31 |

The v0.4.0 delta is three Medium `SOL-133` findings in Uniswap v3-periphery
callback validators (`CallbackValidation.verifyCallback` without an explicit
`msg.sender` check); they are not CI-blocking. The only CI finding remains the
intentional `PermissionedPositionManager._sweep` unchecked ERC20 transfer.
The default profile is **−74%** versus the v0.2.0 baseline; the CI profile is
**−99%**. The original Stage 7.1 triage of 41 findings classified 26 as false
positives, 15 as context-dependent/trusted-call patterns, and 0 as confirmed
exploits. The 22-finding CI dump was then reduced to **1** by workspace path
hygiene, proxy-aware delegatecall handling, confidence tuning for explicit Yul
`pop(call(...))`, the local balance-snapshot rule, and the authorized
ERC6551-style executor rule. `tests/precision_gate.rs` locks all reduced
patterns in.

Stage 11.3 precision gate re-ran the 395-file corpus (`ci` = **1**, unchanged)
and the reference math libraries — OpenZeppelin `Math.sol`/`ERC4626.sol`,
Uniswap v3/v4 `FullMath.sol`/`SqrtPriceMath.sol`, Solady
`FixedPointMathLib.sol` — with **0 findings** at `ci`. The rounding fixture
`tests/cases/step11_rounding.sol` also verifies that correct `Ceil` on
withdraw/mint and `Floor` on deposit/redeem stays quiet while swapped
directions are reported.

### Benchmark (395 files)

Reproducible release benchmark on the pinned corpus in
[`benchmarks/corpus.lock.json`](benchmarks/corpus.lock.json): OpenZeppelin
contracts v5.0.2 (`contracts` + `certora`, mocks excluded), Solady v0.1.27
(`src`), Uniswap v3-periphery `24ccf01` (`contracts`, tests excluded) and
Uniswap v4-periphery `c6e4754` (`src`). Repositories are scanned separately so
duplicate contract names cannot collide in the workspace index.

Environment: Windows 11 Pro 10.0.26300, AMD Ryzen 5 6600H, 15.2 GB RAM,
`solguard 0.4.0` release build (thin LTO, stripped).

| Repository | Files | First scan | Warm scan (median) | Peak RSS | `default` | `ci` | `audit` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| OpenZeppelin v5.0.2 | 159 | 0.33 s | 0.29 s | 91.8 MB | 7 | 0 | 7 |
| Solady v0.1.27 | 114 | 0.79 s | 0.73 s | 207.4 MB | 12 | 0 | 13 |
| Uniswap v3-periphery | 53 | 0.19 s | 0.10 s | 28.1 MB | 7 | 0 | 7 |
| Uniswap v4-periphery | 69 | 0.22 s | 0.15 s | 40.2 MB | 4 | 1 | 4 |
| **Total** | **395** | **1.52 s** | **1.27 s** | **207.9 MB** | **30** | **1** | **31** |

Process startup (`--version`): cold **86.3 ms**, warm median **39.6 ms**
(5 warm runs). "First scan" is the first SolGuard run after corpus assembly;
on hosts where the OS file cache cannot be dropped it can be close to the warm
median. For a strict cold measurement pass `-DropCacheCommand` (for example
`RAMMap.exe -Es` from an elevated shell) to `scripts/benchmark.ps1`.
Timings are from one representative run and vary by a few percent.

Reproduce with:

```powershell
cargo build --release
.\scripts\benchmark.ps1 -Download -Runs 5
```

The script clones the pinned commits into `benchmarks/.cache`, assembles the
395-file corpus in `benchmarks/.corpus`, verifies the file count, measures
cold/warm startup, per-repository scan time and peak working set, and writes
`benchmarks/results.json`.

## Build and run

```powershell
cargo build
cargo run --quiet -- scan examples/demo_vulnerable.sol --format pretty
```

The release binary is `target/release/solguard` (`solguard.exe` on Windows).

Foundry/Hardhat workspace:

```powershell
cargo run --quiet -- scan . --format json
cargo run --quiet -- scan . --include-libs --include-tests
```

By default the scanner excludes `lib/`, `node_modules/`, `test/`, `tests/`,
`script/`, `*.t.sol`, and `*.s.sol` from the report. Imported libraries are
still parsed and used for inheritance even when they are not reported.

Options:

- `--format <pretty|json|sarif|markdown>` — annotated source, JSON, SARIF
  v2.1.0, or a client-ready audit report.
- `--min-severity <low|medium|high|critical>` — hide lower-severity findings.
- `--min-confidence <low|medium|high>` — hide lower-confidence findings.
- `--profile <ci|default|audit>` — preset: CI (high/high), default
  (medium/medium), audit (low/low); without a flag or config, `default`
  applies.
- `--fail-on <low|medium|high|critical|none>` — exit with code 1 only for
  findings at or above this severity (default: any finding; `ci` profile
  defaults to `high`).
- `--include-libs` — include `lib/` and `node_modules/` files in the report.
- `--include-tests` — include test/script files.
- `--git-diff <REV>` — report only findings whose primary or related span
  touches a line changed by `git diff <REV>` (see below).
- `--save-baseline <FILE>` — save current findings as a baseline.
- `--baseline <FILE>` — hide findings already present in a baseline.
- `--ai-verify`, `--ai-deep`, `--ai-fix`, `--ai-poc`, `--ai-provider`,
  `--ai-model`,
  `--show-filtered`, `--no-ai-cache` — optional DeepSeek hybrid audit (see below).
- `--verify-poc` — run `forge test` against generated or cached Foundry PoCs.
- `--only-verified-poc` — keep only findings whose PoC passed `forge test`.
- `--fork-url <RPC_URL>` — optional fork RPC for PoC verification.

Exit codes: `0` clean (or below `--fail-on`), `1` findings at/above the
threshold, `2` analysis/AI error. Without `--fail-on`, any finding returns 1.

## Configuration and baseline

`solguard.toml` is discovered from the project root:

```toml
profile = "default"
min_severity = "medium"
min_confidence = "medium"
disabled_rules = ["SOL-104"]
exclude_paths = ["src/mocks", "test"]
remappings = ["@oz/=lib/openzeppelin-contracts/"]
```

CLI `--min-severity` overrides the config. Excluded paths are not reported but
imports are still parsed for inheritance.

Baseline fingerprints use rule id, workspace-relative path, contract/function and
a normalized source line. Line numbers and byte offsets are deliberately absent,
so adding blank lines or moving code above a finding does not resurrect it:

```powershell
cargo run --quiet -- scan . --save-baseline solguard-baseline.json
cargo run --quiet -- scan . --baseline solguard-baseline.json
```

## Incremental PR scans (`--git-diff`)

`--git-diff <REV>` keeps the full semantic model — imports, inheritance,
modifiers and cross-file calls are still resolved for every file — and filters
the findings only after detection. It runs:

```text
git -C <project> rev-parse --show-toplevel
git -C <git-root> diff --unified=0 --no-color --no-ext-diff <REV>
```

Only findings whose primary span (`line..=end_line`) or a related span (for
example the state write in SOL-107) intersects a changed range survive. Hunks
that only delete lines contribute no range, so removing dead code does not
resurrect old findings on neighbouring lines. `A..B` and `A...B` revisions work
because they are passed to `git diff` unchanged.

```powershell
# Local: uncommitted changes and staged files versus HEAD
cargo run --quiet -- scan . --git-diff HEAD

# Pull request: everything the branch adds versus its merge base
cargo run --quiet -- scan . --git-diff origin/main...HEAD --fail-on high
```

A missing git binary, a directory outside a repository, or an unknown revision
exits with code `2`; it never silently reports zero findings. Untracked files
are not part of `git diff` until they are staged.

## On-chain contracts

```powershell
cargo run --quiet -- scan-address 0x... --chain base --format pretty
```

Chain aliases: `ethereum`/`1`, `arbitrum`/`42161`, `base`/`8453`,
`bsc`/`56`, `optimism`/`10`, `polygon`/`137`.

Sources are fetched from Sourcify v2 first (no key), then Etherscan V2 when
`ETHERSCAN_API_KEY` is set. Multi-file trees and metadata remappings are written
to an on-chain cache workspace before the normal inheritance/Yul/AI pipeline
runs. Optional base URL overrides for private gateways/tests:
`SOURCIFY_BASE_URL`, `ETHERSCAN_BASE_URL`.

## Attack surface

```powershell
cargo run --quiet -- surface . --format markdown
cargo run --quiet -- surface . --contract Vault --format json
```

`surface` reuses the existing workspace semantic model instead of running
detectors. It returns a state-mutation matrix (readers/writers, auth modifiers,
internal write chains), external/value-flow entry points, access-control roles
and setters without visible sanity checks. This works even when all 28
detectors return zero findings. The same JSON is available over MCP as
`solguard_attack_surface`.

## Foundry Test-Harvester

When an audited repository already ships `test/**/*.t.sol` or
`script/**/*.s.sol` fixtures, Centurion reuses them instead of guessing a
constructor. It finds contracts with `setUp()`, extracts deployed state
variables (`vault`, `pool`, `token`, actors), matches the finding contract to
the variable, and generates a `CenturionAttack` that inherits the fixture and
calls `super.setUp()` when the base is virtual. If no unambiguous fixture
exists, the Stage 14.1 standalone adapter is used unchanged.

```bash
# The orchestrator runs this automatically; inspect the result in Step 1:
python -m vuln_forge audit <project> --execute
# step[0]["test_fixtures"], step[0]["attack_surface"]
```

## SolGuard Studio

```powershell
cargo run --quiet -- serve --port 8080
```

Open `http://127.0.0.1:8080`. The UI is embedded with `include_str!`; there are
no CDN assets, npm steps, or OpenSSL dependencies. It provides:

- paste / local workspace / on-chain tabs;
- severity, rule and text filters;
- split-view source with red primary and yellow secondary highlights;
- per-finding AI Verify / Generate Patch / Generate Foundry PoC actions;
- interactive SVG call-graph tab with wheel zoom, drag pan and reset, including
  dashed cross-contract edges and click-through to the target contract line;
- confidence filter (high/medium/low) and confidence badges;
- JSON, SARIF and Markdown export plus a print-ready Audit Report preview;
- REST endpoints `/api/scan/source`, `/api/scan/path`,
  `/api/scan/address`, `/api/ai/action`.

## Workspace semantics

`src/workspace.rs` finds the project root, reads `remappings.txt` and
`foundry.toml`, resolves imports through remappings and `node_modules/`, and
parses every transitive import. `AnalysisContext` receives inherited state
variables, functions, modifiers, and `using`/library metadata.

Consequences:

- `contract Vault is Ownable, ReentrancyGuard` sees `_owner`, `_status`,
  `onlyOwner`, `nonReentrant`, and inherited base functions in the call graph.
- Local declarations override inherited ones.
- Pure `using MathLib for uint256` calls such as `a.max(b)` are not external.
- `SafeERC20.safeTransfer` is treated as a real external token interaction.
- `WorkspaceIndex` resolves `receiver.fn(...)` to a concrete contract when the
  receiver has a direct contract type, when it is an interface with exactly one
  reportable implementor, or when it comes from `new Vault(...)`. Ambiguous
  tokens such as `IERC20(token).transfer(...)` stay opaque external calls.
- Cross-contract transitive effects use a `(ContractId, FuncId)` visited set, so
  Pool → Hook → Pool cycles terminate.

## Yul / inline assembly

The semantic layer walks `Statement::Assembly` and models:

- `call`, `callcode`, `staticcall`, `delegatecall` as external interactions;
- `pop(call(...))` and bare Yul calls as unchecked low-level calls;
- `delegatecall` / `selfdestruct` for SOL-105;
- `callvalue()` as `msg.value` for SOL-120;
- `sstore(...)` as a storage write for SOL-107;
- `tstore(...)`/`tload(...)` as transient storage writes/reads for SOL-107 and SOL-131.

## Taint analysis

`src/taint.rs` adds a deterministic bitmask dataflow on top of the semantic
model:

- sources: `TAINT_CALLDATA` (exposed parameters, Yul `calldataload`/
  `calldatacopy`), `TAINT_SENDER` (`msg.sender`/`caller()`), `TAINT_VALUE`
  (`msg.value`/`callvalue()`), and `TAINT_UNTRUSTED_RET` (external return data);
- assignments, arithmetic, casts, struct fields, array indexing and Yul `let`
  propagate the union of operand masks;
- function summaries record which parameters reach `return` or an external
  sink, including sinks reached through cross-contract edges;
- `require(x == msg.sender)` / constant / trusted state and
  `require(allowlisted[x])` sanitize the checked variable; `keccak256(...)`
  removes direct address control for call/delegatecall targets;
- summaries are computed to a fixed point and cycles terminate through a
  `(ContractId, FuncId)` visited set;
- SOL-105 uses taint to prove that `TAINT_CALLDATA` reaches a delegatecall
  target through helper calls; SOL-129 uses the transferFrom-specific summary
  to follow an unvalidated `from` through internal/cross-contract calls;
- SOL-136 and SOL-137 consume the arbitrary-call and cross-contract summaries.

Summaries are attached to `FunctionInfo.taint_summary`, exposed on Studio graph
nodes, and available through `WorkspaceIndex`.

## Detectors

| Rule | Detector | Severity | What it finds |
| --- | --- | --- | --- |
| SOL-105 | `unprotected-selfdestruct-or-delegatecall` | Critical | unprotected `selfdestruct`/`delegatecall` to a parameter/mutable-state/caller-controlled target, including Yul |
| SOL-107 | `reentrancy-state-change` | Critical | CEI violation: state write after an external call, directly or through the call graph; view/static calls and custom storage lock/unlock guards are ignored |
| SOL-115 | `tx-origin-authorization` | Critical | `tx.origin` in `require`/`assert`, `if`/loop conditions, or comparisons; `msg.sender == tx.origin` is routed to SOL-134 instead |
| SOL-104 | `unchecked-low-level-call` | High | ignored Solidity or Yul low-level call result; Yul precompiles and calls whose return data is observed are excluded, remaining staticcalls are Low |
| SOL-120 | `msg-value-in-loop` | High | `msg.value`/`callvalue()` in a loop or in an internal function called from a loop |
| SOL-121 | `divide-before-multiply` | Medium | integer division before multiplication, ignoring constant-only math |
| SOL-122 | `unchecked-erc20-return` | High | bare ERC20 `transfer` / `transferFrom`; native one-arg `transfer`, ERC721, `super`, Currency/WETH/V2-pair wrappers are excluded |
| SOL-123 | `weak-randomness` | Medium | block timestamp/difficulty/prevrandao/blockhash in `keccak256` or modulo |
| SOL-124 | `donation-attack-balance` | High | exact `address(this).balance` / ERC20 `balanceOf(address(this))` equality in guards |
| SOL-125 | `unsafe-ecrecover-or-replay` | High | missing zero-signer check and missing chain-id/nonce replay protection |
| SOL-126 | `unprotected-initializer` | Critical | exposed `initialize`/`init` writing state without `initializer` or boolean guard |
| SOL-127 | `missing-slippage-protection` | High | DEX swaps/deposits with `amountOutMin` / `amountOutMinimum` / `minShares` equal to zero |
| SOL-128 | `stale-oracle-price` | High | `latestRoundData()` without `updatedAt` freshness, positive `answer`, or `answeredInRound`/`roundId` checks |
| SOL-129 | `arbitrary-from-erc20` | Critical | exposed `transferFrom`/`safeTransferFrom` with `from` taken from a parameter instead of `msg.sender` |
| SOL-130 | `storage-collision-upgradeable` | Critical | upgradeable base without a final `uint256[N] private __gap`, malformed gap order, or unprotected `_authorizeUpgrade`; abstract/leaf/mock bases are skipped |
| SOL-131 | `transient-storage-not-cleared` | High | public `tstore` writes without a final zero write, leaking state across multicall calls |
| SOL-132 | `erc4626-inflation-or-rounding` | High | direct `balanceOf(address(this))` share pricing without virtual offsets, or user-favouring withdraw/redeem rounding |
| SOL-133 | `unprotected-callback-or-hook` | Critical | exposed Uniswap v3/v4, Algebra/Pancake callback or flash-loan hook with a state write/external call and no `msg.sender`/modifier/validator check |
| SOL-134 | `eip7702-broken-eoa-assumption` | High | `msg.sender == tx.origin` or `msg.sender.code.length == 0` as an EOA check; Yul `caller()`/`origin()`/`extcodesize` equivalents |
| SOL-135 | `unsafe-permit-or-infinite-deadline` | Medium | external `permit` outside `try/catch` followed by `transferFrom`/`deposit`, or `type(uint256).max` deadline passed to a swap/permit |
| SOL-136 | `arbitrary-external-call-target` | Critical | raw `target.call(data)` with both target and data derived from calldata, no whitelist/owner authorization and no fixed selector |
| SOL-137 | `cross-contract-reentrancy` | Critical | public caller without a lock calls a workspace callee that performs an external interaction, then writes its own state after the call returns |
| SOL-138 | `read-only-reentrancy` | Critical | locked write path updates state after an external call while a public price/share view reads it without a lock and is consumed cross-contract |
| SOL-139 | `delegate-storage-collision-or-uninitialized-impl` | Critical | upgradeable implementation without `_disableInitializers()`, or proxy/implementation ordinary storage at slot 0 with different names/types |
| SOL-140 | `fee-on-transfer-balance-assumption` | High | arbitrary user-supplied ERC20 `transferFrom` credited at the requested `amount` without measuring the received balance delta |
| SOL-141 | `wrong-rounding-direction` | High | upward rounding for assets/shares paid to the user or downward rounding for required inputs/burned shares; plain floor division in exact-output/mint paths |
| SOL-142 | `asymmetric-scaling-or-decimal-truncation` | High | down-scaling decimals before debt/burn/invariant accounting without a zero check, or floor-scaling the required input of an exact-output swap |
| SOL-143 | `unchecked-zero-truncation-in-fee-or-index` | Medium | dust fee rounds to zero and bypasses protocol revenue, or a reward/index increment truncates to zero while the timestamp still advances |

## Inline suppressions

```solidity
// solguard-disable-next-line SOL-104
recipient.send(1 ether);

// solguard-disable-next-line
recipient.send(1 ether);
```

The directive applies to the next physical line. Without rule ids it suppresses
everything on that line.

## SARIF and audit reports

```powershell
cargo run --quiet -- scan . --format sarif > results.sarif
cargo run --quiet -- scan . --format markdown > audit-report.md
```

SARIF contains rules, precise regions, severity levels, confidence in
`properties.precision`, and related locations for multi-span findings. The
Markdown report includes an executive summary, severity distribution, confidence,
audited files, call chains, code context, recommendations, and any DeepSeek
verdict/patch/PoC. SolGuard Studio renders the same report as a print-ready HTML
preview and exports Markdown/JSON/SARIF.

## LSP and VS Code

```powershell
cargo run --quiet -- lsp
```

The language server speaks JSON-RPC 2.0 over stdin/stdout with `Content-Length`
framing. It builds one workspace per `rootUri`/`workspaceFolders` entry, resolves
`solguard.toml`, `foundry.toml` and `remappings.txt` the same way the CLI does,
and keeps an in-memory overlay for open/unsaved buffers. Each workspace has its
own config, remappings and AST cache; for a file inside a monorepo package, the
nearest parent root wins and a nested project root is discovered on open. Import
resolution checks the overlay before the filesystem.

Library ASTs under `lib/` and `node_modules/` are parsed once at startup and
reused; `didChange` reparses the active buffer and rebuilds only its import
chain. Diagnostics are published on open/change/save (including
`relatedInformation`), with preferred code actions: replace `tx.origin` with
`msg.sender` for SOL-115, wrap `transfer`/`transferFrom`/`send` in `require(...)`
for SOL-122/SOL-104, and a fallback `// solguard-disable-next-line <RULE_ID>`
suppression action. `workspace/didChangeWatchedFiles`
reloads configuration and re-analysis without restarting the server when
`solguard.toml`, `foundry.toml` or `remappings.txt` changes.

A dependency-free VS Code extension lives in `editors/vscode/`. Open it in VS
Code, press F5, and set `solguard.executable` to the built `solguard` binary.
`solguard.args` passes extra flags before the `lsp` subcommand, and
`solguard.enableRelatedInformation` toggles secondary spans.

## Invariant harness generation

```powershell
solguard fuzz-gen src/Vault.sol --contract Vault --out test/invariants
```

`fuzz-gen` accepts a contract name, a `.sol` file or a project directory. It
uses the semantic model to select every public/external state-changing
function, then writes `Handler.t.sol` and `Invariant.t.sol` into the output
directory (default `test/invariants`). The generated contracts are named after
the target (`VaultHandler`/`VaultInvariant`) so several harnesses can coexist in
different directories:

- handler arguments are clamped with Foundry `bound(...)`, with realistic
  1e30/1e30 amount ranges and a 1 ETH `msg.value` cap;
- role-gated functions run behind `vm.prank(owner)`, with the owner resolved
  from `owner()`/`admin()`/`governance()` getters or a public state variable;
- payable functions receive value from the handler's pre-funded balance;
- `ghost_calls`, `ghost_deposits`, `ghost_withdrawals` and `ghost_other` track
  handler activity;
- ERC20-like state variables are discovered as state tokens and exposed to the
  invariant contract;
- the invariant template checks target code, token code and ghost accounting,
  with commented protocol-specific solvency formulas ready to enable.

Functions with structs or other parameters that cannot be constructed safely
are listed in the handler as `// skipped:` comments (and on stderr) so the
auditor can add a manual wrapper. The generated files parse without errors and
target Foundry projects with `forge-std`; `forge` is required to compile and
run the invariants.

## Upgrade diff (`diff-upgrade`)

```powershell
solguard diff-upgrade VaultV1.sol VaultV2.sol --contract Vault
solguard diff-upgrade --from main:src/Vault.sol --to HEAD:src/Vault.sol --format json
```

The command accepts two Solidity files or two `revision:path` git
specifications. It builds both C3 storage layouts and reports:

- `STORAGE_COLLISION` — a storage variable was removed, changed type, or moved
  to a different slot (including inherited base contracts);
- `GAP_MISMATCH` — a `uint256[K] private __gap` did not shrink by the number of
  slots that new fields consumed before it, or a field was added after the gap;
- `AUTH_REMOVED` — an externally callable function lost `onlyOwner`-style
  authorization or `nonReentrant`/custom storage protection;
- new public/externally callable functions and new external calls, listed as
  informational changes.

The JSON report includes the full old/new storage layouts (`slot`, `offset`,
`slots`, `gap_size`), findings, summaries, new functions and new calls. Pretty
and Markdown output are available with `--format pretty|markdown`; `--json` is
a shorthand for `--format json`. A successful analysis exits with code 0 even
when findings are present, so CI can decide whether to block.

## MCP server

```powershell
solguard mcp --root .
```

The MCP server uses the standard stdio transport: newline-delimited JSON-RPC
2.0 on stdin/stdout, with diagnostics on stderr. It reports protocol
`2024-11-05` and `serverInfo: {"name": "solguard", "version": "1.0.8"}`.
Lifecycle methods (`initialize`, `notifications/initialized`, `ping`,
`tools/list`, `tools/call`) are implemented without extra dependencies.

Nine tools give an AI auditor compact semantic slices instead of whole files:

| Tool | Returns |
| --- | --- |
| `solguard_scan` | Structured findings with fingerprints, primary/secondary spans and severity summary (`profile`, `min_severity`, optional `git_diff`) |
| `solguard_inspect_function` | Exact function source plus inherited modifier definitions, state reads/writes (including Yul `sstore`/`tstore`), internal/cross/external calls and the `TAINT_CALLDATA` summary |
| `solguard_call_graph` | Workspace nodes and `internal`/`cross_contract`/`external` edges, optionally filtered by contract |
| `solguard_storage_layout` | C3-ordered inherited and own state variables, `__gap` sizes, ERC-7201 markers and constant/immutable/mutable classification |
| `solguard_verify_poc` | Runs an agent-supplied Foundry test in the hardened PoC sandbox (no `--ffi`, timeout enforced) and returns pass/fail, compiler error, trace and gas used |
| `solguard_generate_fuzz_harness` | Generates a compilable handler/invariant pair with bounded inputs, role pranks, ghost accounting and state-token discovery; returns both sources and writes them to `test/invariants` |
| `solguard_diff_upgrade` | Compares two files or `revision:path` specs and returns storage collisions, gap mismatches, removed authorization, new public functions and new external calls |
| `solguard_query_kb` | Searches the 147-card Centurion KB by Symbol Grounding or BGE-M3 and optionally runs the triage judge (Immunefi/Sherlock/Cantina/Guardian/Remedy; Code4rena legacy) |
| `solguard_attack_surface` | Builds a detector-independent attack-surface map: state mutation matrix, external/value-flow entry points, access-control roles and setters without visible sanity checks |

The server also exposes MCP prompts `audit-workspace`, `prove-finding` and
`review-pr-diff`, plus the on-demand resource `solguard://rules` containing all
28 rules with severity and fix examples. `initialize` advertises
`capabilities.prompts`, `capabilities.resources` and `capabilities.tools`.

### One-command setup

```powershell
solguard init opencode
solguard init gemini
solguard init antigravity
solguard init pre-commit
solguard init all
```

Each command reads the existing client JSON, preserves every other setting,
and adds or updates only the `solguard` entry:

- **OpenCode** — `opencode.json`, `AGENTS.md`, and
  `.opencode/commands/audit.md` / `poc.md`.
- **Gemini CLI** — `.gemini/settings.json` and a `GEMINI.md` security section.
- **Antigravity** — `.agent/mcp_config.json` plus the SDK-compatible
  `.agents/mcp_config.json`, `.agent/rules/solguard-security.md` and
  `.agent/workflows/solidity-audit.md`. If `antigravity`/`agy` is on `PATH`,
  the command prints the VSIX install command (set `SOLGUARD_INSTALL_VSIX=1`
  to attempt it).
- **pre-commit** — preserves any existing hook and adds
  `solguard scan . --git-diff HEAD --profile ci --fail-on high`.

`--global` writes the OpenCode/Gemini/Antigravity MCP config under the user
profile instead of the project. `init all` configures the project-only
OpenCode, Gemini, Antigravity and pre-commit setup in one call.

### Connect in 10 seconds

Install the binary so `solguard` is on `PATH`:

```powershell
cargo install --path .
```

Then add this to the client's MCP configuration:

```json
{
  "mcpServers": {
    "solguard": {
      "command": "solguard",
      "args": ["mcp"]
    }
  }
}
```

Restart the client and ask it to run `solguard_scan` on the project.

Config locations:

- **Claude Desktop** — `claude_desktop_config.json`
  (Windows: `%APPDATA%\Claude\claude_desktop_config.json`;
  macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`).
- **Claude Code** — `.mcp.json` in the project root, or `claude mcp add`.
- **Cursor** — `.cursor/mcp.json` in the project (or `~/.cursor/mcp.json`).

`command` must resolve on `PATH`; use an absolute binary path if needed. The
server defaults to the client's working directory; add
`--root /path/to/project` only when the client starts elsewhere.

> **Use code with caution.** Findings and generated PoCs are hypotheses, not a
> substitute for a manual audit.

## GitHub Action

Live release: <https://github.com/andrey19032005ok-spec/solguard/releases/tag/v1.0.8>.
The composite action in `action.yml` downloads the matching release archive
(verifying `SHA256SUMS`), scans the target, uploads SARIF to GitHub Code
Scanning, and only then fails the job when findings reach `fail_on`:

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0
  - uses: owner/solguard@v1
    with:
      path: .
      profile: default
      fail_on: high
      sarif_file: solguard.sarif
      diff_base: ${{ github.event.pull_request.base.sha }}
```

`diff_base` is empty by default (full scan). When set, the action passes
`--git-diff "$diff_base"` to the analyzer, so a PR only fails on findings that
touch changed lines. Use `fetch-depth: 0` so the base SHA is available locally.

Inputs: `path` (default `.`), `profile` (default `ci`; empty disables the
preset), `min_severity` (default empty; uses the profile), `min_confidence`
(default empty; uses the profile), `fail_on` (default `high`; use `none` for
SARIF-only), `sarif_file` (default `solguard.sarif`), `version` (default
`latest`), `repository`, `diff_base` (default empty; enables `--git-diff`), and
`args` for extra `scan` flags.
`build_from_source: true` is an optional fallback that compiles the analyzer
instead of downloading a release. SARIF is always uploaded before the final
threshold check.

## Release binaries and VSIX

`.github/workflows/release.yml` runs on `v*` tags and builds archives for:

- `x86_64-unknown-linux-musl` (static Linux);
- `x86_64-pc-windows-gnu`;
- `x86_64-apple-darwin`;
- `aarch64-apple-darwin`.

It publishes `SHA256SUMS` plus `solguard-<version>.vsix`. The release body comes
from `RELEASE_NOTES_<tag>.md` (for example `RELEASE_NOTES_v1.0.8.md`). The VSIX is
assembled by the dependency-free `package-vsix` command:

```powershell
cargo run --quiet -- package-vsix --source editors/vscode --output solguard-1.0.8.vsix
```

The command writes a normal ZIP/VSIX with `[Content_Types].xml`,
`extension.vsixmanifest` and the extension payload; Node.js, npm and `vsce`
are not required. Install it with:

```powershell
code --install-extension solguard-1.0.8.vsix
```

The extension passes every VS Code workspace folder to the multi-root LSP and
supports diagnostics, related information, preferred autofixes and
`solguard-disable-next-line` quick fixes. It maps any LSP `edit.changes[uri]`
into a `vscode.WorkspaceEdit` and propagates `isPreferred`. VSIX 1.0.8 is
packaged from `editors/vscode`; the 1.0.0 build was previously validated in
VS Code 1.148.0 on a reentrancy + `tx.origin` + unchecked-call fixture:
preferred `msg.sender`/`require(...)` edits were offered with
`isPreferred: true`, and suppress actions stayed second with
`isPreferred: false`.

## Optional AI audit (DeepSeek / Gemini / Ollama)

Built-in providers:

```powershell
# DeepSeek
$env:DEEPSEEK_API_KEY = "sk-..."
# Gemini (auto-selected when GEMINI_API_KEY is set and DEEPSEEK_API_KEY is not)
$env:GEMINI_API_KEY = "..."
# Ollama: no key, fully local
```

Use `--ai-provider <deepseek|gemini|ollama|custom>` and optionally
`--ai-model <MODEL>`. The provider can also be pinned in `solguard.toml`:

```toml
[ai]
provider = "gemini"
model = "gemini-3.1-flash-lite-preview"
# base_url = "https://generativelanguage.googleapis.com/v1beta/openai"
```

Defaults:
- Gemini uses the Google AI Studio OpenAI-compatible endpoint
  (`https://generativelanguage.googleapis.com/v1beta/openai`), the
  `gemini-3.1-flash-lite-preview` model, and `GEMINI_API_KEY`.
- Ollama uses `http://127.0.0.1:11434/v1`, needs no key, probes
  `/api/tags`, and auto-selects an installed model (`centurion-deep`,
  `centurion-fast`, `qwen2.5-coder`, then `llama3.1`). Override the host with
  `SOLGUARD_OLLAMA_BASE_URL` / `OLLAMA_HOST` and the model with
  `SOLGUARD_OLLAMA_MODEL`. When no API key is set, a running Ollama daemon is
  selected automatically.
- DeepSeek keeps `https://api.deepseek.com/v1` and `deepseek-chat`.
- Custom uses `SOLGUARD_AI_BASE_URL` (or `DEEPSEEK_BASE_URL`) and optional
  `SOLGUARD_AI_API_KEY` (or `DEEPSEEK_API_KEY`).
- `SOLGUARD_AI_PROVIDER=ollama` forces the local provider even when a cloud key
  exists; `SOLGUARD_DISABLE_OLLAMA=1` disables local auto-detection.
- `SOLGUARD_GEMINI_BASE_URL` and `SOLGUARD_AI_TIMEOUT_SECS` override the
  Gemini base URL and timeout.

Probe the local model from the Python suite:

```powershell
python -m vuln_forge ai-check
python -m vuln_forge ai-check --prompt "Return exactly CENTURION_OK"
```

Then:

```powershell
cargo run --quiet -- scan . --ai-verify
cargo run --quiet -- scan . --ai-deep
cargo run --quiet -- scan examples/demo_vulnerable.sol --ai-fix
cargo run --quiet -- scan examples/demo_vulnerable.sol --ai-poc
cargo run --quiet -- scan . --ai-provider gemini --ai-verify
cargo run --quiet -- scan . --ai-provider ollama --ai-verify
```

- `--ai-verify` sends a compact function/call-graph/state context per finding,
  asks for strict JSON `{confirmed, reason}`, hides rejected findings by default,
  and marks confirmed ones `[AI: CONFIRMED]`.
- `--show-filtered` keeps rejected findings marked `[AI: FILTERED]`.
- `--ai-deep` adds economic/logic findings as `AI-LOGIC`.
- `--ai-fix` attaches and renders a unified diff.
- `--ai-poc` generates a compilable Foundry `ExploitTest` for High/Critical
  findings (when combined with `--ai-verify`, only confirmed findings).
- `--verify-poc` runs the generated or cached PoC through an isolated
  `forge test` sandbox (`--offline`, no `--ffi`, 30s default timeout from
  `SOLGUARD_FORGE_TIMEOUT_SECS`). Compiler failures get one AI repair attempt.
  Verified findings show `[POC: VERIFIED]`; failures show `[POC: UNVERIFIED]`
  with a reason. `--only-verified-poc` filters unverified findings.
- `--fork-url <RPC_URL>` switches verification from `--offline` to a fork RPC.
  Without `forge` in `PATH`, explicit `--verify-poc` exits with code `2`.
- `--ai-provider <deepseek|gemini|ollama|custom>` selects the backend; without
  it Gemini is auto-selected only when `GEMINI_API_KEY` is present and
  `DEEPSEEK_API_KEY` is absent.
- `--ai-model <MODEL>` defaults to the provider's model (`deepseek-chat`,
  `gemini-3.1-flash-lite-preview`, or `llama3.1`).
- `--ai-verify` batches findings through a bounded pool (default 4 threads,
  `SOLGUARD_AI_THREADS` to override), with `SOLGUARD_AI_TIMEOUT_SECS` and
  automatic retries for HTTP 429/5xx.
- AI responses for verify/fix/poc are cached in
  `<project>/.solguard-cache/ai.json` under
  `sha256(fingerprint + mode + model + normalized function body)`. Re-runs and
  Studio actions reuse the cache; `--no-ai-cache` forces fresh requests and
  refreshes the entries. `SOLGUARD_AI_CACHE_DIR` overrides the cache location.
- Live smoke was run through Gemini 3.1 Flash Lite's OpenAI-compatible endpoint:
  7 findings → 6 confirmed, 1 filtered, 6 patches and 1 Foundry PoC. The
  18-entry cache was reused with a dead API URL, confirming offline cache hits.

The Studio's `/api/ai/action` applies verify/fix/poc to one selected finding
without spending tokens on the whole project. The PoC card also has
`Run & Verify PoC`, a green `POC VERIFIED` badge and an expandable forge trace;
the server action reuses the same sandboxed runner. Without `--ai-*`, the scanner
is fully offline. With an AI flag but no key, it exits with a clear
`DEEPSEEK_API_KEY` instruction. HTTP uses `ureq` + `rustls` (no OpenSSL).

## Field stress

The Stage 7.1 field run (v0.2.0) covered OpenZeppelin v5, Uniswap v3/v4
periphery and Solady: 495 files, **41 findings**, no parser panics. The four
targeted noise sources fell from 98 to 21 findings (**−79%**), and overall
findings fell from 114 to 41 (**−64%**). Manual triage classified 26 as false
positives and 15 as context-dependent/trusted-call patterns; no confirmed
exploits. Stage 7.2 re-ran the same corpus with confidence profiles: **`ci` 22**,
**`default` 40**, **`audit` 41** findings. Stage 7.3 added the lexer-safe shim,
AI cache and multi-root LSP. Stage 7.4b then cleaned the CI dump from **22 to 1**
via path hygiene, proxy-aware delegatecall handling, explicit Yul-pop
confidence, balance-snapshot detection and authorized smart-account executor
confidence: final **`default` 27**, **`ci` 1**, **`audit` 28**. The remaining
CI finding is the intentional SOL-122 in
`PermissionedPositionManager._sweep` (missing SafeERC20 on
`underlying.transfer(to, balance)`).

Solang's parser reserves `instance`; the scanner applies a same-length
compatibility shim before parsing. The shim is lexer-aware: it skips line/block
comments and normal, `hex` and `unicode` string literals, so OZ/Solady sources
using `instance` as an identifier are accepted without changing byte offsets or
rewriting comments/messages.

## Centurion knowledge base and domain tools

The repository also contains the Centurion Python suite for RAG-backed audit
triage and stateful testing:

```powershell
python -m vuln_forge classify src/
python -m vuln_forge scan-low-level src/ --json
python -m vuln_forge invariants test/centurion --archetype uniswap_v4_hook --contract MyHook
python -m vuln_forge audit src/ --target 0x... --rpc-url $RPC_URL --fork-block 21000000 --ai-provider auto
python -m vuln_forge audit --address 0x... --chain mainnet --rpc-url $RPC_URL --ai-provider auto
python -m vuln_forge ai-check --prompt "Return exactly CENTURION_OK"
python -m vuln_forge triage --platform sherlock --chain Base --profit 1000 --capital 100 --loss 2000 --tvl 100000
python -m vuln_forge workbench --path . --port 8787
python scripts/centurion_demo.py
python scripts/centurion_demo.py --fixture rounding
python scripts/centurion_demo.py --fixture rounding --ai-provider ollama --ai-model qwen2.5-coder:7b-instruct-q3_K_M
python scripts/rank_vectors.py --build
python scripts/rank_vectors.py --query "read-only reentrancy oracle" --top-k 5
```

`centurion_demo.py` runs CorkHook and RoundingVault with a deterministic mock
transport by default. `--ai-provider ollama` exercises a real local model with up
to five compile/runtime repair attempts; `gemini` and `deepseek` use the same path
when their API keys are present.

`audit --ai-provider auto` links Step 1 to Step 3: every supported Critical/High
SolGuard finding is inspected with `solguard_inspect_function`, turned into a
real-ABI Foundry adapter (SOL-133/132/129/107/126/141), filled by the local model
and compile-repaired until `forge test` passes. A confirmed adapter is written as
`centurion_output/CenturionAttack.t.sol` plus `EXPORTED_REPORT.md`.

`audit --address 0x... --chain mainnet --rpc-url ...` fetches verified sources via
`solguard scan-address` (Sourcify v2, Etherscan V2 fallback), prepares a Foundry
workspace, classifies the contract and runs fork checks against the live address.

### Exploit benchmark

```powershell
python scripts/benchmark_centurion.py
python scripts/benchmark_centurion.py --no-ai
```

`benchmarks/exploits/` contains six vulnerable/safe pairs: hook sender check,
arbitrary `transferFrom`, classic reentrancy, ERC-4626 donation, rounding, and
unprotected initializer. The script reports static recall, static FPR, exploit
confirmation and safe false-confirmation; the last corpus run is
`benchmarks/exploits/results.json`.

- `vuln_db/raw/kb_2026/` — 147 structured cards with Суть, корневая причина,
  антипаттерн, метод детекции and Immunefi/C4/Sherlock mapping, covering OWASP
  SC01/03/04/05/06/07/08/09/10, signatures, all six DeFi verticals, all 40
  Guardian perp checks, 24 weird ERC-20 vectors, six edge cases and hybrid
  vectors.
- `scripts/rank_vectors.py` — BGE-M3 embeddings (`BAAI/bge-m3`) plus
  deterministic Symbol Grounding (`TSTORE`, `ERC4626`, `ERC7683`, `Permit2`,
  hook flags, ...). `--symbols-only` works offline.
- `vuln_forge/core/vertical_classifier.py` — ten archetypes: Uniswap v4 Hook,
  Intent/ERC-7683, ERC-4626/Lending/Stablecoin, RWA, Perp DEX,
  LRT/Staking/DAO, Bridge, L2, ERC-4337/EIP-7702 and ZK Verifier.
- `vuln_forge/core/low_level_scanner.py` — compiler/EVM traps: TSTORE poison,
  Yul spill/memory overwrite, EIP-7702 `extcodesize`, unbounded `.call` and
  returnbomb, SELFDESTRUCT/EIP-6780, assembly narrowing, `sdiv(min,-1)`,
  `abi.encodePacked`, modifier returns, L2 sequencer/alias/block-number and
  ERC-4337 validation packing.
- `vuln_forge/core/ai_filler.py` - Gemini/DeepSeek/Ollama fills only the marked
  `_execute` block; fork setup, flash-loan helpers and impact assertions stay
  immutable.
- `vuln_forge/core/orchestrator.py` — closed 5-step loop: SolGuard static recon,
  classifier/KB loading, deterministic/AI protocol adapters, Forge/Halmos math
  properties and the platform calibration gate.
- `vuln_forge/core/math_props.py` — real Step 4 properties
  (`convertToAssets(convertToShares(x)) <= x`, monotonicity, `mulDiv` no-leak)
  with automatic Forge fuzz fallback when Halmos is absent.
- `vuln_forge/generators/defihacklabs_poc.py` — `CenturionAttack.t.sol` and
  `EXPORTED_REPORT.md` with fork-block isolation, `vm.label` annotations,
  minimal-capital `deal`, Balancer/Aave/Uniswap V3 flash-loan helpers, impact
  assertions and the `forge -vvvv` trace command.
- `vuln_forge/api/workbench.py` — dependency-free HTTP workbench (`/audit`, `/poc`).
- `vuln_forge/core/triage_calibrator.py` - Immunefi v2.3 / Sherlock / Cantina / Guardian / Remedy verdicts; Code4rena is legacy (closed May 2026).
- `vuln_forge/api/static/index.html` — platform/chain UI with per-finding judge
  verdict badges and `EXPORTED_REPORT.md` substitution.
- `vuln_forge/generators/foundry_suite_gen.py` — six invariant classes,
  actor-rotating `CenturionHandler`, ghost accounting, optimization profit
  objective and `[profile.centurion_fuzz]` (depth 200, runs 1000).
- `vuln_forge/templates/mocks/WeirdERC20Suite.sol` — deterministic weird-token
  mocks for handlers and integration tests.

## Tests

```powershell
cargo test
cargo clippy --all-targets
cargo fmt --check
python -m unittest tests.test_vuln_forge -v
python scripts/rank_vectors.py --self-test
```

`tests/precision_gate.rs` locks in reduced real-world patterns from the field
run: Solady Yul, OpenZeppelin `ReentrancyGuard`/ERC721, a Uniswap v4
router/hook, proxy self-delegatecall, a local balance snapshot, an authorized
ERC6551-style executor, and a mocks/`ext/wake` path-hygiene tree. True negatives
must stay at zero findings at low/low; explicit Yul `pop(call(...))` and the
authorized executor must stay out of `ci` and remain Medium in `audit`.

Coverage includes semantic-model unit tests, detector tests (including native
transfer, inequality, ecrecover, initializer, slippage, oracle, arbitrary-from,
upgradeable storage, transient storage and ERC4626 negatives, read-only
reentrancy, proxy slot collisions, fee-on-transfer balance deltas, rounding
direction, decimal scaling, and dust fee/index truncation), a
Foundry workspace fixture with cross-file OpenZeppelin inheritance and Yul,
generated handler/invariant parsing and CLI/MCP fuzz-generation tests,
upgrade diffing across files and git revisions (slot shifts, gap arithmetic,
lost auth, new API surface),
SARIF and Markdown assertions, confidence profiles (`ci`/`default`/`audit`) and
`--min-confidence`, lexer-aware parser shim tests, AI response-cache reuse and
`--no-ai-cache`, multi-root LSP workspace selection, baseline line-shift tests,
config discovery tests, inline
suppressions, on-chain Sourcify/Etherscan mocks, LSP framing plus workspace/VFS
and watched-config tests, REST API tests, parser-shim tests, AI batching/429
tests, and local mock DeepSeek HTTP tests for verify/deep/fix/poc.
