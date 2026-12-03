# Centurion Python suite

Centurion is the knowledge/RAG and stateful-fuzzing layer that complements the
Rust `solguard` scanner. It is stdlib-first; only the optional BGE-M3 index
needs `FlagEmbedding` or `sentence-transformers` and `numpy`.

## Quick start

```powershell
python -m vuln_forge classify path/to/project
python -m vuln_forge scan-low-level path/to/project --json
python -m vuln_forge invariants test/centurion --archetype uniswap_v4_hook --contract MyHook
python -m vuln_forge audit path/to/project --target 0x... --rpc-url $RPC_URL --fork-block 21000000
python -m vuln_forge triage --platform sherlock --chain Base --profit 1000 --capital 100 --loss 2000 --tvl 100000
python -m vuln_forge workbench --path . --port 8787
python -m unittest tests.test_vuln_forge -v
python -m pytest tests/test_triage_calibrator.py tests/test_vertical_classifier.py -q
```

## Modules

| Module | Purpose |
| --- | --- |
| `core/vertical_classifier.py` | Scores ten archetypes: Uniswap v4 Hook, Intent/ERC-7683, ERC-4626/Lending/Stablecoin, RWA, Perp DEX, LRT/Staking/DAO, Bridge, L2, ERC-4337/EIP-7702, ZK Verifier. Returns the matched invariant package and signals. |
| `core/low_level_scanner.py` | Detects compiler/EVM traps: TSTORE poison, Yul memory overwrite/spill, EIP-7702 `extcodesize`, unbounded `.call`/returndata, SELFDESTRUCT, assembly narrowing, `sdiv(min,-1)`, `abi.encodePacked`, modifier return, L2 alias/sequencer/block-number and ERC-4337 packing. |
| `core/orchestrator.py` | Five-step closed loop: static+tools, classifier/KB, forge refutation of six stress patterns, Halmos edge cases, platform calibration. |
| `core/triage_calibrator.py` | Immunefi v2.3 / Sherlock / Code4rena judge rules: ROI, dust, principal-vs-yield, OOS, private mempool and mandatory PoC gate. |
| `core/execution.py` | Slither/Aderyn/Forge/Halmos adapters with graceful skip when a tool is absent. |
| `api/workbench.py` | Stdlib HTTP workbench (`/health`, `/audit`, `/triage`, `/poc`, `/last`) and programmatic facade. |
| `api/static/index.html` | Centurion UI with platform/chain selectors and judge-verdict cards. |
| `generators/defihacklabs_poc.py` | Fork-isolated `CenturionAttack.t.sol` + `EXPORTED_REPORT.md` with labels, minimal capital, Balancer/Aave/Uniswap V3 flash-loan helpers and impact assertions. |
| `core/invariant_gen.py` | Re-exports the six-class `InvariantSuiteBuilder`. |
| `generators/foundry_suite_gen.py` | Writes `CenturionHandler.sol`, `CenturionInvariant.t.sol` and `[profile.centurion_fuzz]`; includes actor rotation, ghosts, `afterInvariant` and `echidna_maximize_profit`. |
| `generators/medusa_runner.py` | Builds/writes an optimization-enabled Medusa config and optional command. |
| `generators/halmos_runner.py` | Sets `--loop max_array_len + 2`, solver timeout and documents manual review for rounding helpers. |
| `generators/certora_runner.py` | Runs Certora with `-optimisticSummary false` and explicit loop unroll. |
| `templates/mocks/WeirdERC20Suite.sol` | Fee-on-transfer, rebasing, no-return, false-return, blocklist, pausable, approval-race, zero-revert, low/high decimal, transfer-less-than-max and bytes32-metadata mocks. |

## Knowledge base

`vuln_db/raw/kb_2026/` contains 147 cards with the five required attributes.
Build the BGE-M3 + Symbol-Grounded index with:

```powershell
python scripts/rank_vectors.py --build
python scripts/rank_vectors.py --query "Cetus checked_shlw" --top-k 5
```

The six invariant classes are always emitted: solvency, conservation,
roundtrip, share/BPT monotonicity, state consistency/order independence and
weak callback-safe invariants for read-only reentrancy.

## Notes

- The closed-loop audit only exports a final PoC after a hypothesis is confirmed by execution and passes the platform calibration gate. Without `forge`/`halmos` it returns `inconclusive`/`static_only` rather than claiming a finding.
- `core/orchestrator.py` loads all 40 Perp DEX KB checks for perp projects and the relevant hook/intent/lending/RWA slice for other archetypes.
- Generated Foundry files are templates: replace `vm.deployCode` paths and the
  typed `TODO` handler calls with the target interface before running.
- `low_level_scanner` is heuristic by design; confirm findings with the Rust
  semantic detectors and Foundry tests.
- No Python package installation is required when commands run from the
  repository root.
