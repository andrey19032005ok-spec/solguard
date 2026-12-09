# Stage Debt

Known limitations and deliberate simplifications. These are tracked, not
silently ignored.

- [Stage 17.1] [P2] `src/detectors/token_decimals_mismatch.rs` — a file that mentions `decimals(` anywhere suppresses the hard-coded-1e18 rule; a vulnerable function in a contract that also exposes its own ERC-20 metadata can be hidden.
- [Stage 17.1] [P2] `src/detectors/fee_on_transfer_inbound.rs` — rebasing detection is conservative: it needs an inbound transfer, a live `balanceOf(address(this))` read and a share/asset state write; proxy/delegatecall and struct-heavy flows are not modeled.
- [Stage 17.1] [P3] `src/detectors/erc20_approve_deadline.rs` — allowance reset tracking is function-local; an earlier zero-approve in a helper or a prior transaction is not correlated.
- [Stage 17.2] [P2] `src/detectors/l2_sequencer_oracle.rs` — L2 context is inferred from source/path identifiers; a consumer that lives in a chain-agnostic file but is deployed only on an L2 is not detected.
- [Stage 17.2] [P2] `src/detectors/eip712_signature.rs` — domain/malleability checks are text-level over the function plus one level of internal callees; deeply nested signing libraries can be over-suppressed or missed.
- [Stage 17.2] [P3] `src/detectors/l2_timing.rs` — block-number windows are keyword-gated and do not model every L2 block-rate schedule; `prevrandao` remains covered by SOL-123.
- [Stage 17.3] [P2] `src/detectors/yul_narrow_type.rs` — assignments to function return parameters from `mload`-based ABI decoding are intentionally excluded to keep `v4-core` clean; local/state narrow targets are covered.
- [Stage 17.3] [P2] `src/detectors/transient_branch.rs` — direct writes are modeled; writes in internal helpers remain covered only by SOL-131, and conditional-clear proof is a conservative heuristic rather than a full CFG.
- [Stage 17.3] [P2] `src/upgrade.rs` — struct size, ERC-7201 namespaced layouts and diamond storage are not fully modeled; `__gap` arithmetic assumes ordinary slot layout.
- [Stage 17.3] [P3] `src/detectors/upgradeable_utils.rs` — proxy/upgradeable evidence is name/base/source/AST-based; a minimal custom proxy without standard markers can be skipped.
- [Stage 18.1] [closed in 21.0] `vuln_forge/core/medusa_runner.py` — live Medusa 1.5.1 validated on `benchmarks/invariants` 01 and 02: vuln is confirmed through a real Forge replay, safe passes. Medusa 1.5.1 does not accept the literal `platform: foundry`; it uses `crytic-compile` with `--compile-force-framework foundry`, and `crytic-compile` must be on PATH.
- [Stage 18.1] [P2] `vuln_forge/core/medusa_runner.py` — replay export assumes the generated invariant contract exposes `handler` and inherits `CenturionInvariant`; custom harness names are not supported. Medusa additionally fuzzes the `CenturionInvariant` wrapper surface, not Foundry's `targetContract()` registration.
- [Stage 18.1] [P3] `vuln_forge/core/orchestrator.py` — only core Medusa controls (`workers`, sequence length, limit, timeout, corpus, deployment order) are wired; advanced coverage/corpus options remain config-file only.
- [Stage 18.2] [P1] `vuln_forge/core/defi_harnesses.py` — playbooks are selected by known signatures (`deposit`, `withdraw`, `transfer`, `price`); whole classes of custom structs/proxies and non-ETH flows remain skipped.
- [Stage 18.2] [P2] `vuln_forge/core/defi_harnesses.py` — the flashloan profile uses local `vm.deal`, not a real Aave/Balancer fork loan; live-fork borrowing is future work.
- [Stage 18.2] [P2] `vuln_forge/core/defi_harnesses.py` — read-only oracle harness assumes a no-arg `price`/`getPrice`/`convertToAssets` getter and native ETH transfers; ERC-20 token deal/approval is not generated.
- [Stage 18.2] [P3] `vuln_forge/core/defi_harnesses.py` — cross-function harness asserts unbacked victim shares rather than a general attacker-profit/victim-loss oracle.
- [Stage 18.3] [P1] `vuln_forge/core/math_props.py` — pair discovery supports payable `deposit()` + `withdraw(uint256)`; non-payable ERC-20 deposit/mint needs token `deal`/approval and is currently skipped.
- [Stage 18.3] [P2] `vuln_forge/core/math_props.py` — `mint_redeem_no_arbitrage` is generated only for payable `mint`; the common ERC-4626 `mint(uint256)` path is not yet covered.
- [Stage 18.3] [closed in 21.0] `vuln_forge/core/math_props.py` — Halmos 0.2.0 compatibility validated on `05_rounding` (vuln FAIL, safe PASS) and an ERC-4626 `convertToShares`/`convertToAssets` roundtrip. Foundry 1.10 dynamic test linking must be disabled for Halmos (`FOUNDRY_DYNAMIC_TEST_LINKING=false`), otherwise `new` is rewritten to the unsupported `deployCode` cheatcode.
- [Stage 18.3] [P3] `vuln_forge/core/math_props.py` — pair detection is name-based and file-local; inherited/proxy pair functions are not resolved.
- [Stage 19.1] [P1] `benchmarks/realworld/` — static recall is 100% because the corpus is intentionally class-aligned with existing detectors; this does not prove recall on unseen production code.
- [Stage 19.1] [P1] `vuln_forge/core/invariant_engine.py` — generic solvency/no-free-money invariants produce safe-case FPs on cross-function reentrancy and liquidation/debt protocols (2/20 safe controls, 10% FPR); protocol-aware ghost accounting is required.
- [Stage 19.1] [P1] `benchmarks/realworld/` — real bug classes `ch_liquidation_debt`, `med_withdraw_queue_dos`, `low_admin_sanity` have no detector/harness coverage and are honest misses.
- [Stage 19.1] [P2] `benchmarks/realworld/` — PoC confirmation is 85.7%; `ch_upgrade_storage_collision` is static-only and has no executable upgrade replay.
- [Stage 19.1] [P3] `scripts/benchmark_realworld.py` — noise budget counts raw static/low-level findings on safe cases; it does not yet separate detector families or deduplicate overlaps.
- [Stage 19.2] [P2] `vuln_forge/core/judge_calibration.py` — admin dependency is detected by source/trace patterns (`vm.prank(owner)`, `onlyOwner`, malicious-owner preconditions); indirect role checks inside internal helpers can be missed.
- [Stage 19.2] [P2] `vuln_forge/core/judge_calibration.py` — impact parsing covers explicit profit/victim-loss/capital logs; non-numeric price/share anomalies rely on the `impact_verified` assertion gate.
- [Stage 19.2] [P2] `vuln_forge/core/orchestrator.py` — submission reports are generated for adapter/DeFi PoCs; invariant-only confirmations have no standalone `CenturionAttack.t.sol` replay export yet.
- [Stage 19.2] [P3] `vuln_forge/core/judge_calibration.py` — USD/platform thresholds are applied only when explicit USD metrics are supplied; otherwise severity uses the base hint and local wei-level economic rules.
- [Stage 20.1] [P2] `src/scope.rs` — scope is file-level; function-level narrowing is only available through diff-audit, not a plain scan.
- [Stage 20.1] [P2] `vuln_forge/core/triage_pack.py` — HOT_LEADS ranking is heuristic; ACCESS_MATRIX upgrade markers are text-based and do not resolve every proxy pattern.
- [Stage 20.1] [P3] `src/scope.rs` — scope entries must exist at parse time; deleted files or paths from another branch fail the whole audit.
- [Stage 20.2] [P1] `vuln_forge/core/diff_audit.py` — targeting is file-level: all entry points in changed files are audited, while changed functions are only listed in the report.
- [Stage 20.2] [P2] `vuln_forge/core/watchtower.py` — implementation/source changes trigger a lightweight audit; old-vs-new storage layout diff inside the watchtower is not yet wired.
- [Stage 20.2] [P2] `vuln_forge/core/watchtower.py` — YAML configs require PyYAML; RPC transport is HTTP JSON-RPC only (no websocket/subscription).
- [Stage 20.2] [P3] `vuln_forge/core/watchtower.py` — local state file has no cross-process lock, so concurrent watch runs can race.
- [Stage 20.2] [P3] `vuln_forge/core/diff_audit.py` — temporary worktrees live under `centurion_output`; a hard crash can leave them behind until `git worktree prune`.
- [Stage 21.0] [P1] `vuln_forge/core/medusa_runner.py` — Medusa 1.5.1 supports only `crytic-compile` and `solc`; the requested literal `platform: foundry` is rejected by the binary. The runner uses `crytic-compile` + `--compile-force-framework foundry` (no system solc) and requires `crytic-compile` in PATH.
- [Stage 21.0] [P2] `vuln_forge/core/invariant_engine.py` — Medusa property testing expects `returns (bool)` and cannot use Foundry's `targetContract()`/`targetSelector()` registration. The generated `CenturionInvariant` therefore exposes `call_*` wrappers and initializes the handler in its constructor; fixture-based Medusa harnesses remain unsupported.
- [Stage 21.0] [P2] `vuln_forge/core/execution.py` — Halmos 0.2.0 runs with `--loop 2`, 10 s assertion solver timeout, 3 GB solver cap and a hard 60 s wall-clock kill (`taskkill /F /T /PID` on Windows). It has no native global timeout; a killed run is reported as `timeout`.
- [Stage 21.0] [P3] `vuln_forge/core/math_props.py` — Halmos `check_*` bodies use Solidity `assert` (Halmos reports `require` failures as an unhelpful "all paths reverted" ERROR). `--early-exit` stops after the first failing property, so a single run may not enumerate every broken property.
- [Stage 21.0] [P2] `vuln_forge/core/agent_handoff.py` / `vuln_forge/core/verify_poc.py` — Zero-API mode requires an external agent to fill `CenturionHypothesis_template.t.sol`; the anti-fake filter is heuristic and a legitimate privileged path requires `--attack-class access_escalation`.
- [Stage 21.0] [P3] `vuln_forge/core/ai_filler.py` — `auto` now falls back to the file-handoff agent instead of probing Ollama; Ollama is used only when explicitly requested. The bundled `opencode-cli.exe run` headless command is documented but not wired as an automatic provider.
- [Stage 21.0] [P3] `vuln_forge/core/orchestrator.py` — external tool calls are serialized with an `RLock`; the orchestrator is synchronous by design and does not yet expose per-tool progress events.
