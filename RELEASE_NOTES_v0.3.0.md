# SolGuard v0.3.0

Semantic Solidity analyzer with confidence profiles, multi-root LSP, persistent
AI cache and a real-world precision gate.

## Highlights

- **Confidence axis**: `High` / `Medium` / `Low`, plus `ci`, `default` and
  `audit` profiles, `--min-confidence`, and SARIF `properties.precision`.
- **Lexer-safe parser shim**: `instance → instanc_` only in code; comments,
  strings and `hex`/`unicode` literals are preserved byte-for-byte.
- **Persistent AI cache**: verify/fix/poc responses in `.solguard-cache/ai.json`,
  keyed by fingerprint + mode + model + normalized function body.
  `--no-ai-cache` refreshes entries. Patch/PoC parsing tolerates markdown fences
  and preamble text around the JSON.
- **Multi-root LSP**: one workspace state per root, nearest-parent selection,
  nested monorepo package discovery, per-root config/remappings/AST cache.
- **Precision gate**: reduced Solady Yul, OZ ReentrancyGuard/ERC721, Uniswap v4,
  proxy self-delegatecall, local balance snapshot, authorized ERC6551-style
  executor and mocks/`ext/wake` path hygiene; contextual Yul pops and authorized
  executor counter writes stay out of `ci` and remain Medium in `audit`.
- **VS Code**: VSIX 0.3.0 verified with diagnostics, related information and
  suppress-next-line quick fixes.

## Field results

495 files (OpenZeppelin v5, Uniswap v3/v4 periphery, Solady), `--include-libs`,
no parser panics:

| Run | Findings |
| --- | ---: |
| v0.2.0 baseline | 114 (111 classified FP) |
| v0.3.0 `default` | **27** |
| v0.3.0 `ci` | **1** |
| v0.3.0 `audit` | **28** |

The default profile is **−76%** versus the v0.2.0 baseline; the CI profile is
**−99%**. The original Stage 7.1 triage of 41 findings: 26 FP, 15
context-dependent/trusted-call, 0 confirmed exploits. A follow-up precision pass
reduced the 22-finding CI dump to **1**; the remaining hit is the intentional
`PermissionedPositionManager._sweep` unchecked ERC20 transfer.

## Verification

- 111 tests passed (`fmt`, `clippy` clean).
- Live GitHub release: `v0.3.0` with 4 targets, `SHA256SUMS`, VSIX and Code
  Scanning alerts; action download verified in PR #1.
- Live AI smoke via Gemini 3.1 Flash Lite: 7 findings → 6 confirmed, 1 filtered,
  6 patches and 1 Foundry PoC; 18-entry cache reused with a dead API URL.
- Release binary: `analyzer 0.3.0`, ~6.6 MB.
- VSIX: `solguard-0.3.0.vsix`.

## Install

```powershell
cargo build --release
cargo run --quiet -- package-vsix --source editors/vscode --output solguard-0.3.0.vsix
code --install-extension solguard-0.3.0.vsix
```

```powershell
analyzer scan . --format sarif > solguard.sarif
analyzer scan . --profile ci --fail-on high
```
