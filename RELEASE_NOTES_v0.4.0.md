# SolGuard v0.4.0

Semantic Solidity analyzer with incremental PR scans, three EVM 2026 detectors
and preferred LSP code autofixes.

## Highlights

- **Incremental PR scans**: `scan . --git-diff <REV>` builds the full semantic
  model and keeps only findings whose primary or related span touches a changed
  line. `A..B` / `A...B` revisions work, pure deletions contribute no range, and
  git/rev errors exit with code `2`. The composite action exposes `diff_base`.
- **EVM 2026 detectors**:
  - `SOL-133` `unprotected-callback-or-hook` (Critical) covers Uniswap v4
    hooks/`unlockCallback`, Uniswap v3/Algebra/Pancake callbacks and EIP-3156 /
    Aave / Balancer flash-loan hooks, with modifier/inherited/validator-aware
    authorization.
  - `SOL-134` `eip7702-broken-eoa-assumption` (High) covers
    `msg.sender == tx.origin`, `msg.sender.code.length == 0` and their Yul
    equivalents; SOL-115 keeps classic `tx.origin == owner` phishing checks.
  - `SOL-135` `unsafe-permit-or-infinite-deadline` (Medium) covers front-runnable
    `permit` before `transferFrom`/`deposit` and `type(uint256).max` deadlines.
- **LSP autofixes**: preferred `WorkspaceEdit` quick fixes replace `tx.origin`
  with `msg.sender` (SOL-115) and wrap `transfer`/`transferFrom`/`send` in
  `require(...)` (SOL-122/SOL-104). The suppress action remains the second
  choice. Ranges use UTF-16 columns; the VS Code extension maps any
  `edit.changes[uri]` and propagates `isPreferred`.
- **Green self-scan**: the intentionally vulnerable demo moved to
  `examples/demo_vulnerable.sol` and is excluded from directory scans; a clean
  `contracts/Safe.sol` anchors the repository self-check.

## Field results

Available 395-file corpus (OpenZeppelin v5, Uniswap v3/v4 periphery, Solady),
`--include-libs`, no parser panics:

| Run | Findings |
| --- | ---: |
| v0.3.0 `default` | 27 |
| v0.3.0 `ci` | 1 |
| v0.3.0 `audit` | 28 |
| v0.4.0 `default` | **30** |
| v0.4.0 `ci` | **1** |
| v0.4.0 `audit` | **31** |

The delta is three Medium `SOL-133` findings in Uniswap v3-periphery callback
validators (`CallbackValidation.verifyCallback` without an explicit
`msg.sender` check). The only CI finding remains the intentional
`PermissionedPositionManager._sweep` unchecked ERC20 transfer. The default
profile is **−74%** versus the v0.2.0 baseline; the CI profile is **−99%**.

## Verification

- 134 tests passed (`fmt`, `clippy` clean).
- Precision gate: Solady Yul, OZ ReentrancyGuard/ERC721, Uniswap v4, proxy
  self-delegate, balance snapshot, authorized executor and path hygiene stay
  clean.
- Release: 4 targets, `SHA256SUMS` and `solguard-0.4.0.vsix`; Linux archive
  checksum verified. <https://github.com/andrey19032005ok-spec/solguard/releases/tag/v0.4.0>
- Self-scan on `main` is green; demo PR #2 verified the published action with
  `diff_base` and exactly one new `SOL-115` in SARIF.
  <https://github.com/andrey19032005ok-spec/solguard/pull/2>
- LSP: preferred SOL-115/SOL-122/SOL-104 edits plus suppress fallback, UTF-16
  ranges, and VSIX 0.4.0 verified live in VS Code 1.148.0.

## Install

```powershell
cargo build --release
cargo run --quiet -- package-vsix --source editors/vscode --output solguard-0.4.0.vsix
code --install-extension solguard-0.4.0.vsix
```

```powershell
solguard scan . --format sarif > solguard.sarif
solguard scan . --profile ci --fail-on high
solguard scan . --git-diff origin/main...HEAD --fail-on high
```
