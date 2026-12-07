# Stage 14.1–14.4 verification

Дата: 7 декабря 2026
Версия: 1.0.6

## 14.1 Protocol adapters

Command:

```powershell
python -m vuln_forge audit <project> --ai-provider auto
```

Verified on a project containing `VulnerableVault.initialize`:

```text
status=confirmed
adapter-SOL-126-VulnerableVault-initialize confirmed
ai provider=ollama model=centurion-deep:latest
CenturionAttack.t.sol generated
```

Adapters cover `SOL-133`, `SOL-132`, `SOL-129`, `SOL-107`, `SOL-126`, `SOL-141`.
Deterministic bodies have priority; local AI fills only missing bodies and
repairs compiler/runtime errors.

## 14.2 Exploit corpus

```powershell
python scripts/benchmark_centurion.py
```

Last run:

```text
cases: 6
static recall: 100.0%
static false positive rate: 0.0%
exploit confirmation rate: 100.0%
safe exploit confirmation: 0.0%
```

Cases: hook sender check, arbitrary `transferFrom`, classic reentrancy,
ERC-4626 donation, rounding, unprotected initializer. Results:
`benchmarks/exploits/results.json`.

## 14.3 Property fuzzing

```text
step4 status=passed runner=forge-fuzz
[PASS] testFuzz_monotonic_Vault_convertToShares (runs: 256)
[PASS] testFuzz_roundtrip_Vault_convertToShares (runs: 256)
```

Properties:

- `convertToAssets(convertToShares(x)) <= x`;
- monotonic `convertToShares`;
- `mulDiv` floor ≤ result ≤ floor + 1.

Halmos is used when installed; otherwise Foundry fuzzing runs automatically.

## 14.4 Live on-chain audit

```powershell
python -m vuln_forge audit `
  --address 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2 `
  --chain mainnet `
  --rpc-url https://ethereum-rpc.publicnode.com
```

Result:

```text
source=Sourcify v2 (full match)
files=1
workspace=%TEMP%\solguard-onchain-cache\1\0xc02a...
status=inconclusive
compiler errors=0
```

Sourcify v2 is the primary fetcher; Etherscan V2 is the keyed fallback.
`workspace` is included in `scan-address` JSON and is stable.

## Phone access

```powershell
python scripts/phone_access.py
# or outside LAN:
python scripts/phone_access.py --download-tunnel
```

The script prints a tokenized LAN URL and QR code; the public mode uses
Cloudflare Quick Tunnel with `--protocol http2`. The UI supports verified
address + chain + RPC fields and can run the full audit from a phone.

For the full project (all files, terminal, Git) use VS Code Tunnel:

```powershell
python scripts/phone_code.py --name solguard
# https://vscode.dev/tunnel/solguard
```

