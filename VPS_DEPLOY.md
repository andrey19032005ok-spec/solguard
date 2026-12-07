# VPS / phone-only workflow

The project is designed to run on a small Linux VPS; the laptop can be off.

## Existing OpenCode VPS

The VPS already runs `opencode serve` under a user systemd unit. The project is
checked out at:

```text
/home/opencode/workspace/solguard
```

On the phone open the existing OpenCode client, select the `solguard` workspace,
and use its terminal. No local laptop is involved.

## Bootstrap / update

From the repository root on the PC:

```powershell
scp -i $env:USERPROFILE\.ssh\opencode_vps deploy/vps/bootstrap.sh opencode@<VPS_IP>:/tmp/bootstrap.sh
ssh -i $env:USERPROFILE\.ssh\opencode_vps opencode@<VPS_IP> "bash /tmp/bootstrap.sh"
```

`bootstrap.sh`:

- checks/updates the checkout;
- installs Foundry **1.10.1**;
- downloads the `solguard` Linux release into `target/release/solguard`;
- links it into `~/.local/bin`;
- runs Python bytecode compilation.

`fix_runtime.sh` adds Foundry/SolGuard to the OpenCode service and shell PATH:

```powershell
scp -i $env:USERPROFILE\.ssh\opencode_vps deploy/vps/fix_runtime.sh opencode@<VPS_IP>:/tmp/fix_runtime.sh
ssh -i $env:USERPROFILE\.ssh\opencode_vps opencode@<VPS_IP> "bash /tmp/fix_runtime.sh"
```

## Phone checks

In the OpenCode terminal:

```bash
cd ~/workspace/solguard
forge --version
solguard --version
python3 -m vuln_forge classify examples/demo_vulnerable.sol
python3 -m unittest tests.test_vuln_forge -q
solguard surface . --contract Vault --format markdown
```

`solguard surface` (v1.0.7) builds the Stage 15.1 attack-surface map from the
workspace semantic model: state mutation matrix, value-flow entry points and
access-control roles. It also works when the 28 detectors return zero findings.

## Sync phone changes back to the original

The VPS checkout has a repo-scoped SSH deploy key and can push directly:

```bash
cd ~/workspace/solguard
bash scripts/phone_sync.sh "phone: describe the change"
```

Then on the original PC checkout:

```powershell
cd C:\Users\andre\OneDrive\Documenten\Проект по умолчанию\solguard
git pull --ff-only
```

If the phone push is rejected because the PC pushed first, `phone_sync.sh`
automatically rebases on `origin/main` and retries. For risky experiments use a
branch:

```bash
git checkout -b phone/experiment
# edit...
git add -A && git commit -m "phone experiment"
git push -u origin phone/experiment
```

Then ask for review/merge instead of pushing to `main`.

For on-chain audit:

```bash
python3 -m vuln_forge audit \
  --address 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2 \
  --chain mainnet \
  --rpc-url https://ethereum-rpc.publicnode.com \
  --ai-provider deepseek
```

Set `DEEPSEEK_API_KEY`/`GEMINI_API_KEY` in the OpenCode environment for AI
filling. The VPS has ~2 GB RAM, so a local 7B Ollama model is not practical;
use an API key or the deterministic adapters. For local Ollama, use an 8 GB+
VPS.

## Optional full IDE

The existing OpenCode client is enough for files + terminal. If a full VS Code
web IDE is desired, install the VS Code CLI and run a tunnel on the VPS:

```bash
code tunnel --accept-server-license-terms --name solguard-vps
```

Then open `https://vscode.dev/tunnel/solguard-vps` on the phone. This is
independent of the laptop.
