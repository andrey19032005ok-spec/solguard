# Phone access

Centurion Workbench is a mobile-friendly web UI. You can run audits on a phone
without installing Foundry/Ollama on the phone.

## Quick start (same Wi-Fi)

```powershell
python scripts/phone_access.py
```

The script prints:

- a LAN URL like `http://192.168.0.105:8787/?token=...`;
- a QR code;
- an access token.

Open the URL/QR on the phone. The token is required for `/audit`, `/ai/models`
and `/last`; `/` only serves the UI shell.

If the phone cannot connect, allow Python/port 8787 in Windows Firewall, or use
the tunnel below.

### Add to Home Screen

- iPhone Safari: Share → Add to Home Screen.
- Android Chrome: menu → Install app / Add to Home screen.

The PWA manifest and icon are included (`/static/manifest.webmanifest`).

## Public URL without router changes

```powershell
python scripts/phone_access.py --download-tunnel
```

This starts a Cloudflare Quick Tunnel and prints a `https://...trycloudflare.com`
URL with the token. No Cloudflare account is required. Quick tunnels are
ephemeral and have no uptime guarantee; the token remains mandatory.

If Quick Tunnel is blocked in your network (TLS/proxy), use one of:

- Tailscale on PC + phone, then open the PC Tailscale IP on port 8787;
- ngrok/cloudflared named tunnel;
- SSH port forwarding from the phone.

Never share a tunnel URL without the token.

## Full project access (all files + terminal)

The audit workbench is intentionally narrow. To use the **whole project** from a
phone — all files, terminal, git, extensions — start a VS Code Tunnel:

```powershell
python scripts/phone_code.py --name solguard
```

On first run VS Code prints a GitHub device URL/code:

```text
https://github.com/login/device
code: XXXX-XXXX
```

Log in on the phone, then open:

```text
https://vscode.dev/tunnel/solguard
```

This is the full remote VS Code: Explorer, terminal, Git, Copilot/other
extensions, and every file in the project. The tunnel is tied to the PC and
keeps the machine name stable across restarts.

The workbench (`phone_access.py`) and VS Code Tunnel can run at the same time;
they use different ports/tunnels.

## On-chain audit from the phone

In **Audit inputs** fill:

- **Verified address for on-chain fetch**: e.g. `0x...`;
- **Chain**: Mainnet/Base/Arbitrum/...;
- **RPC URL**: an archive/regular RPC.

Then tap **Run 5-step audit**. The server runs `solguard scan-address`, prepares
the source workspace, classifies the protocol and executes fork checks. The
phone only receives the report; everything runs on the PC.

## Security

- `--token` is required for API access when set; `scripts/phone_access.py`
  generates one automatically.
- Do not expose the workbench without a token.
- The workbench can execute Foundry tests on the PC; treat the token like a
  shell password.
- Stop the script with Ctrl+C when finished.
