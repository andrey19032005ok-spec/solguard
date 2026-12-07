#!/usr/bin/env python3
"""Start Centurion for phone access.

The script starts the existing workbench with a token, prints LAN URLs and
optionally opens a Cloudflare Quick Tunnel (no account, no router changes).

Usage:
    python scripts/phone_access.py
    python scripts/phone_access.py --address 0x... --chain mainnet --rpc-url ...
    python scripts/phone_access.py --no-tunnel
"""

from __future__ import annotations

import argparse
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
CLOUDFLARED_URL = (
    "https://github.com/cloudflare/cloudflared/releases/latest/download/"
    "cloudflared-windows-amd64.exe"
)


def _lan_ip() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def _wait_health(port: int, timeout: float = 20) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1) as response:
                if response.status == 200:
                    return True
        except OSError:
            time.sleep(0.3)
    return False


def _cloudflared(path: str = "") -> Path | None:
    if path:
        candidate = Path(path)
        return candidate if candidate.is_file() else None
    local = TOOLS / ("cloudflared.exe" if os.name == "nt" else "cloudflared")
    if local.is_file():
        return local
    found = shutil.which("cloudflared")
    return Path(found) if found else None


def _download_cloudflared() -> Path:
    TOOLS.mkdir(parents=True, exist_ok=True)
    target = TOOLS / ("cloudflared.exe" if os.name == "nt" else "cloudflared")
    print(f"downloading cloudflared -> {target}")
    urllib.request.urlretrieve(CLOUDFLARED_URL, target)
    if os.name != "nt":
        target.chmod(0o755)
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--path", default=".")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--token", default="", help="access token; generated when omitted")
    parser.add_argument("--address", default="", help="verified contract address")
    parser.add_argument("--chain", default="mainnet")
    parser.add_argument("--rpc-url", default="")
    parser.add_argument("--no-tunnel", action="store_true")
    parser.add_argument("--download-tunnel", action="store_true")
    parser.add_argument("--cloudflared", default="")
    args = parser.parse_args(argv)

    token = args.token or secrets.token_urlsafe(12)
    command = [
        sys.executable,
        "-m",
        "vuln_forge",
        "workbench",
        "--path",
        str(Path(args.path).resolve()),
        "--host",
        "0.0.0.0",
        "--port",
        str(args.port),
        "--token",
        token,
        "--address",
        args.address,
        "--chain",
        args.chain,
    ]
    if args.rpc_url:
        command.extend(["--rpc-url", args.rpc_url])

    server = subprocess.Popen(command, cwd=ROOT)
    tunnel: subprocess.Popen[str] | None = None
    try:
        if not _wait_health(args.port):
            print("workbench did not start", file=sys.stderr)
            return 2
        lan = f"http://{_lan_ip()}:{args.port}/?token={token}"
        print("\nCenturion phone access")
        print(f"  LAN:  {lan}")
        print(f"  token: {token}")
        try:
            import qrcode

            qr = qrcode.QRCode(border=1)
            qr.add_data(lan)
            qr.make(fit=True)
            qr.print_ascii(invert=True)
        except Exception:
            pass
        print("  Tip: open LAN URL on a phone connected to the same Wi-Fi.")
        print("       Use Add to Home Screen for an app-like shortcut.")
        if not args.no_tunnel:
            binary = _cloudflared(args.cloudflared)
            if binary is None and args.download_tunnel:
                binary = _download_cloudflared()
            if binary is None:
                print(
                    "  Public URL: not started. Re-run with --download-tunnel, "
                    "or use LAN / Tailscale."
                )
            else:
                tunnel = subprocess.Popen(
                    [
                        str(binary),
                        "tunnel",
                        "--url",
                        f"http://127.0.0.1:{args.port}",
                        "--no-autoupdate",
                        "--protocol",
                        "http2",
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                )
                assert tunnel.stdout is not None
                deadline = time.time() + 40
                public = ""
                while time.time() < deadline:
                    line = tunnel.stdout.readline()
                    if not line:
                        break
                    match = re.search(
                        r"https://(?!api\.)[a-z0-9-]+\.trycloudflare\.com", line
                    )
                    if match:
                        public = match.group(0)
                        break
                if public:
                    # Give the edge connection a moment before showing the URL.
                    for _ in range(20):
                        try:
                            with urllib.request.urlopen(f"{public}/health", timeout=2) as response:
                                if response.status == 200:
                                    break
                        except OSError:
                            time.sleep(1)
                    print(f"  Public: {public}/?token={token}")
                else:
                    print("  Public URL: tunnel started but URL was not detected.")
        print("\nPress Ctrl+C to stop.\n")
        while server.poll() is None:
            time.sleep(1)
        return server.returncode or 0
    except KeyboardInterrupt:
        return 0
    finally:
        if tunnel is not None:
            tunnel.terminate()
        if server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()


if __name__ == "__main__":
    raise SystemExit(main())
