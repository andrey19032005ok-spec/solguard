#!/usr/bin/env python3
"""Start a VS Code Tunnel for full project access from a phone.

This exposes the actual project folder, terminal and extensions through
vscode.dev. Authentication is done with a GitHub device code printed on first
start; after that the tunnel URL is stable for the machine name.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--name", default="solguard", help="stable tunnel machine name")
    parser.add_argument("--folder", default=str(ROOT), help="project folder to print/open")
    args = parser.parse_args(argv)

    code = shutil.which("code") or shutil.which("code.cmd")
    if not code:
        print("VS Code CLI not found. Install VS Code or add `code` to PATH.", file=sys.stderr)
        return 2
    command = [code, "tunnel", "--accept-server-license-terms", "--name", args.name]
    if sys.platform.startswith("win"):
        command = ["cmd", "/c", *command]
    print(f"project: {Path(args.folder).resolve()}")
    print(f"tunnel name: {args.name}")
    print(f"after login open: https://vscode.dev/tunnel/{args.name}")
    print("Press Ctrl+C to stop.\n")
    process = subprocess.Popen(
        command,
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    assert process.stdout is not None
    try:
        for line in process.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            match = re.search(r"https://github\.com/login/device", line)
            if match:
                continue
            code_match = re.search(r"\b[A-Z0-9]{4}-[A-Z0-9]{4}\b", line)
            if "use code" in line.lower() and code_match:
                print(f"\n>>> GitHub device code: {code_match.group(0)}\n")
        return process.wait()
    except KeyboardInterrupt:
        return 0
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()


if __name__ == "__main__":
    raise SystemExit(main())
