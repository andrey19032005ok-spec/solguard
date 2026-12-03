"""Thin Python client for the SolGuard MCP inspect tool."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from vuln_forge.core.execution import find_solguard_binary


def inspect_function(
    project_root: str | Path,
    contract: str,
    function: str,
    path: str = ".",
    binary: str | Path | None = None,
    timeout: int = 120,
) -> dict[str, Any]:
    root = Path(project_root).resolve()
    executable = Path(binary) if binary else find_solguard_binary()
    if executable is None:
        raise RuntimeError("solguard binary not found")
    requests = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "centurion-ai", "version": "1.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "solguard_inspect_function",
                "arguments": {"path": path, "contract": contract, "function": function},
            },
        },
    ]
    payload = "\n".join(json.dumps(request) for request in requests) + "\n"
    completed = subprocess.run(
        [str(executable), "mcp", "--root", str(root)],
        input=payload,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if completed.returncode not in {0, 1}:
        raise RuntimeError(f"solguard mcp failed: {completed.stderr[-1000:]}")
    for line in completed.stdout.splitlines():
        try:
            response = json.loads(line)
        except json.JSONDecodeError:
            continue
        if response.get("id") != 2:
            continue
        result = response.get("result", {})
        if result.get("isError"):
            raise RuntimeError(str(result.get("content")))
        content = result.get("content", [])
        if not content:
            raise RuntimeError("inspect returned no content")
        return json.loads(content[0]["text"])
    raise RuntimeError("inspect response not found")
