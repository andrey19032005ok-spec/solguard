"""Centurion API/workbench.

Provides a small stdlib HTTP surface and a programmatic facade over the
closed-loop orchestrator. It is deliberately dependency-free so it can run in
the same offline environment as the scanner.
"""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from vuln_forge.core.orchestrator import run_closed_loop_audit
from vuln_forge.generators.defihacklabs_poc import AttackStep, DeFiHackLabsPoCBuilder


class Workbench:
    def __init__(
        self,
        project_root: str | Path,
        *,
        target: str = "",
        rpc_url: str = "",
        fork_block: int = 0,
        out_dir: str | Path | None = None,
    ):
        self.project_root = Path(project_root)
        self.target = target
        self.rpc_url = rpc_url
        self.fork_block = fork_block
        self.out_dir = out_dir
        self.last_audit: dict[str, Any] | None = None

    def audit(self, **overrides: Any) -> dict[str, Any]:
        options = {
            "target": self.target,
            "rpc_url": self.rpc_url,
            "fork_block": self.fork_block,
            "out_dir": self.out_dir,
        }
        options.update(overrides)
        result = run_closed_loop_audit(self.project_root, **options)
        self.last_audit = result
        return result

    def build_poc(
        self,
        *,
        exploit_name: str = "CenturionAttack",
        steps: list[dict[str, str]] | None = None,
        assertions: list[str] | None = None,
        notes: list[str] | None = None,
    ) -> dict[str, Any]:
        builder = DeFiHackLabsPoCBuilder(
            target=self.target,
            exploit_name=exploit_name,
            rpc_url=self.rpc_url,
            fork_block=self.fork_block,
            steps=[AttackStep(**step) for step in steps or []],
            impact_assertions=assertions or [],
            report_notes=notes or [],
        )
        return builder.build(self.out_dir)

    def status(self) -> dict[str, Any]:
        return {
            "project_root": str(self.project_root),
            "target": self.target,
            "fork_block": self.fork_block,
            "last_status": (self.last_audit or {}).get("status"),
            "confirmed": len((self.last_audit or {}).get("confirmed", [])),
        }


def make_handler(workbench: Workbench) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def _json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            if self.path in {"/", "/health"}:
                self._json(200, {"status": "ok", "service": "centurion-workbench", **workbench.status()})
                return
            if self.path == "/last":
                self._json(200, workbench.last_audit or {"status": "empty"})
                return
            self._json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            try:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError("JSON body must be an object")
            except Exception as error:
                self._json(400, {"error": f"invalid JSON: {error}"})
                return
            if self.path == "/audit":
                overrides = {key: body[key] for key in ("target", "rpc_url", "fork_block", "out_dir", "iterations") if key in body}
                self._json(200, workbench.audit(**overrides))
                return
            if self.path == "/poc":
                result = workbench.build_poc(
                    exploit_name=body.get("exploit_name", "CenturionAttack"),
                    steps=body.get("steps"),
                    assertions=body.get("assertions"),
                    notes=body.get("notes"),
                )
                self._json(200, result)
                return
            self._json(404, {"error": "not found"})

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
            # Keep stdout clean for API clients.
            return

    return Handler


def serve(workbench: Workbench, host: str = "127.0.0.1", port: int = 8787) -> None:
    server = ThreadingHTTPServer((host, port), make_handler(workbench))
    print(f"centurion workbench listening on http://{host}:{port}")
    server.serve_forever()
