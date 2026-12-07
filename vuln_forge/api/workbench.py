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
from urllib.parse import parse_qs, urlsplit

from vuln_forge.core.orchestrator import run_closed_loop_audit
from vuln_forge.core.triage_calibrator import calibrate_triage
from vuln_forge.generators.defihacklabs_poc import AttackStep, DeFiHackLabsPoCBuilder

STATIC_DIR = Path(__file__).parent / "static"


class Workbench:
    def __init__(
        self,
        project_root: str | Path,
        *,
        target: str = "",
        rpc_url: str = "",
        fork_block: int = 0,
        out_dir: str | Path | None = None,
        platform: str = "immunefi",
        target_chain: str = "Mainnet",
        triage_inputs: dict[str, Any] | None = None,
        ai_provider: str = "",
        ai_model: str = "",
        ai_context: dict[str, Any] | None = None,
        contract: str = "",
        function: str = "",
        address: str = "",
        chain: str = "mainnet",
        token: str = "",
    ):
        self.project_root = Path(project_root)
        self.target = target
        self.rpc_url = rpc_url
        self.fork_block = fork_block
        self.out_dir = out_dir
        self.platform = platform
        self.target_chain = target_chain
        self.triage_inputs = triage_inputs or {}
        self.ai_provider = ai_provider
        self.ai_model = ai_model
        self.ai_context = ai_context or {}
        self.contract = contract
        self.function = function
        self.address = address
        self.chain = chain
        self.token = token
        self.last_audit: dict[str, Any] | None = None

    def audit(self, **overrides: Any) -> dict[str, Any]:
        triage_inputs = overrides.pop("triage_inputs", self.triage_inputs)
        platform = overrides.pop("platform", self.platform)
        target_chain = overrides.pop("target_chain", self.target_chain)
        ai_provider = overrides.pop("ai_provider", self.ai_provider)
        ai_model = overrides.pop("ai_model", self.ai_model)
        ai_context = overrides.pop("ai_context", self.ai_context)
        contract = overrides.pop("contract", self.contract)
        function = overrides.pop("function", self.function)
        address = overrides.pop("address", self.address)
        chain = overrides.pop("chain", self.chain)
        if address:
            from vuln_forge.core.onchain import run_onchain_audit

            result = run_onchain_audit(
                address,
                chain or "mainnet",
                rpc_url=self.rpc_url,
                fork_block=self.fork_block,
                iterations=int(overrides.pop("iterations", 2)),
                execute=bool(overrides.pop("execute", True)),
                ai_provider=ai_provider,
                ai_model=ai_model,
                out_dir=self.out_dir,
            )
            self.last_audit = result
            calibrated = self._enrich_triage(result, triage_inputs or {}, platform, target_chain)
            result["calibrated"] = calibrated
            if calibrated and result.get("poc"):
                self._inject_verdict(result["poc"], calibrated[0]["verdict"])
            return result
        options = {
            "target": self.target,
            "rpc_url": self.rpc_url,
            "fork_block": self.fork_block,
            "out_dir": self.out_dir,
            "ai_provider": ai_provider,
            "ai_model": ai_model,
            "ai_context": ai_context,
            "contract": contract,
            "function": function,
        }
        options.update(overrides)
        result = run_closed_loop_audit(self.project_root, **options)
        self.last_audit = result
        calibrated = self._enrich_triage(result, triage_inputs or {}, platform, target_chain)
        result["calibrated"] = calibrated
        if calibrated and result.get("poc"):
            self._inject_verdict(result["poc"], calibrated[0]["verdict"])
        return result

    def triage(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        data = dict(self.triage_inputs)
        data.update(payload or {})
        data.setdefault("platform", self.platform)
        data.setdefault("target_chain", self.target_chain)
        return calibrate_triage(**data)

    def _enrich_triage(
        self,
        result: dict[str, Any],
        inputs: dict[str, Any],
        platform: str,
        target_chain: str,
    ) -> list[dict[str, Any]]:
        payload = {
            "profit_usd": 0,
            "attack_capital_usd": 0,
            "victim_loss_usd": 0,
            "tvl_usd": 0,
            "is_repeatable": False,
            "affects_principal_or_yield": "principal",
            "requires_frontrun": False,
            "target_chain": target_chain,
            "platform": platform,
            "scope_excludes": [],
            "poc_passed": True,
        }
        payload.update(inputs)
        calibrated: list[dict[str, Any]] = []
        for hypothesis in result.get("confirmed", []):
            item = dict(payload)
            item.setdefault("bug_class", hypothesis.get("title", ""))
            triage = calibrate_triage(**item)
            calibrated.append({"id": hypothesis.get("id"), "title": hypothesis.get("title"), **triage})
        return calibrated

    def _inject_verdict(self, poc: dict[str, Any], verdict: str) -> None:
        poc["verdict"] = verdict
        paths = poc.get("paths", {})
        report_path = Path(paths["report"]) if paths.get("report") else None
        source_path = Path(paths["source"]) if paths.get("source") else None
        if report_path and report_path.is_file():
            text = report_path.read_text(encoding="utf-8")
            text = text.replace("**Verdict:** Pending judge calibration", f"**Verdict:** {verdict}")
            report_path.write_text(text, encoding="utf-8")
            poc["report"] = text
        if source_path and source_path.is_file():
            text = source_path.read_text(encoding="utf-8")
            text = text.replace(
                "Judge verdict: pending calibration",
                f"Judge verdict: {verdict}",
            )
            source_path.write_text(text, encoding="utf-8")
            poc["source"] = text

    def build_poc(
        self,
        *,
        exploit_name: str = "CenturionAttack",
        steps: list[dict[str, str]] | None = None,
        assertions: list[str] | None = None,
        notes: list[str] | None = None,
        judge_verdict: str | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        if self.last_audit is not None and not force:
            calibrated = self.last_audit.get("calibrated", [])
            if not any(item.get("valid") for item in calibrated):
                return {
                    "passed": False,
                    "blocked": "Mandatory judge/PoC gate: no valid calibrated result",
                    "checks": {},
                    "source": "",
                    "report": "",
                    "paths": {},
                }
        builder = DeFiHackLabsPoCBuilder(
            target=self.target,
            exploit_name=exploit_name,
            rpc_url=self.rpc_url,
            fork_block=self.fork_block,
            steps=[AttackStep(**step) for step in steps or []],
            impact_assertions=assertions or [],
            report_notes=notes or [],
            judge_verdict=judge_verdict
            or (
                self.last_audit.get("calibrated", [{}])[0].get("verdict", "")
                if self.last_audit
                else ""
            ),
        )
        return builder.build(self.out_dir)

    def status(self) -> dict[str, Any]:
        return {
            "project_root": str(self.project_root),
            "target": self.target,
            "fork_block": self.fork_block,
            "platform": self.platform,
            "target_chain": self.target_chain,
            "address": self.address,
            "chain": self.chain,
            "ai_provider": self.ai_provider,
            "last_status": (self.last_audit or {}).get("status"),
            "confirmed": len((self.last_audit or {}).get("confirmed", [])),
            "calibrated": len((self.last_audit or {}).get("calibrated", [])),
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

        def _html(self, status: int, body: str) -> None:
            encoded = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def _path(self) -> str:
            return urlsplit(self.path).path

        def _authorized(self) -> bool:
            if not workbench.token:
                return True
            query = parse_qs(urlsplit(self.path).query).get("token", [""])[0]
            header = self.headers.get("X-Centurion-Token", "")
            cookie = ""
            for part in (self.headers.get("Cookie", "") or "").split(";"):
                key, _, value = part.strip().partition("=")
                if key == "centurion_token":
                    cookie = value
                    break
            return workbench.token in {query, header, cookie}

        def _require_token(self) -> bool:
            if self._authorized():
                return True
            self._json(401, {"error": "access token required"})
            return False

        def do_GET(self) -> None:  # noqa: N802
            path = self._path()
            if path in {"/", "/index.html"}:
                index = STATIC_DIR / "index.html"
                if index.is_file():
                    self._html(200, index.read_text(encoding="utf-8"))
                else:
                    self._json(500, {"error": "static/index.html missing"})
                return
            if path == "/health":
                self._json(200, {"status": "ok", "service": "centurion-workbench"})
                return
            if path in {"/ai/models", "/last"} and not self._require_token():
                return
            if path == "/ai/models":
                from vuln_forge.core.ai_filler import AIConfig

                config = AIConfig.from_env("auto")
                ollama = config.extra.get("ollama") or {}
                self._json(
                    200,
                    {
                        "ollama": ollama,
                        "resolved": {
                            "provider": config.provider,
                            "model": config.model,
                            "base_url": config.base_url,
                            "enabled": config.enabled,
                        },
                    },
                )
                return
            if path == "/last":
                self._json(200, workbench.last_audit or {"status": "empty"})
                return
            if path.startswith("/static/"):
                candidate = (STATIC_DIR / path.removeprefix("/static/")).resolve()
                if candidate.is_file() and STATIC_DIR.resolve() in candidate.parents:
                    suffix = candidate.suffix.lower()
                    content_type = (
                        "text/css"
                        if suffix == ".css"
                        else "application/javascript"
                        if suffix == ".js"
                        else "image/svg+xml"
                        if suffix == ".svg"
                        else "application/manifest+json"
                        if suffix == ".webmanifest"
                        else "text/plain"
                    )
                    body = candidate.read_bytes()
                    self.send_response(200)
                    self.send_header("Content-Type", f"{content_type}; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
            self._json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            if not self._require_token():
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError("JSON body must be an object")
            except Exception as error:
                self._json(400, {"error": f"invalid JSON: {error}"})
                return
            path = self._path()
            if path == "/audit":
                overrides = {
                    key: body[key]
                    for key in ("target", "address", "chain", "rpc_url", "fork_block", "out_dir", "iterations", "platform", "target_chain", "triage_inputs", "ai_provider", "ai_model", "ai_context", "contract", "function")
                    if key in body
                }
                self._json(200, workbench.audit(**overrides))
                return
            if path == "/triage":
                self._json(200, workbench.triage(body))
                return
            if path == "/poc":
                result = workbench.build_poc(
                    exploit_name=body.get("exploit_name", "CenturionAttack"),
                    steps=body.get("steps"),
                    assertions=body.get("assertions"),
                    notes=body.get("notes"),
                    judge_verdict=body.get("judge_verdict"),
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
