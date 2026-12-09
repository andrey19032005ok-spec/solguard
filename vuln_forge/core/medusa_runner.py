"""Stage 18.1: Medusa stateful fuzzing orchestration and Foundry replay export.

Medusa is optional. When it is not installed the runner returns an explicit
``skipped`` result; the orchestrator then falls back to Foundry invariants. A
counterexample is never treated as confirmed until the generated Foundry replay
test also passes.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from vuln_forge.core.execution import (
    ForgeExecutor,
    run_command,
    tool_available,
)
from vuln_forge.core.invariant_engine import (
    build_invariant_plan,
    match_fixture,
    _normalize_surface,
    _select_contract,
)

DEFAULT_WORKERS = 4
DEFAULT_CALL_SEQUENCE_LENGTH = 64
DEFAULT_TEST_LIMIT = 50_000
DEFAULT_TIMEOUT = 30


@dataclass
class MedusaConfig:
    workers: int = DEFAULT_WORKERS
    call_sequence_length: int = DEFAULT_CALL_SEQUENCE_LENGTH
    test_limit: int = DEFAULT_TEST_LIMIT
    timeout: int = DEFAULT_TIMEOUT
    corpus_directory: str = "corpus"
    deployment_order: list[str] = field(default_factory=list)

    def to_dict(self, project_root: Path, output: Path) -> dict[str, Any]:
        corpus = Path(self.corpus_directory)
        if not corpus.is_absolute():
            corpus = output / corpus
        return {
            "fuzzing": {
                "workers": max(1, int(self.workers)),
                "callSequenceLength": max(1, int(self.call_sequence_length)),
                "testLimit": max(0, int(self.test_limit)),
                "timeout": max(1, int(self.timeout)),
                "corpusDirectory": str(corpus),
                "coverageEnabled": True,
                "targetContracts": ["CenturionInvariant"],
                "deploymentOrder": self.deployment_order or ["CenturionInvariant"],
                "testing": {
                    "stopOnFailedTest": True,
                    "testAllContracts": False,
                    "assertionTesting": {"enabled": True},
                    "propertyTesting": {
                        "enabled": True,
                        "testPrefixes": ["invariant_"],
                    },
                },
                "chainConfig": {
                    "cheatCodes": {
                        "cheatCodesEnabled": True,
                        "enableFFI": False,
                    }
                },
            },
            "compilation": {
                "platform": "crytic-compile",
                "platformConfig": {
                    # Medusa runs crytic-compile from the configuration
                    # directory, so the target must be absolute.
                    "target": str(project_root),
                    # Medusa 1.5.1 only supports the "solc" and
                    # "crytic-compile" platforms.  Force crytic-compile to
                    # use Foundry so no system-wide solc is required.
                    "args": [
                        "--compile-force-framework",
                        "foundry",
                        "--foundry-compile-all",
                    ],
                },
            },
        }


def medusa_available(binary: str = "medusa") -> bool:
    return tool_available(binary)


def write_medusa_config(
    project_root: str | Path,
    plan: Any,
    out_dir: str | Path,
    config: MedusaConfig | None = None,
) -> Path:
    """Write a Medusa configuration next to the generated invariant files."""
    root = Path(project_root).resolve()
    output = Path(out_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    config = config or MedusaConfig()
    config_path = output / "medusa.json"
    config_path.write_text(
        json.dumps(config.to_dict(root, output), indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return config_path


def prepare_medusa_project(
    project_root: str | Path,
    plan: Any,
    out_dir: str | Path,
    config: MedusaConfig | None = None,
) -> dict[str, Path]:
    """Materialize handler/invariant files and the Medusa config."""
    root = Path(project_root).resolve()
    output = Path(out_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    test_dir = root / "test" / "centurion"
    test_dir.mkdir(parents=True, exist_ok=True)
    handler_path = test_dir / f"{plan.handler_name}.sol"
    invariant_path = test_dir / f"{plan.invariant_name}.t.sol"
    handler_path.write_text(plan.handler_source, encoding="utf-8")
    invariant_path.write_text(plan.invariant_source, encoding="utf-8")
    (output / f"{plan.handler_name}.sol").write_text(
        plan.handler_source, encoding="utf-8"
    )
    (output / f"{plan.invariant_name}.t.sol").write_text(
        plan.invariant_source, encoding="utf-8"
    )
    config_path = write_medusa_config(root, plan, output, config)
    return {
        "output": output,
        "test_dir": test_dir,
        "handler": handler_path,
        "invariant": invariant_path,
        "config": config_path,
    }


def _strip_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text or "")


def parse_medusa_output(text: str) -> dict[str, Any]:
    """Extract the first `[FAILED]` invariant and its call sequence."""
    lines = _strip_ansi(text or "").splitlines()
    for index, line in enumerate(lines):
        if "[FAILED]" not in line:
            continue
        invariant = _invariant_name(line)
        if not invariant:
            for follow in lines[index + 1 : index + 4]:
                invariant = _invariant_name(follow)
                if invariant:
                    break
        sequence: list[str] = []
        collecting = False
        for follow in lines[index:]:
            if follow is not line and "[FAILED]" in follow:
                break
            lowered = follow.lower()
            if (
                "call sequence" in lowered
                or "sequence:" in lowered
                or lowered.strip() == "sequence"
                or "calls:" in lowered
            ):
                collecting = True
                continue
            if not collecting:
                continue
            if "[execution trace]" in lowered or "[property test execution trace]" in lowered:
                break
            call = _call_from_line(follow)
            if call:
                sequence.append(call)
            elif sequence and follow.strip() and not follow.strip().startswith(
                ("[", "1)", "2)", "3)", "4)", "5)", "6)", "7)", "8)", "9)")
            ):
                break
        return {
            "failed": True,
            "invariant": invariant,
            "sequence": sequence,
            "line": line.strip(),
        }
    return {"failed": False, "invariant": "", "sequence": [], "line": ""}


def _invariant_name(line: str) -> str:
    match = re.search(r"(invariant_[A-Za-z0-9_]+)", line)
    return match.group(1) if match else ""


def _typed_replay_args(types: str, values: str) -> str:
    """Render Medusa ``(types)(values)`` output as compilable Solidity."""
    type_parts = [part.strip() for part in types.split(",") if part.strip()]
    value_parts = [part.strip() for part in values.split(",") if part.strip()]
    if not type_parts or len(type_parts) != len(value_parts):
        return values
    rendered: list[str] = []
    for type_name, value in zip(type_parts, value_parts):
        lowered = type_name.lower()
        if lowered.startswith("address"):
            rendered.append(f"address(uint160({value}))")
        elif lowered.startswith("uint"):
            rendered.append(f"uint256({value})")
        elif lowered.startswith("int"):
            rendered.append(f"int256({value})")
        elif lowered.startswith("bytes") and lowered != "bytes":
            rendered.append(f"bytes32({value})")
        else:
            rendered.append(value)
    return ", ".join(rendered)


def _call_from_line(line: str) -> str:
    text = re.sub(r"^\s*\d+\)\s*", "", _strip_ansi(line))

    def _call(name: str, match: re.Match[str]) -> str:
        first = match.group(2).strip()
        second = match.group(3).strip() if match.lastindex and match.lastindex >= 3 else ""
        if second and not re.search(r"\b(?:block|time|gas|sender|value)=", second):
            return f"{name}({_typed_replay_args(first, second)})"
        return f"{name}({first})"

    match = re.search(
        r"\b(call_[A-Za-z0-9_]+)\s*\(([^)]*)\)\s*\(([^)]*)\)", text
    )
    if match:
        return _call(match.group(1), match)
    match = re.search(r"\b(call_[A-Za-z0-9_]+)\s*\(([^)]*)\)", text)
    if match:
        return f"{match.group(1)}({match.group(2).strip()})"
    match = re.search(
        r"\b(warpTime)\s*\(([^)]*)\)\s*\(([^)]*)\)", text
    )
    if match:
        return _call(match.group(1), match)
    match = re.search(r"\b(warpTime)\s*\(([^)]*)\)", text)
    if match:
        return f"{match.group(1)}({match.group(2).strip()})"
    match = re.search(r"\b(call_[A-Za-z0-9_]+)", text)
    if match:
        return f"{match.group(1)}()"
    return ""


def build_replay_source(plan: Any, invariant: str, sequence: list[str]) -> str:
    """Build a Foundry replay that inherits the generated invariant harness."""
    calls = []
    for call in sequence:
        call = call.strip().rstrip(";")
        if not call:
            continue
        calls.append(f"        handler.{call};")
    if not calls:
        raise ValueError("empty Medusa call sequence")
    if not invariant:
        raise ValueError("missing Medusa invariant name")
    call_text = "\n".join(calls)
    return f"""// SPDX-License-Identifier: MIT
pragma solidity {plan.pragma};

import {{CenturionInvariant}} from "./CenturionInvariant.t.sol";

contract CenturionAttack is CenturionInvariant {{
    function test_CenturionAttack() public {{
{call_text}
        bool broken = false;
        try this.{invariant}() {{
            broken = false;
        }} catch {{
            broken = true;
        }}
        require(broken, "invariant did not break in replay");
    }}
}}
"""


def run_medusa_fuzzing(
    project_root: str | Path,
    surface: dict[str, Any] | None,
    classification: dict[str, Any] | None = None,
    fixtures: Any = None,
    contract: str = "",
    config: MedusaConfig | None = None,
    out_dir: str | Path | None = None,
    runner: Any | None = None,
    forge_runner: Any | None = None,
) -> dict[str, Any]:
    """Run Medusa, parse a counterexample and verify it through Forge."""
    root = Path(project_root).resolve()
    report = _normalize_surface(surface)
    target = _select_contract(report, contract)
    if target is None:
        return {"status": "skipped", "runner": "medusa", "reason": "no attack-surface contract"}
    fixture = match_fixture(
        fixtures or [],
        str(target.get("name") or ""),
        str(target.get("file") or ""),
        purpose="invariant",
    )
    if fixture is not None:
        return {
            "status": "skipped",
            "runner": "medusa",
            "reason": (
                "Medusa 1.5.1 does not run Foundry fixture setUp(); "
                "use the Forge invariant fallback"
            ),
        }
    plan = build_invariant_plan(
        root,
        report,
        classification=classification,
        fixture=fixture,
        contract=str(target.get("name") or ""),
    )
    if isinstance(plan, dict):
        return {"status": "skipped", "runner": "medusa", **plan}
    output = Path(out_dir) if out_dir else root / "centurion_output" / "medusa"
    prepared = prepare_medusa_project(root, plan, output, config)
    try:
        if runner is None and not medusa_available():
            return {
                "status": "skipped",
                "runner": "medusa",
                "reason": "medusa not installed",
                "config": str(prepared["config"]),
                "handler": str(prepared["handler"]),
                "invariant": str(prepared["invariant"]),
            }
        if runner is not None:
            result = runner(str(prepared["config"]), root)
        else:
            campaign_timeout = config.timeout if config else DEFAULT_TIMEOUT
            result = run_command(
                ["medusa", "fuzz", "--config", str(prepared["config"])],
                root,
                # Medusa's own campaign timeout is 30 s; leave room for
                # compilation, shrinking and report generation.
                max(60, campaign_timeout + 20),
            )
        stdout = str(result.get("stdout") or "")
        stderr = str(result.get("stderr") or "")
        trace = (stdout + "\n" + stderr).strip()
        parsed = parse_medusa_output(trace)
        payload: dict[str, Any] = {
            "status": "passed" if result.get("returncode") == 0 else "failed",
            "runner": "medusa",
            "config": str(prepared["config"]),
            "handler": str(prepared["handler"]),
            "invariant": str(prepared["invariant"]),
            "returncode": result.get("returncode"),
            "failed": bool(parsed["failed"]),
            "broken_invariant": parsed["invariant"],
            "sequence": parsed["sequence"],
            "trace": trace[-12000:],
        }
        if not parsed["failed"]:
            if payload["status"] == "passed":
                payload["reason"] = "Medusa found no counterexample"
            else:
                payload["reason"] = stderr[-1000:] or "Medusa failed without a counterexample"
            return payload
        try:
            replay_source = build_replay_source(
                plan, str(parsed["invariant"]), list(parsed["sequence"])
            )
        except ValueError as error:
            payload.update(status="unverified", reason=str(error))
            return payload
        (output / "CenturionAttack.t.sol").write_text(
            replay_source, encoding="utf-8"
        )
        forge = forge_runner or ForgeExecutor(root)
        replay = forge.run_test_filtered(
            replay_source,
            "CenturionAttack",
            match_contract="CenturionAttack",
            match_test="test_CenturionAttack",
        )
        replay_status = str(replay.get("status") or "unknown")
        payload["replay"] = {
            "status": replay_status,
            "returncode": replay.get("returncode"),
            "trace": str(replay.get("trace") or "")[-8000:],
            "source": str(output / "CenturionAttack.t.sol"),
        }
        if replay_status == "passed":
            payload.update(
                status="confirmed",
                reason="Medusa counterexample reproduced by Foundry replay",
                broken_invariant=parsed["invariant"],
                sequence=parsed["sequence"],
            )
        else:
            payload.update(
                status="unverified",
                reason=f"Medusa counterexample replay {replay_status}",
            )
        return payload
    finally:
        for key in ("handler", "invariant"):
            try:
                prepared[key].unlink()
            except OSError:
                pass
        try:
            (prepared["test_dir"] / "CenturionAttack.t.sol").unlink()
        except OSError:
            pass
