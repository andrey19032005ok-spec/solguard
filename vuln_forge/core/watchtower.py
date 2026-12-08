"""Stage 20.2: on-chain proxy / implementation watchtower."""

from __future__ import annotations

import hashlib
import json
import os
import urllib.request
from pathlib import Path
from typing import Any

from vuln_forge.core.onchain import fetch_verified, prepare_workspace
from vuln_forge.core.orchestrator import run_closed_loop_audit

EIP1967_IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
EIP1822_PROXIABLE_SLOT = "0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7"
ZERO_ADDRESS = "0x" + "0" * 40


def _rpc_call(rpc_url: str, method: str, params: list[Any], timeout: int = 20) -> Any:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    ).encode("utf-8")
    request = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        body = json.loads(response.read().decode("utf-8"))
    if "error" in body:
        raise RuntimeError(str(body["error"]))
    return body.get("result")


def _address_from_slot(value: str | None) -> str:
    if not value or value in {"0x", "0x0"}:
        return ""
    raw = value[2:] if value.startswith("0x") else value
    raw = raw.rjust(64, "0")[-40:]
    return "0x" + raw.lower()


def implementation_address(
    rpc_url: str,
    address: str,
    is_proxy: bool,
    rpc_call: Any | None = None,
) -> str:
    if not is_proxy:
        return address.lower()
    call = rpc_call or _rpc_call
    for slot in (EIP1967_IMPL_SLOT, EIP1822_PROXIABLE_SLOT):
        raw = call(rpc_url, "eth_getStorageAt", [address, slot, "latest"])
        implementation = _address_from_slot(raw)
        if implementation and implementation != ZERO_ADDRESS:
            return implementation
    return ""


def load_config(path: str | Path) -> dict[str, Any]:
    source = Path(path)
    text = source.read_text(encoding="utf-8")
    if source.suffix.lower() in {".yaml", ".yml"}:
        try:
            import yaml  # type: ignore
        except ImportError as error:
            raise RuntimeError("PyYAML is required for YAML watchtower configs") from error
        return yaml.safe_load(text) or {}
    return json.loads(text)


def _workspace_hash(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*.sol")):
        digest.update(str(path.relative_to(root)).replace("\\", "/").encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()


def _state_path(explicit: str | Path | None) -> Path:
    if explicit:
        return Path(explicit)
    return Path.home() / ".solguard" / "watchtower_state.json"


def _alert_worthy(result: dict[str, Any], surface: dict[str, Any] | None = None) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if result.get("status") == "confirmed":
        reasons.append("confirmed PoC")
    triage = result.get("triage_pack") or {}
    if triage.get("status") == "error":
        reasons.append(f"triage pack error: {triage.get('reason')}")
    report = (surface or {}).get("report") or surface or {}
    for contract in report.get("contracts") or []:
        for variable in contract.get("state_variables") or []:
            for anomaly in variable.get("anomalies") or []:
                kind = str(anomaly.get("kind") if isinstance(anomaly, dict) else anomaly)
                if kind in {"unprotected_writer", "mixed_access_core_state"}:
                    reasons.append(f"{kind}:{contract.get('name')}.{variable.get('name')}")
    return bool(reasons), reasons


def run_watchtower(
    config_path: str | Path,
    state_path: str | Path | None = None,
    *,
    execute: bool = True,
    rpc_call: Any | None = None,
    fetch_sources: Any | None = None,
    audit_runner: Any | None = None,
) -> dict[str, Any]:
    config = load_config(config_path)
    targets = config.get("targets") if isinstance(config, dict) else config
    if not isinstance(targets, list):
        raise RuntimeError("watchtower config must contain a targets list")
    state_file = _state_path(state_path)
    state_file.parent.mkdir(parents=True, exist_ok=True)
    try:
        state = json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        state = {}
    fetch = fetch_sources or fetch_verified
    audit = audit_runner or run_closed_loop_audit
    alerts: list[dict[str, Any]] = []
    for target in targets:
        if not isinstance(target, dict):
            continue
        chain = str(target.get("chain") or "mainnet")
        address = str(target.get("address") or "").lower()
        rpc_url = str(target.get("rpc_url") or "")
        is_proxy = bool(target.get("is_proxy"))
        if not address:
            continue
        block = None
        implementation = address
        if rpc_url:
            call = rpc_call or _rpc_call
            block = call(rpc_url, "eth_blockNumber", [])
            implementation = implementation_address(
                rpc_url, address, is_proxy, rpc_call=call
            )
        fetched = fetch(address, chain)
        workspace = prepare_workspace(fetched["workspace"])
        source_hash = _workspace_hash(workspace)
        key = f"{chain}:{address}"
        previous = state.get(key) or {}
        changed = (
            previous.get("implementation") != implementation
            or previous.get("source_hash") != source_hash
            or not previous
        )
        record = {
            "chain": chain,
            "address": address,
            "implementation": implementation,
            "block": block,
            "source_hash": source_hash,
            "changed": changed,
            "status": "unchanged",
        }
        if changed:
            result = (
                audit(
                    workspace,
                    target=address,
                    rpc_url=rpc_url,
                    execute=execute,
                    out_dir=Path(workspace) / "centurion_output",
                )
                if execute
                else {"status": "static_only"}
            )
            surface = ((result.get("steps") or [{}])[0].get("attack_surface"))
            worthy, reasons = _alert_worthy(result, surface)
            record.update(
                status="alert" if worthy else "changed_no_alert",
                reasons=reasons,
                audit_status=result.get("status"),
            )
            if worthy:
                alerts.append(record)
                _emit_alert(record)
        state[key] = {
            "implementation": implementation,
            "block": block,
            "source_hash": source_hash,
        }
    state_file.write_text(json.dumps(state, indent=2), encoding="utf-8")
    alert_path = state_file.with_name("watchtower_alerts.jsonl")
    if alerts:
        with alert_path.open("a", encoding="utf-8") as handle:
            for alert in alerts:
                handle.write(json.dumps(alert, ensure_ascii=False) + "\n")
    return {
        "status": "complete",
        "state": str(state_file),
        "alerts": alerts,
        "alerts_path": str(alert_path) if alerts else "",
    }


def _emit_alert(alert: dict[str, Any]) -> None:
    webhook = os.environ.get("SOLGUARD_WATCHTOWER_WEBHOOK", "").strip()
    if not webhook:
        return
    data = json.dumps(alert, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        webhook,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10):
            pass
    except Exception:
        pass
