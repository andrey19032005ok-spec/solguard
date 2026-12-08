"""Stage 20.2: diff-audit and watchtower tests without network access."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from vuln_forge.core.diff_audit import run_diff_audit, surface_delta
from vuln_forge.core.watchtower import run_watchtower


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)


def test_diff_audit_marks_changed_solidity_and_surface_delta(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "centurion@example.com")
    _git(repo, "config", "user.name", "Centurion")
    (repo / "src").mkdir()
    (repo / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\n', encoding="utf-8"
    )
    (repo / "src" / "Vault.sol").write_text(
        """
        pragma solidity ^0.8.20;
        contract Vault {
            address public owner;
            uint256 public fee;
            modifier onlyOwner() {
                require(msg.sender == owner, "owner");
                _;
            }
            function setFee(uint256 next) external onlyOwner {
                fee = next;
            }
        }
        """,
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "v1")
    (repo / "src" / "Vault.sol").write_text(
        """
        pragma solidity ^0.8.20;
        contract Vault {
            uint256 public inserted;
            address public owner;
            uint256 public fee;
            function setFee(uint256 next) external {
                fee = next;
            }
        }
        """,
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "v2")
    report = run_diff_audit(repo, "HEAD~1", "HEAD", execute=False)
    assert report["status"] == "complete"
    assert report["changed_files"] == ["src/Vault.sol"]
    assert (repo / "centurion_output" / "DIFF_AUDIT_REPORT.md").is_file()
    delta = report["surface_delta"]
    assert delta["modifier_changes"], delta
    storage = report["storage"]["src/Vault.sol"]
    assert storage["findings"], storage


def test_surface_delta_detects_new_entry_and_tainted_sink() -> None:
    old = {"contracts": [{"name": "V", "entry_points": []}]}
    new = {
        "contracts": [
            {
                "name": "V",
                "entry_points": [
                    {
                        "function": "withdraw",
                        "signature": "withdraw()",
                        "modifiers": [],
                        "reasons": ["external_call", "tainted_sink"],
                    }
                ],
            }
        ]
    }
    delta = surface_delta(old, new)
    assert "V.withdraw()" in delta["new_entry_points"]
    assert "V.withdraw()" in delta["new_tainted_sinks"]


def test_watchtower_alerts_on_proxy_implementation_change(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    (workspace / "src").mkdir(parents=True)
    (workspace / "src" / "V.sol").write_text(
        "pragma solidity ^0.8.20; contract V { address public owner; }",
        encoding="utf-8",
    )
    config = tmp_path / "watch.json"
    config.write_text(
        json.dumps(
            {
                "targets": [
                    {
                        "chain": "mainnet",
                        "address": "0x0000000000000000000000000000000000001234",
                        "rpc_url": "http://mock",
                        "is_proxy": True,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    implementations = iter(
        [
            "0x" + "0" * 24 + "a" * 40,
            "0x" + "0" * 24 + "b" * 40,
            "0x" + "0" * 24 + "b" * 40,
        ]
    )

    def rpc_call(url: str, method: str, params: list) -> str:
        if method == "eth_blockNumber":
            return "0x1"
        return next(implementations)

    def fetch(address: str, chain: str, **kwargs) -> dict:
        return {"workspace": str(workspace), "address": address, "chain": chain, "report": {}}

    def audit(workspace_path, **kwargs) -> dict:
        return {
            "status": "confirmed",
            "steps": [
                {
                    "attack_surface": {
                        "contracts": [
                            {
                                "name": "V",
                                "state_variables": [
                                    {
                                        "name": "owner",
                                        "anomalies": [{"kind": "unprotected_writer"}],
                                    }
                                ],
                            }
                        ]
                    }
                }
            ],
        }

    state = tmp_path / "state.json"
    first = run_watchtower(
        config,
        state_path=state,
        rpc_call=rpc_call,
        fetch_sources=fetch,
        audit_runner=audit,
    )
    second = run_watchtower(
        config,
        state_path=state,
        rpc_call=rpc_call,
        fetch_sources=fetch,
        audit_runner=audit,
    )
    assert first["status"] == "complete"
    assert second["alerts"], second
    assert second["alerts"][0]["implementation"].endswith("b" * 40)
