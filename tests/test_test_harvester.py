"""Stage 15.2: Foundry Test-Harvester and orchestrator surface bridge."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import vuln_forge.core.surface_bridge as surface_bridge
from vuln_forge.core.adapters import build_adapter
from vuln_forge.core.orchestrator import run_closed_loop_audit
from vuln_forge.core.test_harvester import (
    discover_fixtures,
    match_fixture,
    render_shell,
)


def write_project(tmp_path: Path, setup: str = "public virtual") -> Path:
    (tmp_path / "src").mkdir(parents=True, exist_ok=True)
    (tmp_path / "test").mkdir(parents=True, exist_ok=True)
    (tmp_path / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\nlibs = []\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "Vault.sol").write_text(
        """
        pragma solidity ^0.8.20;
        contract Vault {
            address public owner;
            constructor() {}
            function initialize(address next) external {
                owner = next;
            }
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "test" / "Vault.t.sol").write_text(
        f"""
        pragma solidity ^0.8.20;
        import "forge-std/Test.sol";
        import {{Vault}} from "../src/Vault.sol";

        contract VaultTest is Test {{
            Vault internal vault;
            address internal alice;

            function setUp() {setup} {{
                vault = new Vault();
                alice = makeAddr("alice");
            }}
        }}
        """,
        encoding="utf-8",
    )
    return tmp_path


def finding() -> dict:
    return {
        "rule_id": "SOL-126",
        "severity": "high",
        "contract": "Vault",
        "function": "initialize",
        "file": "src/Vault.sol",
    }


def inspection() -> dict:
    return {
        "contract": "Vault",
        "function": "initialize",
        "signature": "function initialize(address next) external",
        "file": "src/Vault.sol",
        "params": [{"name": "next", "type": "address"}],
        "state_variables": {"writes": [{"name": "owner", "type": "address"}]},
        "calls": {"external": []},
    }


def test_discovers_fixture_and_matches_target(tmp_path: Path) -> None:
    write_project(tmp_path)
    fixtures = discover_fixtures(tmp_path)
    assert len(fixtures) == 1
    fixture = fixtures[0]
    assert fixture.contract == "VaultTest"
    assert fixture.set_up_virtual is True
    assert fixture.set_up_visibility == "public"
    variables = {variable.name: variable for variable in fixture.variables}
    assert variables["vault"].type_name == "Vault"
    assert variables["vault"].initializer_type == "Vault"
    assert variables["alice"].type_name == "address"
    assert variables["alice"].initializer_type == "address"

    match = match_fixture(fixtures, "Vault", "src/Vault.sol")
    assert match is not None
    assert match.variable.name == "vault"
    assert match.confidence >= 100


def test_prefers_poc_fixture_and_penalizes_impl_handles(tmp_path: Path) -> None:
    write_project(tmp_path)
    poc_dir = tmp_path / "test" / "poc"
    poc_dir.mkdir(parents=True)
    (poc_dir / "PoCBase.t.sol").write_text(
        """
        pragma solidity ^0.8.20;
        import "forge-std/Test.sol";
        import {Vault} from "../../src/Vault.sol";

        abstract contract PoCBase is Test {
            Vault internal vault;
            Vault internal _vaultImpl;

            function setUp() public virtual {
                vault = new Vault();
                _vaultImpl = new Vault();
            }
        }
        """,
        encoding="utf-8",
    )
    fixtures = discover_fixtures(tmp_path)
    assert {fixture.contract for fixture in fixtures} == {"VaultTest", "PoCBase"}

    match = match_fixture(fixtures, "Vault", "src/Vault.sol")
    assert match is not None
    assert match.fixture.contract == "PoCBase"
    assert match.variable.name == "vault"


def test_invariant_purpose_prefers_minimal_base_fixture(tmp_path: Path) -> None:
    write_project(tmp_path)
    (tmp_path / "test" / "Vault.t.sol").unlink()
    (tmp_path / "test" / "BaseFixture.sol").write_text(
        """
        pragma solidity ^0.8.20;
        import "forge-std/Test.sol";
        import {Vault} from "../src/Vault.sol";

        contract BaseFixture is Test {
            Vault internal vault;
            function setUp() public virtual {
                vault = new Vault();
            }
        }
        """,
        encoding="utf-8",
    )
    leaf_tests = "\n".join(
        f"    function test_leaf_{index}() public {{}}" for index in range(20)
    )
    (tmp_path / "test" / "Leaf.t.sol").write_text(
        f"""
        pragma solidity ^0.8.20;
        import {{BaseFixture}} from "./BaseFixture.sol";

        contract LeafTest is BaseFixture {{
{leaf_tests}
        }}
        """,
        encoding="utf-8",
    )
    fixtures = discover_fixtures(tmp_path)
    match = match_fixture(
        fixtures,
        "Vault",
        "src/Vault.sol",
        purpose="invariant",
    )
    assert match is not None
    assert match.fixture.contract == "BaseFixture"
    assert match.fixture.test_function_count == 0


def test_non_virtual_setup_does_not_generate_override(tmp_path: Path) -> None:
    write_project(tmp_path, setup="public")
    fixtures = discover_fixtures(tmp_path)
    match = match_fixture(fixtures, "Vault", "src/Vault.sol")
    assert match is not None
    shell = render_shell(match, tmp_path / "test" / "centurion")
    assert shell.set_up_override == ""
    assert shell.set_up_virtual is False
    assert shell.import_path == "../Vault.t.sol"
    assert shell.pragma == "^0.8.20"
    built = build_adapter(tmp_path, finding(), inspection(), fixture=match)
    assert built["supported"] is True
    assert "function setUp() public override" not in built["template"]
    assert "vm.deal(CENTURION_ATTACKER, 10 ether);" in built["template"]


def test_virtual_setup_generates_super_call_and_preserves_pragma(tmp_path: Path) -> None:
    write_project(tmp_path)
    fixtures = discover_fixtures(tmp_path)
    match = match_fixture(fixtures, "Vault", "src/Vault.sol")
    assert match is not None
    shell = render_shell(match, tmp_path / "test" / "centurion")
    assert "function setUp() public override" in shell.set_up_override
    assert "super.setUp();" in shell.set_up_override
    assert shell.import_path == "../Vault.t.sol"
    assert shell.pragma == "^0.8.20"


def test_harvested_adapter_uses_deployed_variable(tmp_path: Path) -> None:
    write_project(tmp_path)
    fixtures = discover_fixtures(tmp_path)
    match = match_fixture(fixtures, "Vault", "src/Vault.sol")
    assert match is not None
    built = build_adapter(
        tmp_path,
        finding(),
        inspection(),
        fixture=match,
    )
    assert built["supported"] is True
    assert built["mode"] == "harvested"
    template = built["template"]
    assert "contract CenturionAttack is VaultTest" in template
    assert 'import {VaultTest} from "../Vault.t.sol";' in template
    assert "super.setUp();" in template
    assert "vault.initialize(address(CENTURION_ATTACKER));" in built["body"]
    assert "new Vault(" not in template
    assert "vault.owner()" in built["assertion"]
    assert built["context"]["target_variable"] == "vault"
    assert built["context"]["mode"] == "harvested"


def test_standalone_adapter_still_works_without_fixture(tmp_path: Path) -> None:
    write_project(tmp_path)
    built = build_adapter(tmp_path, finding(), inspection(), fixture=None)
    assert built["supported"] is True
    assert built["mode"] == "standalone"
    template = built["template"]
    assert "contract CenturionAttack is Test" in template
    assert "new Vault(" in template
    assert "target.initialize(address(ATTACKER));" in built["body"]


def test_resolves_inherited_fixture_and_helper_deployment(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "test").mkdir(parents=True)
    (tmp_path / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\nlibs = []\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "Target.sol").write_text(
        """
        pragma solidity ^0.8.20;
        contract Target {
            uint256 public value;
            function initialize(uint256 next) external {
                value = next;
            }
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "test" / "BaseFixture.sol").write_text(
        """
        pragma solidity ^0.8.20;
        import "forge-std/Test.sol";
        import {Target} from "../src/Target.sol";

        contract BaseFixture is Test {
            Target internal target;
            function _deploy() internal {
                target = new Target();
            }
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "test" / "Child.t.sol").write_text(
        """
        pragma solidity ^0.8.20;
        import {BaseFixture} from "./BaseFixture.sol";

        contract ChildTest is BaseFixture {
            function setUp() public {
                _deploy();
            }
        }
        """,
        encoding="utf-8",
    )

    fixtures = discover_fixtures(tmp_path)
    assert {fixture.contract for fixture in fixtures} == {"ChildTest"}
    fixture = fixtures[0]
    variables = {variable.name: variable for variable in fixture.variables}
    assert variables["target"].type_name == "Target"
    assert variables["target"].initializer_type == "Target"
    assert variables["target"].initialized

    match = match_fixture(fixtures, "Target", "src/Target.sol")
    assert match is not None
    assert match.fixture.contract == "ChildTest"
    assert match.variable.name == "target"
    shell = render_shell(match, tmp_path / "test" / "centurion")
    assert shell.base_contract == "ChildTest"
    assert shell.set_up_override == ""

    target_finding = {
        "rule_id": "SOL-126",
        "severity": "high",
        "contract": "Target",
        "function": "initialize",
        "file": "src/Target.sol",
    }
    target_inspection = {
        "contract": "Target",
        "function": "initialize",
        "signature": "function initialize(uint256 next) external",
        "file": "src/Target.sol",
        "state_variables": {"writes": [{"name": "value", "type": "uint256"}]},
        "calls": {"external": []},
    }
    built = build_adapter(
        tmp_path, target_finding, target_inspection, fixture=match
    )
    assert built["supported"] is True
    assert built["mode"] == "harvested"
    assert "contract CenturionAttack is ChildTest" in built["template"]
    assert "target.initialize(1);" in built["body"]


def test_no_match_for_unrelated_contract(tmp_path: Path) -> None:
    write_project(tmp_path)
    fixtures = discover_fixtures(tmp_path)
    assert match_fixture(fixtures, "OtherContract", "src/Other.sol") is None


def test_surface_bridge_skips_missing_binary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(surface_bridge, "find_solguard_binary", lambda: None)
    result = surface_bridge.collect_attack_surface(tmp_path)
    assert result["status"] == "skipped"


def test_surface_bridge_parses_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = {
        "contracts": [{"name": "Vault"}],
        "anomalies": [{"kind": "unprotected_writer"}],
        "warnings": [],
    }
    monkeypatch.setattr(surface_bridge, "find_solguard_binary", lambda: Path("solguard"))
    monkeypatch.setattr(
        surface_bridge,
        "run_command",
        lambda *args, **kwargs: {
            "returncode": 0,
            "stdout": json.dumps(payload),
            "stderr": "",
            "timed_out": False,
        },
    )
    result = surface_bridge.collect_attack_surface(tmp_path)
    assert result["status"] == "complete"
    assert result["summary"] == {"contracts": 1, "anomalies": 1, "warnings": 0}
    assert result["report"]["contracts"][0]["name"] == "Vault"


def test_surface_bridge_reports_invalid_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(surface_bridge, "find_solguard_binary", lambda: Path("solguard"))
    monkeypatch.setattr(
        surface_bridge,
        "run_command",
        lambda *args, **kwargs: {
            "returncode": 0,
            "stdout": "{broken",
            "stderr": "",
            "timed_out": False,
        },
    )
    result = surface_bridge.collect_attack_surface(tmp_path)
    assert result["status"] == "failed"


def test_orchestrator_step1_records_attack_surface_and_fixtures(tmp_path: Path) -> None:
    write_project(tmp_path)
    result = run_closed_loop_audit(tmp_path, execute=False)
    step1 = result["steps"][0]
    assert step1["attack_surface"]["status"] == "skipped"
    assert step1["test_fixtures"] == 1
