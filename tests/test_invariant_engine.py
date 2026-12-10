"""Stage 16.1: deterministic stateful invariant engine tests."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from vuln_forge.core.invariant_engine import (
    build_invariant_plan,
    run_stateful_invariants,
)
from vuln_forge.core.test_harvester import discover_fixtures, match_fixture

ROOT = Path(__file__).resolve().parents[1]
SHIM = ROOT / "tests" / "fixtures" / "centurion" / "lib" / "forge-std" / "src" / "Test.sol"


def _surface(entries: list[tuple[str, str, bool]], *, privileged: bool = False) -> dict:
    entry_points = []
    for name, signature, payable in entries:
        entry_points.append(
            {
                "function": name,
                "signature": signature,
                "reasons": ["state_writer", "payable"] if payable else ["state_writer"],
                "payable": payable,
                "modifiers": ["onlyOwner"] if privileged and name == "setFee" else [],
                "writes": ["value"],
            }
        )
    return {
        "contracts": [
            {
                "name": "RewardVault",
                "file": "src/RewardVault.sol",
                "state_variables": [],
                "entry_points": entry_points,
                "access_control": {
                    "privileged": (
                        [{"role": "onlyOwner", "functions": [{"function": "setFee"}]}]
                        if privileged
                        else []
                    ),
                    "inline_auth": [],
                    "guards": [],
                },
            }
        ]
    }


def _write_project(tmp_path: Path, source_name: str) -> Path:
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "test").mkdir()
    shutil.copyfile(
        ROOT / "benchmarks" / "invariants" / source_name,
        tmp_path / "src" / "RewardVault.sol",
    )
    (tmp_path / "lib" / "forge-std" / "src").mkdir(parents=True)
    shutil.copyfile(SHIM, tmp_path / "lib" / "forge-std" / "src" / "Test.sol")
    (tmp_path / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\nlibs = ["lib"]\nsolc_version = "0.8.20"\n',
        encoding="utf-8",
    )
    (tmp_path / "remappings.txt").write_text(
        "forge-std/=lib/forge-std/src/\n", encoding="utf-8"
    )
    return tmp_path


def test_handler_has_actors_bounds_ghosts_and_payable_value(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "RewardVault.sol").write_text(
        "pragma solidity ^0.8.20; contract RewardVault { function deposit() external payable {} }",
        encoding="utf-8",
    )
    surface = _surface(
        [
            ("deposit", "deposit()", True),
            ("withdraw", "withdraw(uint256)", False),
            ("claim", "claim()", False),
        ]
    )
    plan = build_invariant_plan(tmp_path, surface)
    assert not isinstance(plan, dict)
    handler = plan.handler_source
    for expected in (
        "alice",
        "bob",
        "attacker",
        "ghost_totalDeposited",
        "ghost_totalWithdrawn",
        "ghost_rewardsClaimed",
        "ghost_calls",
        "warpTime",
        "bound(valueSeed, 0, 10 ether)",
        'target.call{value: value}(abi.encodeWithSignature("deposit()"))',
    ):
        assert expected in handler, expected
    invariant = plan.invariant_source
    assert "invariant_solvency" in invariant
    assert "invariant_no_free_money" in invariant
    assert "CenturionHandler.call_0_deposit.selector" in invariant


def test_lending_plan_uses_protocol_aware_invariants(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Lending.sol").write_text(
        """
        pragma solidity ^0.8.20;
        contract Lending {
            mapping(address => uint256) public collateral;
            mapping(address => uint256) public debt;
            function deposit() external payable { collateral[msg.sender] += msg.value; }
            function borrow(uint256 amount) external { debt[msg.sender] += amount; }
            function liquidate(address user) external payable { debt[user] = 0; }
        }
        """,
        encoding="utf-8",
    )
    surface = _surface(
        [
            ("deposit", "deposit()", True),
            ("borrow", "borrow(uint256)", False),
            ("liquidate", "liquidate(address)", True),
        ]
    )
    surface["contracts"][0]["name"] = "Lending"
    surface["contracts"][0]["file"] = "src/Lending.sol"
    surface["contracts"][0]["state_variables"] = [
        {
            "name": "collateral",
            "type": "mapping(address => uint256)",
            "visibility": "public",
            "readers": [],
            "writers": [],
            "anomalies": [],
        },
        {
            "name": "debt",
            "type": "mapping(address => uint256)",
            "visibility": "public",
            "readers": [],
            "writers": [],
            "anomalies": [],
        },
    ]
    plan = build_invariant_plan(tmp_path, surface)
    assert not isinstance(plan, dict)
    source = plan.invariant_source
    for expected in (
        "invariant_lending_solvency",
        "invariant_liquidation_backed",
        "invariant_borrow_collateralized",
        "invariant_debt_ghost_matches",
        "invariant_lending_no_free_profit",
    ):
        assert expected in source, expected
    assert "function invariant_solvency" not in source
    assert "ghost_totalBorrowed" in plan.handler_source
    assert "ghost_liquidationPaid" in plan.handler_source
    assert "liquidatedUser" in plan.handler_source


def test_lending_health_and_same_timestamp_sync_guards_are_generated(
    tmp_path: Path,
) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Lending.sol").write_text(
        """
        pragma solidity ^0.8.20;
        contract Lending {
            mapping(address => uint256) public collateral;
            mapping(address => uint256) public debt;
            mapping(address => uint256) public idleLiquidity;
            uint256 public totalDebt;
            uint256 public interestRate;
            function deposit() external payable { collateral[msg.sender] += msg.value; }
            function borrow(uint256 amount) external {
                if (amount > collateral[msg.sender] - debt[msg.sender]) return;
                debt[msg.sender] += amount;
                totalDebt += amount;
            }
            function liquidate(address user, uint256 amount) external {
                if (amount == 0 || amount > debt[user]) return;
                debt[user] -= amount;
                totalDebt -= amount;
            }
            function healthFactor(address user) external view returns (uint256) {
                return collateral[user] * 1e18 / (debt[user] + 1);
            }
            function syncAccount(address) external {}
            function switchRateMode(address, bool) external {}
            function swapBorrowRateMode(address, bool) external {}
            function accrueInterest() external {}
            function updateState() external {}
        }
        """,
        encoding="utf-8",
    )
    names = (
        ("deposit", "deposit()", True),
        ("borrow", "borrow(uint256)", False),
        ("liquidate", "liquidate(address,uint256)", False),
        ("syncAccount", "syncAccount(address)", False),
        ("switchRateMode", "switchRateMode(address,bool)", False),
        ("swapBorrowRateMode", "swapBorrowRateMode(address,bool)", False),
        ("accrueInterest", "accrueInterest()", False),
        ("updateState", "updateState()", False),
    )
    surface = _surface(names)
    surface["contracts"][0]["name"] = "Lending"
    surface["contracts"][0]["file"] = "src/Lending.sol"
    surface["contracts"][0]["state_variables"] = [
        {
            "name": "debt",
            "type": "mapping(address => uint256)",
            "visibility": "public",
        },
        {
            "name": "totalDebt",
            "type": "uint256",
            "visibility": "public",
        },
        {
            "name": "idleLiquidity",
            "type": "mapping(address => uint256)",
            "visibility": "public",
        },
    ]
    for entry in surface["contracts"][0]["entry_points"]:
        if entry["function"] in {
            "syncAccount",
            "switchRateMode",
            "swapBorrowRateMode",
            "accrueInterest",
            "updateState",
        }:
            entry["reasons"] = []

    plan = build_invariant_plan(tmp_path, surface)

    assert not isinstance(plan, dict)
    selected = {entry.function for entry in plan.entries}
    assert {
        "syncAccount",
        "switchRateMode",
        "swapBorrowRateMode",
        "accrueInterest",
        "updateState",
    }.issubset(selected)
    for expected in (
        "healthBefore",
        "healthAfter",
        "partial liquidation deteriorated account health",
        "same-timestamp sync/rate-mode call inflated totalDebt",
        "same-timestamp sync/rate-mode call reduced LP idleLiquidity",
        "block.timestamp == ghost_protocolSnapshotTimestamp",
        "ghost_totalDebtSnapshot = _readUint",
    ):
        assert expected in plan.handler_source, expected
    assert "function invariant_lending_solvency() public view returns (bool)" in (
        plan.invariant_source
    )
    if shutil.which("forge") is not None:
        (tmp_path / "lib" / "forge-std" / "src").mkdir(parents=True)
        shutil.copyfile(SHIM, tmp_path / "lib" / "forge-std" / "src" / "Test.sol")
        (tmp_path / "foundry.toml").write_text(
            '[profile.default]\nsrc = "src"\ntest = "test"\nlibs = ["lib"]\nsolc_version = "0.8.20"\n',
            encoding="utf-8",
        )
        (tmp_path / "remappings.txt").write_text(
            "forge-std/=lib/forge-std/src/\n", encoding="utf-8"
        )
        result = run_stateful_invariants(
            tmp_path,
            surface,
            runs=8,
            depth=8,
            out_dir=tmp_path / "out-sync",
        )
        assert result["status"] == "passed", result


def test_compact_handler_caps_entries_and_keeps_ghost_accounting(
    tmp_path: Path,
) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "RewardVault.sol").write_text(
        "pragma solidity ^0.8.20; contract RewardVault { function deposit() external payable {} }",
        encoding="utf-8",
    )
    many = ",".join(["uint256"] * 9)
    entries = [
        ("deposit", "deposit()", True),
        ("borrow", "borrow(uint256)", False),
        ("repay", "repay(uint256)", False),
        ("withdraw", "withdraw(uint256)", False),
        ("liquidate", "liquidate(address)", False),
        ("claim", "claim()", False),
        ("syncAccount", "syncAccount(address)", False),
        ("syncInterestRate", "syncInterestRate()", False),
        ("updateState", "updateState()", False),
        ("initialize", f"initialize({many})", False),
    ]
    surface = _surface(entries)
    plan = build_invariant_plan(tmp_path, surface)
    assert not isinstance(plan, dict)
    assert len(plan.entries) <= 8
    assert any(
        "compact-handler limit" in reason or "too many params" in reason
        for reason in plan.skipped
    ), plan.skipped
    assert all(entry.function != "initialize" for entry in plan.entries)
    assert "ghost_totalDeposited" in plan.handler_source
    assert "ghost_totalWithdrawn" in plan.handler_source
    assert "alice" in plan.handler_source and "bob" in plan.handler_source
    assert "warpTime" in plan.handler_source


def test_struct_and_unlock_wrappers_are_generated(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "Pool.sol").write_text(
        """
        pragma solidity ^0.8.20;
        struct PoolKey { address currency0; address currency1; uint24 fee; int24 tickSpacing; address hooks; }
        struct SwapParams { bool zeroForOne; int256 amountSpecified; uint160 sqrtPriceLimitX96; }
        contract Pool {
            function unlock(bytes calldata data) external returns (bytes memory) { return data; }
            function swap(PoolKey memory key, SwapParams memory params, bytes calldata data)
                external
                onlyWhenUnlocked
            {}
            modifier onlyWhenUnlocked() { _; }
        }
        """,
        encoding="utf-8",
    )
    surface = _surface([("swap", "swap(PoolKey,SwapParams,bytes)", False)])
    surface["contracts"][0]["name"] = "Pool"
    surface["contracts"][0]["file"] = "src/Pool.sol"
    surface["contracts"][0]["entry_points"][0]["modifiers"] = ["onlyWhenUnlocked"]
    surface["contracts"][0]["entry_points"].append(
        {
            "function": "unlock",
            "signature": "unlock(bytes)",
            "reasons": ["state_writer"],
            "payable": False,
            "modifiers": [],
            "writes": [],
        }
    )
    plan = build_invariant_plan(tmp_path, surface)
    assert not isinstance(plan, dict)
    assert "Centurion_PoolKey" in plan.handler_source
    assert "Centurion_SwapParams" in plan.handler_source
    assert "function unlockCallback" in plan.handler_source
    assert any(entry.call_kind == "unlock" for entry in plan.entries)


def test_privileged_and_guarded_entries_are_skipped(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "RewardVault.sol").write_text(
        "pragma solidity ^0.8.20; contract RewardVault { function deposit() external payable {} }",
        encoding="utf-8",
    )
    surface = _surface(
        [
            ("setFee", "setFee(uint256)", False),
            ("swap", "swap(uint256)", False),
            ("deposit", "deposit()", True),
        ],
        privileged=True,
    )
    surface["contracts"][0]["entry_points"][1]["modifiers"] = ["onlyWhenUnlocked"]
    plan = build_invariant_plan(tmp_path, surface)
    assert not isinstance(plan, dict)
    signatures = [entry.signature for entry in plan.entries]
    assert signatures == ["deposit()"]
    assert any("privileged" in reason for reason in plan.skipped)
    assert any("guard" in reason for reason in plan.skipped)


def test_virtual_fixture_uses_super_setup_in_invariant(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "test").mkdir()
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
        """
        pragma solidity ^0.8.20;
        import "forge-std/Test.sol";
        import {Vault} from "../src/Vault.sol";
        contract VaultTest is Test {
            Vault internal vault;
            function setUp() public virtual {
                vault = new Vault();
            }
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\nlibs = []\n',
        encoding="utf-8",
    )
    fixtures = discover_fixtures(tmp_path)
    match = match_fixture(fixtures, "Vault", "src/Vault.sol", purpose="invariant")
    assert match is not None
    surface = _surface([("initialize", "initialize(address)", False)])
    surface["contracts"][0]["name"] = "Vault"
    surface["contracts"][0]["file"] = "src/Vault.sol"
    plan = build_invariant_plan(tmp_path, surface, fixture=match)
    assert not isinstance(plan, dict)
    assert "contract CenturionInvariant is VaultTest" in plan.invariant_source
    assert "super.setUp();" in plan.invariant_source
    assert "address(vault)" in plan.invariant_source


def test_non_virtual_fixture_is_wrapped_in_harness(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "test").mkdir()
    shutil.copyfile(
        ROOT / "benchmarks" / "invariants" / "vuln.sol",
        tmp_path / "src" / "RewardVault.sol",
    )
    (tmp_path / "test" / "Vault.t.sol").write_text(
        """
        pragma solidity ^0.8.20;
        import "forge-std/Test.sol";
        import {RewardVault} from "../src/RewardVault.sol";
        contract VaultTest is Test {
            RewardVault internal vault;
            function setUp() public {
                vault = new RewardVault();
            }
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "lib" / "forge-std" / "src").mkdir(parents=True)
    shutil.copyfile(SHIM, tmp_path / "lib" / "forge-std" / "src" / "Test.sol")
    (tmp_path / "foundry.toml").write_text(
        '[profile.default]\nsrc = "src"\ntest = "test"\nlibs = ["lib"]\nsolc_version = "0.8.20"\n',
        encoding="utf-8",
    )
    (tmp_path / "remappings.txt").write_text(
        "forge-std/=lib/forge-std/src/\n", encoding="utf-8"
    )
    fixtures = discover_fixtures(tmp_path)
    match = match_fixture(fixtures, "RewardVault", "src/RewardVault.sol", purpose="invariant")
    assert match is not None
    assert match.fixture.set_up_virtual is False
    surface = _surface(
        [
            ("claim", "claim()", False),
            ("deposit", "deposit()", True),
            ("withdraw", "withdraw(uint256)", False),
        ]
    )
    surface["contracts"][0]["name"] = "RewardVault"
    surface["contracts"][0]["file"] = "src/RewardVault.sol"
    plan = build_invariant_plan(tmp_path, surface, fixture=match)
    assert not isinstance(plan, dict)
    assert "contract CenturionHarness is VaultTest" in plan.invariant_source
    assert "function centurionSetUp() public" in plan.invariant_source
    assert "harness.centurionSetUp();" in plan.invariant_source
    assert "contract CenturionInvariant is Test" in plan.invariant_source
    assert "function setUp() public override" not in plan.invariant_source
    if shutil.which("forge") is not None:
        result = run_stateful_invariants(
            tmp_path,
            surface,
            runs=8,
            depth=4,
            out_dir=tmp_path / "out-harness",
        )
        assert result["status"] == "confirmed", result


def test_missing_surface_is_skipped() -> None:
    result = run_stateful_invariants("/tmp/project", {"contracts": []})
    assert result["status"] == "skipped"


@pytest.mark.skipif(shutil.which("forge") is None, reason="forge not installed")
def test_confirmed_invariant_exports_standalone_replay(tmp_path: Path) -> None:
    project = _write_project(tmp_path / "vuln", "vuln.sol")
    surface = _surface(
        [
            ("claim", "claim()", False),
            ("deposit", "deposit()", True),
            ("withdraw", "withdraw(uint256)", False),
        ]
    )
    result = run_stateful_invariants(
        project,
        surface,
        runs=8,
        depth=4,
        out_dir=tmp_path / "out-replay",
    )
    assert result["status"] == "confirmed", result
    replay = result["replay"]
    assert replay["status"] == "passed", replay
    attack = Path(str(replay["source"]))
    assert attack.is_file()
    assert attack.name.startswith("CenturionAttack_")
    assert "test_replay_invariant_breach" in attack.read_text(encoding="utf-8")
    assert all(Path(item).is_file() for item in replay["files"])


@pytest.mark.skipif(shutil.which("forge") is None, reason="forge not installed")
def test_vuln_confirms_with_sequence_and_safe_passes(tmp_path: Path) -> None:
    vuln = _write_project(tmp_path / "vuln", "vuln.sol")
    safe = _write_project(tmp_path / "safe", "safe.sol")
    surface = _surface(
        [
            ("claim", "claim()", False),
            ("deposit", "deposit()", True),
            ("fundRewards", "fundRewards()", True),
            ("withdraw", "withdraw(uint256)", False),
        ]
    )
    safe_surface = {
        **surface,
        "contracts": [
            {
                **surface["contracts"][0],
                "entry_points": surface["contracts"][0]["entry_points"],
            }
        ],
    }
    # vuln has no fundRewards; keeping it in the selector matrix is harmless
    # because the low-level call returns false when the function is absent.
    vuln_result = run_stateful_invariants(
        vuln,
        surface,
        runs=8,
        depth=4,
        out_dir=tmp_path / "out-vuln",
    )
    safe_result = run_stateful_invariants(
        safe,
        safe_surface,
        runs=8,
        depth=4,
        out_dir=tmp_path / "out-safe",
    )
    assert vuln_result["status"] == "confirmed", vuln_result
    assert vuln_result["sequence"], vuln_result
    assert "solvency" in vuln_result["broken_invariant"]
    assert safe_result["status"] == "passed", safe_result
    assert safe_result["broken_invariant"] == ""
    assert (tmp_path / "out-vuln" / "invariant_result.json").is_file()
    assert (tmp_path / "out-safe" / "invariant_result.json").is_file()
