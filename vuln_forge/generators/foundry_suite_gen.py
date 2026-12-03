"""Foundry / Chimera / Medusa invariant suite generator.

The generated suite is a template: it gives the auditor the six invariant
classes, actor rotation, ghost accounting, optimization objective and the
Centurion fuzz profile. Protocol-specific calls are deliberately left as
`TODO` hooks because the Python layer does not pretend to replace the semantic
Rust call graph.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from vuln_forge.core.vertical_classifier import (
    ARCHETYPE_INVARIANTS,
    ARCHETYPES,
    GENERIC_INVARIANTS,
    classify_vertical,
)

PROFILE_NAME = "centurion_fuzz"
PROFILE = {
    "depth": 200,
    "runs": 1000,
    "max_time_delay": 864000,
    "max_block_delay": 1000,
}


class InvariantSuiteBuilder:
    """Builds the six invariant classes and a compilable handler skeleton."""

    def __init__(self, archetype: str = "erc4626_lending_stablecoin", contract_name: str = "CenturionTarget"):
        if archetype not in ARCHETYPES:
            archetype = "erc4626_lending_stablecoin"
        self.archetype = archetype
        self.contract_name = contract_name
        self.invariants = list(GENERIC_INVARIANTS) + list(ARCHETYPE_INVARIANTS.get(archetype, []))

    @classmethod
    def from_path(cls, path: str | Path, contract_name: str = "CenturionTarget") -> "InvariantSuiteBuilder":
        result = classify_vertical(path)
        return cls(result["primary"], contract_name)

    def render_handler(self) -> str:
        return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {{Test}} from "forge-std/Test.sol";
// TODO: import the target interface/contract.
// import {{{self.contract_name}}} from "../src/{self.contract_name}.sol";

/// @notice Centurion handler for the {ARCHETYPES[self.archetype]["name"]} archetype.
/// @dev Actors are funded and rotated; ghost totals are checked in afterInvariant.
contract CenturionHandler is Test {{
    // TODO: replace address with the concrete target type.
    address public target;

    address public constant ALICE = address(0xA11CE);
    address public constant BOB = address(0xB0B);
    address public constant CHARLIE = address(0xC4A1);
    address public constant ATTACKER = address(0xBAD);

    address public currentActor;

    uint256 public ghost_depositSum;
    uint256 public ghost_withdrawSum;
    uint256 public ghost_feeSum;
    uint256 public ghost_mintedSum;
    uint256 public ghost_attackerValueBefore;
    int256 public ghost_profit;

    function setUp() public virtual {{
        // TODO: replace the artifact path/name with the real target.
        target = vm.deployCode("src/{self.contract_name}.sol:{self.contract_name}");
        _fund(ALICE, 100 ether);
        _fund(BOB, 100 ether);
        _fund(CHARLIE, 100 ether);
        _fund(ATTACKER, 1_000 ether);
        currentActor = ALICE;
    }}

    function _fund(address actor, uint256 amount) internal {{
        vm.deal(actor, amount);
        // TODO: mint/transfer the target's ERC-20s to each actor.
    }}

    /// @notice Force boundary values before fuzzing a range.
    function _edge(uint256 seed, uint256 maximum) internal pure returns (uint256) {{
        uint256[6] memory edges = [uint256(0), 1, 2, 8, 9, maximum];
        return edges[seed % edges.length];
    }}

    function useActor(uint256 seed) public {{
        uint256 actor = bound(seed, 0, 3);
        currentActor = actor == 0 ? ALICE : actor == 1 ? BOB : actor == 2 ? CHARLIE : ATTACKER;
    }}

    function stopActor() public {{
        // Actor rotation is applied per handler call with vm.prank.
    }}

    /// @notice Generic escape hatch for target calls that have no typed handler yet.
    /// @dev Prefer adding typed handlers for every public state-changing function.
    function handler_call(bytes calldata data) public returns (bool ok) {{
        vm.prank(currentActor);
        (ok,) = target.call(data);
        if (ok) {{
            ghost_attackerValueBefore = ATTACKER.balance;
        }}
    }}

    /// @notice Direct donation bypasses deposit() and is a first-class fuzz action.
    function handler_donate(uint256 amount) public {{
        amount = bound(amount, 0, 1 ether);
        vm.deal(ATTACKER, ATTACKER.balance + amount);
        vm.prank(ATTACKER);
        (bool ok,) = target.call{{value: amount}}("");
        require(ok, "donation failed");
    }}

    /// @notice Micro-deposit / micro-swap spam for rounding and JIT bugs.
    function handler_microDeposit(uint256 amount) public {{
        amount = _edge(amount, 10);
        // TODO: call the target's deposit/mint with `amount`.
        ghost_depositSum += amount;
    }}

    /// @notice Optimization objective: positive value means the attacker extracted value.
    function echidna_maximize_profit() public view returns (int256) {{
        return int256(ATTACKER.balance) - int256(ghost_attackerValueBefore) + ghost_profit;
    }}

    function invariant_profit_leak() public view returns (int256) {{
        return echidna_maximize_profit();
    }}

    function afterInvariant() public {{
        // Heavy aggregate checks belong here so they do not run after every call.
        assertLe(ghost_depositSum + ghost_feeSum, type(uint256).max);
        // TODO: assert ghost_depositSum - ghost_withdrawSum + yield == currentBalance.
    }}
}}
"""

    def render_invariant_contract(self, handler_name: str = "CenturionHandler") -> str:
        functions = []
        seen: set[str] = set()
        for invariant in self.invariants:
            name = invariant["name"]
            if name in seen:
                continue
            seen.add(name)
            functions.append(
                f"""    /// @notice {invariant["class"]}: {invariant["statement"]}
    function invariant_{name}() public view {{
        // TODO: bind to the target getters and handler ghosts.
        assertTrue(true);
    }}
"""
            )
        body = "\n".join(functions)
        return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {{Test}} from "forge-std/Test.sol";
import {{{handler_name}}} from "./CenturionHandler.sol";

/// @notice Six-class Centurion invariant suite for {ARCHETYPES[self.archetype]["name"]}.
contract CenturionInvariant is Test {{
    {handler_name} internal handler;

    function setUp() public {{
        handler = new {handler_name}();
        targetContract(address(handler));
        targetSelector(FuzzSelector({{
            addr: address(handler),
            selectors: _selectors()
        }}));
    }}

    function _selectors() internal pure returns (bytes4[] memory selectors) {{
        selectors = new bytes4[](4);
        selectors[0] = CenturionHandler.handler_call.selector;
        selectors[1] = CenturionHandler.handler_donate.selector;
        selectors[2] = CenturionHandler.handler_microDeposit.selector;
        selectors[3] = CenturionHandler.useActor.selector;
    }}

    function _handlerTarget() internal view returns (address) {{
        return address(handler.target());
    }}

{body}
    function invariant_optimization_profit_leak() public view {{
        int256 profit = handler.echidna_maximize_profit();
        // TODO: tighten this threshold for the protocol.
        assertLe(profit, type(int256).max);
    }}

    function afterInvariant() public {{
        handler.afterInvariant();
    }}
}}
"""

    def render_foundry_profile(self) -> str:
        return (
            f"[profile.{PROFILE_NAME}]\n"
            f"depth = {PROFILE['depth']}\n"
            f"runs = {PROFILE['runs']}\n"
            f"max_time_delay = {PROFILE['max_time_delay']}\n"
            f"max_block_delay = {PROFILE['max_block_delay']}\n"
            "invariant = { fail_on_revert = false }\n"
        )

    def write(
        self,
        out_dir: str | Path,
        handler_name: str = "CenturionHandler",
        invariant_name: str = "CenturionInvariant",
    ) -> dict[str, str]:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        handler_path = out / f"{handler_name}.sol"
        invariant_path = out / f"{invariant_name}.t.sol"
        handler_path.write_text(self.render_handler(), encoding="utf-8")
        invariant_path.write_text(self.render_invariant_contract(handler_name), encoding="utf-8")
        profile_path = out / "foundry.centurion.toml"
        profile_path.write_text(self.render_foundry_profile(), encoding="utf-8")
        return {
            "handler": str(handler_path),
            "invariant": str(invariant_path),
            "profile": str(profile_path),
        }


def update_foundry_toml(path: str | Path) -> bool:
    """Append the centurion profile once, preserving the existing file."""
    target = Path(path)
    if target.is_file() and f"[profile.{PROFILE_NAME}]" in target.read_text(encoding="utf-8"):
        return False
    target.parent.mkdir(parents=True, exist_ok=True)
    prefix = "" if not target.is_file() or target.stat().st_size == 0 else "\n"
    with target.open("a", encoding="utf-8") as handle:
        handle.write(prefix + "\n" + InvariantSuiteBuilder().render_foundry_profile())
    return True


def generate_invariant_suite(
    out_dir: str | Path,
    archetype: str,
    contract_name: str = "CenturionTarget",
    foundry_toml: str | Path | None = None,
) -> dict[str, Any]:
    builder = InvariantSuiteBuilder(archetype, contract_name)
    files = builder.write(out_dir)
    target_foundry = Path(foundry_toml) if foundry_toml else _nearest_foundry(Path(out_dir))
    profile_added = update_foundry_toml(target_foundry) if target_foundry else False
    return {
        "archetype": archetype,
        "contract": contract_name,
        "files": files,
        "foundry_toml": str(target_foundry) if target_foundry else "",
        "profile_added": profile_added,
        "invariants": builder.invariants,
    }


def _nearest_foundry(start: Path) -> Path | None:
    current = start.resolve()
    for directory in (current, *current.parents):
        candidate = directory / "foundry.toml"
        if candidate.is_file():
            return candidate
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate a Centurion Foundry/Medusa invariant suite")
    parser.add_argument("out_dir")
    parser.add_argument("--archetype", default="erc4626_lending_stablecoin")
    parser.add_argument("--src", default=None, help="classify this repository and override --archetype")
    parser.add_argument("--contract", default="CenturionTarget")
    parser.add_argument("--foundry-toml", default=None)
    args = parser.parse_args()
    archetype = args.archetype
    if args.src:
        archetype = classify_vertical(args.src)["primary"]
    result = generate_invariant_suite(args.out_dir, archetype, args.contract, args.foundry_toml)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
