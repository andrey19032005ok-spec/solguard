"""Stage 16.1: deterministic stateful invariant harness for Centurion.

The engine consumes the Rust ``solguard surface`` report, selects state-writing
entry points, generates a bounded Foundry handler, and runs real ``invariant_*``
properties. It is deliberately deterministic: no LLM is involved in this step.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from vuln_forge.core.execution import ForgeExecutor
from vuln_forge.core.test_harvester import FixtureMatch, match_fixture, render_shell

_SUPPORTED_TYPE = re.compile(
    r"^(?:uint\d*|int\d*|address(?:\s+payable)?|bool|bytes\d*|string)$"
)
_CUSTOM_TYPE = re.compile(r"^[A-Z][A-Za-z0-9_]*$")
_AUTH_MODIFIERS = {
    "onlyowner",
    "onlyrole",
    "onlyadmin",
    "onlygovernance",
    "onlycontroller",
    "onlyauthorized",
    "onlyauthorised",
    "requiresauth",
    "auth",
    "onlyoperator",
    "onlymanager",
    "onlyguardian",
}


@dataclass
class HandlerEntry:
    index: int
    function: str
    signature: str
    params: list[tuple[str, str]]
    payable: bool
    function_name: str


@dataclass
class InvariantPlan:
    contract: dict[str, Any]
    fixture: FixtureMatch | None
    handler_source: str
    invariant_source: str
    handler_name: str
    invariant_name: str
    entries: list[HandlerEntry]
    skipped: list[str]
    pragma: str


def _normalize_surface(surface: dict[str, Any] | None) -> dict[str, Any]:
    if not surface:
        return {}
    report = surface.get("report") if isinstance(surface.get("report"), dict) else surface
    return report if isinstance(report, dict) else {}


def _select_contract(
    report: dict[str, Any], contract_name: str = ""
) -> dict[str, Any] | None:
    contracts = [item for item in report.get("contracts", []) if isinstance(item, dict)]
    if not contracts:
        return None
    if contract_name:
        return next(
            (item for item in contracts if item.get("name") == contract_name),
            None,
        )
    ranked = sorted(
        contracts,
        key=lambda item: (
            len(item.get("entry_points", [])),
            len(item.get("state_variables", [])),
        ),
        reverse=True,
    )
    return ranked[0] if ranked else None


def _param_types(signature: str) -> list[str] | None:
    match = re.search(r"\(([^)]*)\)", signature)
    if match is None:
        return None
    raw = match.group(1).strip()
    if not raw:
        return []
    types = [part.strip() for part in raw.split(",")]
    return types


def _clean_type(type_name: str) -> str:
    return " ".join(
        part
        for part in type_name.replace("memory", " ").replace("calldata", " ").split()
        if part not in {"storage", "payable"}
    )


def _type_expression(type_name: str, index: int) -> tuple[str, str, str] | None:
    cleaned = _clean_type(type_name)
    normalized = cleaned.replace("address payable", "address")
    if not _SUPPORTED_TYPE.match(normalized):
        return None
    handler_param = f"p{index}"
    if normalized.startswith("uint"):
        bits = normalized[4:] or "256"
        maximum = "1e24" if bits == "256" else f"type(uint{bits}).max"
        return (
            f"uint256 {handler_param}",
            f"uint{bits}(bound({handler_param}, 0, {maximum}))",
            f"uint{bits}",
        )
    if normalized.startswith("int"):
        bits = normalized[4:] or "256"
        return (
            f"int256 {handler_param}",
            f"int{bits}(bound({handler_param}, 0, 1e24))",
            f"int{bits}",
        )
    if normalized.startswith("address"):
        return (
            f"address {handler_param}",
            f"_actor({handler_param})",
            "address",
        )
    if normalized == "bool":
        return f"bool {handler_param}", handler_param, "bool"
    if normalized == "bytes":
        return f"bytes memory {handler_param}", handler_param, "bytes"
    if normalized == "string":
        return f"string memory {handler_param}", handler_param, "string"
    if normalized.startswith("bytes"):
        # Keep ABI width intact for bytesN.
        return (
            f"bytes32 {handler_param}",
            f"bytes{normalized[5:]}({handler_param})"
            if normalized != "bytes32"
            else handler_param,
            normalized,
        )
    return None


def _is_auth_modifier(name: str) -> bool:
    normalized = name.lower().replace("_", "")
    return any(
        normalized.startswith(prefix) or normalized == prefix
        for prefix in _AUTH_MODIFIERS
    )


def _privileged_names(contract: dict[str, Any]) -> set[str]:
    names: set[str] = set()
    access = contract.get("access_control") or {}
    for group in access.get("privileged", []) or []:
        for function in group.get("functions", []) or []:
            if function.get("function"):
                names.add(function["function"])
    for function in access.get("inline_auth", []) or []:
        if function.get("function"):
            names.add(function["function"])
    for group in access.get("guards", []) or []:
        # guard-only functions are still permissionless; handled per modifier
        _ = group
    return names


def _entry_candidates(
    contract: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[str]]:
    privileged = _privileged_names(contract)
    selected: list[dict[str, Any]] = []
    skipped: list[str] = []
    seen: set[str] = set()
    for entry in contract.get("entry_points", []) or []:
        name = str(entry.get("function") or "")
        signature = str(entry.get("signature") or "")
        reasons = set(entry.get("reasons") or [])
        modifiers = [str(item) for item in entry.get("modifiers") or []]
        if name in {"receive", "fallback"}:
            skipped.append(f"{signature}: receive/fallback has no selector")
            continue
        if not reasons.intersection({"state_writer", "payable"}):
            skipped.append(f"{signature}: no state_writer/payable reason")
            continue
        if name in privileged or any(_is_auth_modifier(item) for item in modifiers):
            skipped.append(f"{signature}: privileged/auth function")
            continue
        guards = {"onlywhenunlocked", "nonreentrant", "whennotpaused", "whenpaused", "nodelegatecall", "lock"}
        if any(item.lower().replace("_", "") in guards for item in modifiers):
            skipped.append(f"{signature}: guard-only entry needs an unlock wrapper")
            continue
        types = _param_types(signature)
        if types is None:
            skipped.append(f"{signature}: unreadable signature")
            continue
        if any(
            "[" in item
            or item.startswith("mapping")
            or item.startswith("struct")
            or (item[:1].isupper() and not _SUPPORTED_TYPE.match(item))
            for item in types
        ):
            skipped.append(f"{signature}: unsupported parameter type")
            continue
        key = signature.replace(" ", "")
        if key in seen:
            continue
        seen.add(key)
        selected.append(entry)
    return selected, skipped


def _handler_entries(contract: dict[str, Any]) -> tuple[list[HandlerEntry], list[str]]:
    selected, skipped = _entry_candidates(contract)
    entries: list[HandlerEntry] = []
    for index, entry in enumerate(selected):
        signature = str(entry.get("signature") or "").replace(" ", "")
        types = _param_types(signature) or []
        params: list[tuple[str, str]] = []
        abi_types: list[str] = []
        supported = True
        for param_index, type_name in enumerate(types):
            generated = _type_expression(type_name, param_index)
            if generated is None:
                supported = False
                break
            declaration, expression, abi_type = generated
            params.append((declaration, expression))
            abi_types.append(abi_type)
        if not supported:
            skipped.append(f"{signature}: unsupported generated argument")
            continue
        payable = bool(entry.get("payable"))
        entries.append(
            HandlerEntry(
                index=index,
                function=str(entry.get("function") or ""),
                signature=signature,
                params=params,
                payable=payable,
                function_name=f"call_{index}_{re.sub(r'[^A-Za-z0-9_]', '_', str(entry.get('function') or 'f'))}",
            )
        )
    return entries, skipped


def _amount_expression(entry: HandlerEntry, value_name: str = "value") -> str:
    lowered = entry.function.lower()
    if entry.payable and not entry.params:
        return value_name
    for declaration, expression in entry.params:
        if declaration.startswith(("uint", "int")):
            return expression
    return "0"


def _ghost_operation(entry: HandlerEntry) -> str:
    lowered = entry.function.lower()
    amount = _amount_expression(entry)
    if any(token in lowered for token in ("deposit", "stake", "supply", "lock")):
        return (
            f"ghost_totalDeposited += {amount};\n"
            f"if (actor == attacker) ghost_attackerDeposited += {amount};"
        )
    if any(token in lowered for token in ("withdraw", "redeem", "unstake", "exit")):
        return (
            f"ghost_totalWithdrawn += {amount};\n"
            f"if (actor == attacker) ghost_attackerWithdrawn += {amount};"
        )
    if (
        "claim" in lowered
        or "harvest" in lowered
        or "getreward" in lowered
        or "collectreward" in lowered
    ):
        return (
            "ghost_rewardsClaimed += 1 ether;\n"
            "if (actor == attacker) ghost_attackerClaimed += 1 ether;"
        )
    return ""


def _render_handler(entries: list[HandlerEntry], pragma: str) -> str:
    functions: list[str] = []
    for entry in entries:
        params = list(entry.params)
        value_parameter = ""
        value_setup = ""
        value_expression = ""
        if entry.payable and not entry.params:
            value_parameter = "uint256 valueSeed"
            value_setup = "        uint256 value = bound(valueSeed, 0, 10 ether);\n"
            value_expression = "value"
        parameter_text = ", ".join(item[0] for item in params)
        if value_parameter:
            parameter_text = (
                f"{parameter_text}, {value_parameter}"
                if parameter_text
                else value_parameter
            )
        arguments = ", ".join(item[1] for item in params)
        if entry.payable and not entry.params:
            arguments = ""
        signature = entry.signature
        call_value = (
            f"{{value: {value_expression}}}" if entry.payable and not entry.params else ""
        )
        encoded = f'abi.encodeWithSignature("{signature}"'
        if arguments:
            encoded += f", {arguments}"
        encoded += ")"
        ghost = _ghost_operation(entry)
        ghost_line = (
            "".join(f"            {line}\n" for line in ghost.splitlines())
            if ghost
            else ""
        )
        function_name = entry.function_name
        functions.append(
            f"""    function {function_name}({parameter_text}) public {{
{value_setup}        address actor = ghost_calls % 3 == 0 ? alice : ghost_calls % 3 == 1 ? bob : attacker;
        vm.prank(actor);
        (bool ok, bytes memory ret) = target.call{call_value}({encoded});
        if (!ok && ret.length >= 4) {{
            bytes4 selector;
            assembly {{ selector := mload(add(ret, 32)) }}
            if (selector == bytes4(0x4e487b71)) {{
                assembly {{ revert(add(ret, 32), mload(ret)) }}
            }}
        }}
        if (ok) {{
            ghost_calls += 1;
{ghost_line}        }}
    }}
"""
        )
    return f"""// SPDX-License-Identifier: MIT
pragma solidity {pragma};

import {{Test}} from "forge-std/Test.sol";

/// @notice Bounded stateful handler generated by Centurion Stage 16.1.
contract CenturionHandler is Test {{
    address public target;

    address public constant alice = address(0xA11CE);
    address public constant bob = address(0xB0B);
    address public constant attacker = address(0xBAD);

    uint256 public ghost_totalDeposited;
    uint256 public ghost_totalWithdrawn;
    uint256 public ghost_rewardsClaimed;
    uint256 public ghost_attackerDeposited;
    uint256 public ghost_attackerWithdrawn;
    uint256 public ghost_attackerClaimed;
    uint256 public ghost_calls;
    uint256 public ghost_attackerInitialBalance;
    bool private _initialRecorded;

    constructor(address target_) {{
        target = target_;
    }}

    receive() external payable {{}}

    function recordAttackerInitial() public {{
        require(!_initialRecorded, "already recorded");
        _initialRecorded = true;
        ghost_attackerInitialBalance = attacker.balance;
    }}

    function _actor(address seed) internal pure returns (address) {{
        uint256 bucket = uint256(uint160(seed)) % 3;
        return bucket == 0 ? alice : bucket == 1 ? bob : attacker;
    }}

    function warpTime(uint256 seconds_) public {{
        uint256 delta = bound(seconds_, 1, 7 days);
        vm.warp(block.timestamp + delta);
        vm.roll(block.number + 1 + (delta % 100));
    }}

{''.join(functions)}}}
"""


def _relative_import(project_root: Path, target_file: str, test_dir: Path) -> str:
    path = Path(target_file)
    if not path.is_absolute():
        path = project_root / path
    relative = os.path.relpath(path, test_dir).replace("\\", "/")
    return relative if relative.startswith(".") else f"./{relative}"


def _target_pragma(project_root: Path, target_file: str, fallback: str) -> str:
    path = Path(target_file)
    if not path.is_absolute():
        path = project_root / path
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return fallback
    match = re.search(r"pragma\s+solidity\s+([^;]+);", text)
    return match.group(1).strip() if match else fallback


def _constructor_call(project_root: Path, contract: dict[str, Any]) -> str | None:
    path = Path(str(contract.get("file") or ""))
    if not path.is_absolute():
        path = project_root / path
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    match = re.search(r"\bconstructor\s*\(([^)]*)\)", text)
    if match is None:
        return f"new {contract['name']}()"
    args: list[str] = []
    for part in match.group(1).split(","):
        part = part.strip()
        if not part:
            continue
        type_name = _clean_type(" ".join(part.split()[:-1]))
        if type_name.startswith("address"):
            args.append("address(this)")
        elif type_name.startswith(("uint", "int")):
            args.append("1")
        elif type_name == "bool":
            args.append("true")
        else:
            return None
    return f"new {contract['name']}({', '.join(args)})"


def build_invariant_plan(
    project_root: str | Path,
    surface: dict[str, Any],
    classification: dict[str, Any] | None = None,
    fixture: FixtureMatch | None = None,
    contract: str = "",
) -> InvariantPlan | dict[str, Any]:
    root = Path(project_root).resolve()
    report = _normalize_surface(surface)
    target = _select_contract(report, contract)
    if target is None:
        return {"status": "skipped", "reason": "no attack-surface contract"}
    name = str(target.get("name") or "")
    target_file = str(target.get("file") or "")
    entries, skipped = _handler_entries(target)
    if not entries:
        return {
            "status": "skipped",
            "reason": "no supported state_writer entry points",
            "skipped_functions": skipped,
        }
    pragma = _target_pragma(root, target_file, "^0.8.20")
    handler_source = _render_handler(entries, pragma)
    test_dir = root / "test" / "centurion"
    harness_source = ""
    if fixture is not None:
        shell = render_shell(fixture, test_dir, fallback_pragma=pragma)
        visibility = shell.set_up_visibility
        if shell.set_up_virtual:
            if visibility not in {"public", "internal"}:
                visibility = "public"
            setup = f"""    function setUp() {visibility} override {{
        super.setUp();
        handler = new CenturionHandler(address({shell.target_variable}));
        _bootstrapHandler();
        _registerHandler();
    }}
"""
            imports = [
                f'import {{{shell.base_contract}}} from "{shell.import_path}";',
                'import {CenturionHandler} from "./CenturionHandler.sol";',
            ]
            base = shell.base_contract
            target_expr = f"address({shell.target_variable})"
        elif (
            fixture.fixture.is_abstract
            or visibility not in {"public", "internal"}
        ):
            return {
                "status": "skipped",
                "reason": (
                    "fixture setUp is not virtual and cannot be wrapped "
                    f"({visibility}{', abstract' if fixture.fixture.is_abstract else ''})"
                ),
                "skipped_functions": skipped,
            }
        else:
            # A non-virtual setUp cannot be overridden. Compose it through a
            # harness instead: deploy the audited fixture, call its inherited
            # setUp() once, and expose the already-deployed target.
            harness_source = f"""contract CenturionHarness is {shell.base_contract} {{
    function centurionSetUp() public {{
        setUp();
    }}

    function centurionTarget() public view returns (address) {{
        return address({shell.target_variable});
    }}
}}

"""
            setup = """    CenturionHarness internal harness;

    function setUp() public {
        harness = new CenturionHarness();
        harness.centurionSetUp();
        handler = new CenturionHandler(harness.centurionTarget());
        _bootstrapHandler();
        _registerHandler();
    }
"""
            imports = [
                f'import {{{shell.base_contract}}} from "{shell.import_path}";',
                'import {CenturionHandler} from "./CenturionHandler.sol";',
            ]
            base = "Test"
            target_expr = "harness.centurionTarget()"
        pragma = shell.pragma
    else:
        constructor = _constructor_call(root, target)
        if constructor is None:
            return {
                "status": "skipped",
                "reason": "standalone target constructor is unsupported",
                "skipped_functions": skipped,
            }
        import_path = _relative_import(root, target_file, test_dir)
        setup = f"""    {name} internal target;

    constructor() {{
        target = {constructor};
        handler = new CenturionHandler(address(target));
        _bootstrapHandler();
    }}

    function setUp() public {{
        _registerHandler();
    }}
"""
        imports = [
            f'import {{{name}}} from "{import_path}";',
            'import {CenturionHandler} from "./CenturionHandler.sol";',
        ]
        base = "Test"
        target_expr = "address(target)"
    selector_lines = []
    for entry in entries:
        selector_lines.append(
            f"        selectors[{entry.index}] = CenturionHandler.{entry.function_name}.selector;"
        )
    if len(entries) > 0:
        selector_lines.append("        selectors[selectors.length - 1] = CenturionHandler.warpTime.selector;")
    # warpTime is not one of the target calls; append it explicitly.
    selector_lines.append(
        f"        // {len(entries)} target wrappers + warpTime"
    )
    # Medusa cannot interpret Foundry's targetContract()/targetSelector()
    # registration.  Expose the handler wrappers directly on the invariant
    # contract so Medusa's targetContracts=[CenturionInvariant] actually fuzzes
    # the protocol, while Forge keeps using the handler registration above.
    medusa_wrappers = ""
    if fixture is None:
        wrapper_lines: list[str] = []
        for entry in entries:
            params = list(entry.params)
            if entry.payable and not entry.params:
                params.append(("uint256 valueSeed", "valueSeed"))
            declarations = ", ".join(item[0] for item in params)
            arguments = ", ".join(item[0].split()[-1] for item in params)
            wrapper_lines.append(
                f"    function {entry.function_name}({declarations}) public {{\n"
                f"        handler.{entry.function_name}({arguments});\n"
                "    }\n"
            )
        wrapper_lines.append(
            "    function warpTime(uint256 seconds_) public {\n"
            "        handler.warpTime(seconds_);\n"
            "    }\n"
        )
        medusa_wrappers = "\n".join(wrapper_lines)
    public_state = {
        str(variable.get("name"))
        for variable in target.get("state_variables", []) or []
        if variable.get("visibility") == "public"
    }
    supply_name = "totalSupply" if "totalSupply" in public_state else ""
    backing_name = next(
        (
            name
            for name in ("totalAssets", "totalStaked", "totalDebt", "totalCollateral")
            if name in public_state
        ),
        "",
    )
    supply_invariant = ""
    if supply_name and backing_name:
        supply_invariant = f"""    function invariant_supply_backing() public view returns (bool) {{
        uint256 supply = _readUint({target_expr}, bytes4(keccak256("{supply_name}()")));
        if (supply == 0) return true;
        uint256 backing = _readUint({target_expr}, bytes4(keccak256("{backing_name}()")));
        assertGt(backing, 0, "supply exists but {backing_name} is zero");
        return true;
    }}

"""
    invariant_source = f"""// SPDX-License-Identifier: MIT
pragma solidity {pragma};

import {{Test}} from "forge-std/Test.sol";
{chr(10).join(imports)}

{harness_source}contract CenturionInvariant is {base} {{
    CenturionHandler internal handler;

{setup}
    function _bootstrapHandler() internal {{
        vm.deal(handler.alice(), 100 ether);
        vm.deal(handler.bob(), 100 ether);
        vm.deal(handler.attacker(), 100 ether);
        vm.deal(address(handler), 1_000 ether);
        handler.recordAttackerInitial();
    }}

    function _registerHandler() internal {{
        targetContract(address(handler));
        bytes4[] memory selectors = new bytes4[]({len(entries) + 1});
{chr(10).join(selector_lines)}
        targetSelector(FuzzSelector({{addr: address(handler), selectors: selectors}}));
    }}

    function _readUint(address who, bytes4 selector) internal view returns (uint256 value) {{
        (bool ok, bytes memory data) = who.staticcall(abi.encodeWithSelector(selector));
        if (ok && data.length >= 32) {{
            value = abi.decode(data, (uint256));
        }}
    }}

{medusa_wrappers}
{supply_invariant}    function invariant_solvency() public view returns (bool) {{
        assertGe(
            {target_expr}.balance + handler.ghost_totalWithdrawn(),
            handler.ghost_totalDeposited() + handler.ghost_rewardsClaimed(),
            "stateful solvency: balance + withdrawn < deposited + claimed"
        );
        return true;
    }}

    function invariant_no_free_money() public view returns (bool) {{
        assertLe(
            handler.attacker().balance,
            handler.ghost_attackerInitialBalance()
                + handler.ghost_attackerClaimed()
                + handler.ghost_attackerWithdrawn(),
            "stateful no-free-money: attacker balance increased beyond funded rewards"
        );
        return true;
    }}
}}
"""
    return InvariantPlan(
        contract=target,
        fixture=fixture,
        handler_source=handler_source,
        invariant_source=invariant_source,
        handler_name="CenturionHandler",
        invariant_name="CenturionInvariant",
        entries=entries,
        skipped=skipped,
        pragma=pragma,
    )


def _parse_sequence(trace: str) -> list[str]:
    sequence: list[str] = []
    collecting = False
    for line in trace.splitlines():
        if "Sequence" in line and ("[" in line or ":" in line):
            collecting = True
            continue
        if not collecting:
            continue
        stripped = line.strip()
        if not stripped:
            continue
        if "calldata=" in stripped or stripped.startswith("["):
            sequence.append(stripped)
        elif "CenturionHandler." in stripped:
            sequence.append(stripped)
        elif sequence:
            break
    return sequence


def _broken_invariant(trace: str) -> str:
    match = re.search(r"\[FAIL:\s*([^\]]+)\]", trace)
    if match:
        return match.group(1).strip()
    match = re.search(r"(invariant_[A-Za-z0-9_]+)", trace)
    return match.group(1) if match else ""


def run_stateful_invariants(
    project_root: str | Path,
    surface: dict[str, Any],
    classification: dict[str, Any] | None = None,
    fixtures: Iterable[Any] | None = None,
    fixture: FixtureMatch | None = None,
    contract: str = "",
    runs: int = 256,
    depth: int = 32,
    forge_runner: Any | None = None,
    out_dir: str | Path | None = None,
) -> dict[str, Any]:
    root = Path(project_root).resolve()
    report = _normalize_surface(surface)
    target = _select_contract(report, contract)
    if target is None:
        return {"status": "skipped", "reason": "no attack-surface contract"}
    if fixture is None and fixtures:
        fixture = match_fixture(
            fixtures,
            str(target.get("name") or ""),
            str(target.get("file") or ""),
            purpose="invariant",
        )
    plan = build_invariant_plan(
        root,
        report,
        classification=classification,
        fixture=fixture,
        contract=str(target.get("name") or ""),
    )
    if isinstance(plan, dict):
        return plan
    output = Path(out_dir) if out_dir else root / "centurion_output" / "invariants"
    output.mkdir(parents=True, exist_ok=True)
    handler_path = output / f"{plan.handler_name}.sol"
    invariant_path = output / f"{plan.invariant_name}.t.sol"
    handler_path.write_text(plan.handler_source, encoding="utf-8")
    invariant_path.write_text(plan.invariant_source, encoding="utf-8")
    test_dir = root / "test" / "centurion"
    test_dir.mkdir(parents=True, exist_ok=True)
    runtime_handler = test_dir / f"{plan.handler_name}.sol"
    runtime_handler.write_text(plan.handler_source, encoding="utf-8")
    forge = forge_runner or ForgeExecutor(root)
    if not getattr(forge, "available", True):
        return {
            "status": "skipped",
            "reason": "forge not installed",
            "handler": str(handler_path),
            "invariant": str(invariant_path),
        }
    try:
        result = forge.run_invariant(
            plan.invariant_source,
            plan.invariant_name,
            runs=runs,
            depth=depth,
        )
    finally:
        try:
            runtime_handler.unlink()
        except OSError:
            pass
    trace = str(result.get("trace") or "")
    sequence = _parse_sequence(trace)
    if result.get("compiler_error"):
        status = "failed"
        reason = str(result.get("compiler_error"))[-1000:]
    elif result.get("status") == "passed":
        status = "passed"
        reason = ""
    elif result.get("status") in {"failed", "unknown"}:
        status = "confirmed" if sequence or _broken_invariant(trace) else "failed"
        reason = "invariant failure" if status == "confirmed" else "forge failed without sequence"
    else:
        status = "skipped"
        reason = str(result.get("reason") or "forge unavailable")
    broken = _broken_invariant(trace) if status == "confirmed" else ""
    payload = {
        "status": status,
        "runner": "forge-invariant",
        "contract": plan.contract.get("name"),
        "runs": runs,
        "depth": depth,
        "broken_invariant": broken,
        "sequence": sequence,
        "reason": reason,
        "skipped_functions": plan.skipped,
        "entries": [entry.signature for entry in plan.entries],
        "handler": str(handler_path),
        "invariant": str(invariant_path),
        "trace": trace[-12000:],
        "returncode": result.get("returncode"),
    }
    (output / "invariant_result.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return payload
