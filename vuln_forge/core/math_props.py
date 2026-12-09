"""Executable math properties for Centurion Step 4.

Halmos is optional. The generated harness contains both ``check_*`` functions
(Halmos symbolic entry points) and ``testFuzz_*`` functions (Foundry fuzzing),
so the same properties run with either backend.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MATH_NAMES = (
    "convertToShares",
    "convertToAssets",
    "upscale",
    "calculateHealth",
    "computeDelta",
    "mulDiv",
    "mulUp",
    "mulDown",
)

_UINT = re.compile(r"\buint\d*\b")
_FUNCTION = re.compile(
    r"\bfunction\s+([A-Za-z_]\w*)\s*\(([^)]*)\)([^;{]*)[{;]", re.DOTALL
)
_CONTRACT = re.compile(r"\b(contract|library)\s+([A-Za-z_]\w*)")


@dataclass
class MathTarget:
    function: str
    args: str
    file: str
    line: int
    contract: str
    kind: str
    visibility: str
    mutability: str
    returns: str = ""
    constructor_args: str = ""
    source_text: str = ""
    deployable: bool = True
    properties: list[str] = field(default_factory=list)
    pair: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "function": self.function,
            "args": self.args,
            "file": self.file,
            "line": self.line,
            "contract": self.contract,
            "kind": self.kind,
            "visibility": self.visibility,
            "mutability": self.mutability,
            "returns": self.returns,
            "constructor_args": self.constructor_args,
            "deployable": self.deployable,
            "properties": self.properties,
            "pair": self.pair,
        }


def _params(raw: str) -> list[tuple[str, str]]:
    result: list[tuple[str, str]] = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        match = re.match(r"(.+?)\s+([A-Za-z_]\w*)$", part)
        if match:
            result.append((match.group(1).strip(), match.group(2)))
    return result


def _constructor_args(text: str) -> str:
    match = re.search(r"\bconstructor\s*\(([^)]*)\)", text)
    return match.group(1).strip() if match else ""


def _nearest_contract(text: str, position: int) -> tuple[str, str]:
    prefix = text[:position]
    matches = list(_CONTRACT.finditer(prefix))
    if not matches:
        return "", "contract"
    return matches[-1].group(2), matches[-1].group(1)


def extract_math_targets(project_root: str | Path) -> list[dict[str, Any]]:
    root = Path(project_root)
    targets: dict[tuple[str, str, int], MathTarget] = {}
    pair_candidates: dict[tuple[str, str], str] = {}
    for path in sorted(root.rglob("*.sol")):
        if any(part in {".git", "lib", "node_modules", "target", "out", "cache"} for part in path.parts):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        relative = str(path.relative_to(root)).replace("\\", "/")
        for contract_match in _CONTRACT.finditer(text):
            if contract_match.group(1) == "contract":
                pair_candidates[(contract_match.group(2), relative)] = text
        for match in _FUNCTION.finditer(text):
            name = match.group(1)
            if name not in MATH_NAMES:
                continue
            contract, kind = _nearest_contract(text, match.start())
            if not contract:
                continue
            signature_tail = match.group(3)
            visibility_match = re.search(r"\b(external|public|internal|private)\b", signature_tail)
            visibility = visibility_match.group(1) if visibility_match else "external"
            mutability_match = re.search(r"\b(pure|view|payable)\b", signature_tail)
            mutability = mutability_match.group(1) if mutability_match else "nonpayable"
            returns_match = re.search(r"\breturns\s*\(([^)]*)\)", signature_tail)
            target = MathTarget(
                function=name,
                args=match.group(2).strip(),
                file=relative,
                line=text.count("\n", 0, match.start()) + 1,
                contract=contract,
                kind=kind,
                visibility=visibility,
                mutability=mutability,
                returns=returns_match.group(1).strip() if returns_match else "",
                constructor_args=_constructor_args(text) if kind == "contract" else "",
                source_text=text,
            )
            if kind == "contract" and target.constructor_args:
                target.deployable = False
            if kind == "contract" and target.visibility not in {"external", "public"}:
                target.deployable = False
            targets[(name, relative, target.line)] = target
    result = list(targets.values())
    by_contract: dict[tuple[str, str], list[MathTarget]] = {}
    for target in result:
        by_contract.setdefault((target.contract, target.file), []).append(target)
    for target in result:
        siblings = by_contract[(target.contract, target.file)]
        if target.function == "convertToShares":
            if target.kind == "contract" and any(
                item.function == "convertToAssets" for item in siblings
            ):
                target.properties.append("roundtrip")
            target.properties.append("monotonic")
        elif target.function == "mulDiv" and len(
            [part for part in target.args.split(",") if part.strip()]
        ) == 3:
            target.properties.append("muldiv_no_leak")
    for (contract, file), source_text in pair_candidates.items():
        pair = _pair_target(contract, file, source_text)
        if pair is not None:
            result.append(pair)
    return [target.to_dict() for target in result if target.properties and target.deployable]


def _pair_target(contract: str, file: str, text: str) -> MathTarget | None:
    functions: dict[str, MathTarget] = {}
    for match in _FUNCTION.finditer(text):
        name = match.group(1)
        if name not in {"deposit", "withdraw", "redeem", "mint"}:
            continue
        owner, kind = _nearest_contract(text, match.start())
        if owner != contract or kind != "contract":
            continue
        signature_tail = match.group(3)
        visibility_match = re.search(r"\b(external|public|internal|private)\b", signature_tail)
        visibility = visibility_match.group(1) if visibility_match else "external"
        mutability_match = re.search(r"\b(pure|view|payable)\b", signature_tail)
        mutability = mutability_match.group(1) if mutability_match else "nonpayable"
        returns_match = re.search(r"\breturns\s*\(([^)]*)\)", signature_tail)
        functions[name] = MathTarget(
            function=name,
            args=match.group(2).strip(),
            file=file,
            line=text.count("\n", 0, match.start()) + 1,
            contract=contract,
            kind=kind,
            visibility=visibility,
            mutability=mutability,
            returns=returns_match.group(1).strip() if returns_match else "",
            constructor_args=_constructor_args(text),
            source_text=text,
        )
    deposit = functions.get("deposit")
    if deposit is None:
        return None
    if deposit.visibility not in {"external", "public"}:
        return None
    if deposit.args.strip() or deposit.mutability != "payable":
        return None
    if _constructor_args(text):
        return None
    shares_getter = ""
    if re.search(r"\bpublic\s+shares\b", text):
        shares_getter = "shares"
    elif re.search(r"\bpublic\s+balanceOf\b", text):
        shares_getter = "balanceOf"
    pair: dict[str, Any] = {"shares_getter": shares_getter}
    properties = ["deposit_nonzero_shares"]
    if "withdraw" in functions:
        pair["withdraw"] = functions["withdraw"].function
        properties.extend(
            ["deposit_withdraw_roundtrip", "dust_donation_no_share_leak"]
        )
    elif "redeem" in functions:
        pair["redeem"] = functions["redeem"].function
        properties.append("deposit_withdraw_roundtrip")
    if (
        "mint" in functions
        and "redeem" in functions
        and functions["mint"].mutability == "payable"
    ):
        pair["mint"] = functions["mint"].function
        pair["mint_redeem"] = True
        properties.append("mint_redeem_no_arbitrage")
    if not shares_getter:
        properties = [
            name
            for name in properties
            if name not in {"deposit_nonzero_shares", "dust_donation_no_share_leak"}
        ]
    if not properties:
        return None
    deposit.properties = properties
    deposit.pair = pair
    return deposit


def _constructor_args_supported(args: str) -> bool:
    for param_type, _ in _params(args):
        cleaned = re.sub(r"\b(memory|calldata|storage|payable)\b", " ", param_type)
        if "[" in cleaned or cleaned.startswith(("mapping", "struct")):
            return False
    return True


def _arg_names(target: dict[str, Any]) -> list[tuple[str, str]]:
    return _params(str(target.get("args", "")))


def _call(target: dict[str, Any], instance: str, args: list[str]) -> str:
    if target["kind"] == "library":
        return f"{target['contract']}.{target['function']}({', '.join(args)})"
    return f"{instance}.{target['function']}({', '.join(args)})"


def _function_name(target: dict[str, Any], property_name: str) -> str:
    return re.sub(
        r"[^A-Za-z0-9]",
        "_",
        f"{property_name}_{target['contract']}_{target['function']}",
    )


def _property_body(target: dict[str, Any], property_name: str) -> str:
    contract = target["contract"]
    instance = f"target_{contract}"
    if property_name == "roundtrip":
        assets = _call(
            target,
            instance,
            ["assets"],
        )
        return f"""        uint256 assets = 1 + (x % 1e30);
        uint256 shares = {assets};
        uint256 back = {instance}.convertToAssets(shares);
        assertLe(back, assets, "convertToAssets(convertToShares(x)) <= x");"""
    if property_name == "monotonic":
        return f"""        uint256 a = x % 1e30;
        uint256 b = a + (y % (1e30 - a + 1));
        assertLe(
            {_call(target, instance, ['a'])},
            {_call(target, instance, ['b'])},
            "convertToShares must be monotonic"
        );"""
    if property_name == "muldiv_no_leak":
        return f"""        uint256 a = x % 1e30;
        uint256 b = y % 1e30;
        uint256 c = 1 + (z % 1e30);
        uint256 exact = (a * b) / c;
        uint256 result = {_call(target, instance, ['a', 'b', 'c'])};
        assertGe(result, exact, "mulDiv rounded below floor");
        assertLe(result, exact + 1, "mulDiv leaked more than one wei");"""
    pair = target.get("pair") or {}
    if property_name == "deposit_withdraw_roundtrip":
        withdraw = pair.get("withdraw")
        if not withdraw:
            return ""
        return f"""        uint256 amount = 1 + (x % 1e24);
        vm.deal(address(this), amount);
        uint256 before = address(this).balance;
        {instance}.deposit{{value: amount}}();
        {instance}.{withdraw}(amount);
        assertLe(address(this).balance, before, "withdraw returned more than deposited");"""
    if property_name == "dust_donation_no_share_leak":
        withdraw = pair.get("withdraw")
        getter = pair.get("shares_getter")
        if not withdraw or not getter:
            return ""
        return f"""        uint256 amount = 1 ether;
        vm.deal(address(this), amount);
        {instance}.deposit{{value: amount}}();
        uint256 sharesBefore = {instance}.{getter}(address(this));
        vm.deal(address({instance}), address({instance}).balance + 1);
        {instance}.{withdraw}(1);
        uint256 sharesAfter = {instance}.{getter}(address(this));
        assertLt(sharesAfter, sharesBefore, "dust withdrawal must burn shares");"""
    if property_name == "deposit_nonzero_shares":
        getter = pair.get("shares_getter")
        if not getter:
            return ""
        return f"""        uint256 amount = 1 + (x % 1e24);
        vm.deal(address(this), amount);
        {instance}.deposit{{value: amount}}();
        assertGt({instance}.{getter}(address(this)), 0, "deposit minted zero shares");"""
    if property_name == "mint_redeem_no_arbitrage":
        mint = pair.get("mint")
        redeem = pair.get("redeem")
        if not mint or not redeem:
            return ""
        return f"""        uint256 shares = 1 + (x % 1e24);
        uint256 before = address(this).balance;
        vm.deal(address(this), shares);
        {instance}.{mint}{{value: shares}}(shares);
        {instance}.{redeem}(shares);
        assertLe(address(this).balance, before, "mint/redeem roundtrip extracted value");"""
    return ""


def _split_top_level(value: str) -> tuple[str, str]:
    depth = 0
    for index, char in enumerate(value):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            return value[:index].strip(), value[index + 1 :].strip()
    return value.strip(), ""


def _halmos_assertions(body: str) -> str:
    """Rewrite forge-std require-based assertions to Solidity ``assert``.

    Halmos reports a failed ``require`` as an unhelpful "all paths reverted"
    ERROR.  Solidity ``assert`` is classified as a real counterexample.
    """
    operators = {
        "Gt": ">",
        "Ge": ">=",
        "Lt": "<",
        "Le": "<=",
        "Eq": "==",
    }
    pattern = re.compile(
        r"assert(Gt|Ge|Lt|Le|Eq)\s*\((.*?),\s*\"[^\"]*\"\s*\)\s*;",
        re.DOTALL,
    )

    def replace(match: re.Match[str]) -> str:
        left, right = _split_top_level(match.group(2))
        return f"assert({left} {operators[match.group(1)]} {right});"

    return pattern.sub(replace, body)


def symbolic_source(targets: list[dict[str, Any]], harness: str = "CenturionSymbolic") -> str:
    """Generate real properties for Halmos (check_) and Forge fuzz (testFuzz_)."""
    usable = [target for target in targets if target.get("properties")]
    imports: dict[str, None] = {}
    contracts: dict[str, dict[str, Any]] = {}
    for target in usable:
        imports[target["file"]] = None
        if target["kind"] == "contract":
            contracts[target["contract"]] = target
    lines = ["// SPDX-License-Identifier: MIT", "pragma solidity ^0.8.20;", "",
             'import {Test} from "forge-std/Test.sol";']
    for file in imports:
        lines.append(f'import "../../{file}";')
    lines.extend(["", f"contract {harness} is Test {{"])
    for name in contracts:
        lines.append(f"    {name} internal target_{name};")
    lines.extend(["", "    receive() external payable {}", "", "    function setUp() public {"])
    for name, target in contracts.items():
        if target.get("constructor_args"):
            lines.append(f"        // target_{name} requires constructor args; deploy externally")
        else:
            lines.append(f"        target_{name} = new {name}();")
    lines.extend(["    }", ""])
    for target in usable:
        for property_name in target["properties"]:
            fname = _function_name(target, property_name)
            arg_count = 3 if property_name == "muldiv_no_leak" else 2 if property_name == "monotonic" else 1
            sig_args = ", ".join(f"uint256 {name}" for name in ["x", "y", "z"][:arg_count])
            body = _property_body(target, property_name)
            if not body:
                continue
            comment = (
                f"    /// @notice {property_name} for {target['contract']}.{target['function']} "
                f"({target['file']}:{target['line']})."
            )
            lines.append(comment)
            lines.append(f"    function check_{fname}({sig_args}) public {{")
            lines.append(_halmos_assertions(body))
            lines.append("    }")
            lines.append("")
            lines.append(f"    function testFuzz_{fname}({sig_args}) public {{")
            lines.append(body)
            lines.append("    }")
            lines.append("")
    lines.append("}")
    return "\n".join(lines) + "\n"
