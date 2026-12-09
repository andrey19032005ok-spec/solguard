"""Executable math properties for Centurion Step 4.

Halmos is optional. The generated harness contains both ``check_*`` functions
(Halmos symbolic entry points) and ``testFuzz_*`` functions (Foundry fuzzing),
so the same properties run with either backend.

Stage 21 adds non-payable ERC-20 vault pairs.  Halmos 0.2.0 does not support
Foundry's ERC-20 ``deal`` cheatcode, so ``check_*`` funds a local mock token via
``mint`` while ``testFuzz_*`` uses the real ``deal`` cheatcode.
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
_TOKEN_GETTER = re.compile(
    r"\bfunction\s+(asset|token|underlying)\s*\(\s*\)", re.DOTALL
)
_PUBLIC_TOKEN = re.compile(
    r"\b(?:address|IERC20|ERC20)\s+public\s+(?:immutable\s+)?(asset|token|underlying)\b"
)
_SHARES_GETTERS = ("shares", "balanceOf", "sharesOf", "getShares")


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
    depth = 0
    current: list[str] = []
    parts: list[str] = []
    for char in raw:
        if char in "([":
            depth += 1
        elif char in ")]":
            depth = max(0, depth - 1)
        if char == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    tail = "".join(current).strip()
    if tail:
        parts.append(tail)
    for part in parts:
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


def _clean_type(type_name: str) -> str:
    return " ".join(
        part
        for part in type_name.replace("memory", " ").replace("calldata", " ").split()
        if part not in {"storage", "payable"}
    )


def _arg_types(args: str) -> list[str]:
    return [_clean_type(param_type) for param_type, _ in _params(args)]


def _is_entry(target: MathTarget) -> bool:
    if target.visibility not in {"external", "public"}:
        return False
    types = _arg_types(target.args)
    if not types or not types[0].startswith("uint"):
        return False
    if len(types) == 1:
        return True
    return len(types) == 2 and types[1].startswith("address")


def _is_exit(target: MathTarget) -> bool:
    if target.visibility not in {"external", "public"}:
        return False
    types = _arg_types(target.args)
    if not types or not types[0].startswith("uint"):
        return False
    if len(types) == 1:
        return True
    if len(types) != 3:
        return False
    return types[1].startswith("address") and types[2].startswith("address")


def _token_getter(text: str) -> str:
    match = _TOKEN_GETTER.search(text)
    if match:
        return match.group(1)
    match = _PUBLIC_TOKEN.search(text)
    return match.group(1) if match else ""


def _shares_getter(text: str) -> str:
    for name in _SHARES_GETTERS:
        if re.search(rf"\b(?:mapping\s*\([^)]*\)\s+public|uint256\s+public)\s+{name}\b", text):
            return name
        if re.search(rf"\bfunction\s+{name}\s*\(\s*address", text):
            return name
    return ""


def extract_math_targets(project_root: str | Path) -> list[dict[str, Any]]:
    root = Path(project_root)
    targets: dict[tuple[str, str, int], MathTarget] = {}
    pair_candidates: dict[tuple[str, str], str] = {}
    for path in sorted(root.rglob("*.sol")):
        if any(
            part in {".git", "lib", "node_modules", "target", "out", "cache"}
            for part in path.parts
        ):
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
            visibility_match = re.search(
                r"\b(external|public|internal|private)\b", signature_tail
            )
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
    mint = functions.get("mint")
    entry = None
    entry_kind = ""
    mode = ""
    if deposit is not None and deposit.visibility in {"external", "public"}:
        types = _arg_types(deposit.args)
        if deposit.mutability == "payable" and not types:
            entry = deposit
            entry_kind = "deposit"
            mode = "eth"
        elif deposit.mutability == "nonpayable" and _is_entry(deposit):
            entry = deposit
            entry_kind = "deposit"
            mode = "erc20"
    if entry is None and mint is not None and mint.mutability == "nonpayable" and _is_entry(mint):
        entry = mint
        entry_kind = "mint"
        mode = "erc20"
    if entry is None:
        return None

    withdraw = functions.get("withdraw")
    redeem = functions.get("redeem")
    exit_target = None
    exit_kind = ""
    if withdraw is not None and _is_exit(withdraw):
        exit_target = withdraw
        exit_kind = "withdraw"
    elif redeem is not None and _is_exit(redeem):
        exit_target = redeem
        exit_kind = "redeem"
    if exit_target is None:
        return None

    token_getter = _token_getter(text)
    constructor_token = any(
        param_type.startswith("address")
        for param_type, _ in _params(entry.constructor_args)
    )
    if mode == "erc20" and not token_getter and not constructor_token:
        return None
    shares_getter = _shares_getter(text)
    if mode == "erc20" and not shares_getter and not exit_target:
        return None
    if _constructor_args(text) and not _constructor_supported(entry.constructor_args, mode):
        return None

    pair: dict[str, Any] = {
        "mode": mode,
        "entry_kind": entry_kind,
        "entry_args": _arg_types(entry.args),
        "exit_kind": exit_kind,
        "exit_args": _arg_types(exit_target.args),
        "token_getter": token_getter,
        "constructor_token": constructor_token,
        "symbolic_token": mode == "erc20" and (constructor_token or bool(token_getter)),
        "shares_getter": shares_getter,
    }
    properties = ["deposit_nonzero_shares"]
    properties.extend(["deposit_withdraw_roundtrip", "dust_donation_no_share_leak"])
    if entry_kind == "mint" and exit_kind == "redeem":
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
    entry.properties = properties
    entry.pair = pair
    return entry


def _constructor_supported(args: str, mode: str) -> bool:
    if mode != "erc20":
        return not args.strip()
    for param_type, _ in _params(args):
        cleaned = _clean_type(param_type)
        if "[" in cleaned or cleaned.startswith(("mapping", "struct")):
            return False
    return True


def _constructor_args_supported(args: str) -> bool:
    for param_type, _ in _params(args):
        cleaned = _clean_type(param_type)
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


def _pair_args(types: list[str], amount: str) -> list[str]:
    args: list[str] = []
    for type_name in types:
        if type_name.startswith("uint"):
            args.append(amount)
        elif type_name.startswith("address"):
            args.append("address(this)")
    return args


def _call_signature(instance: str, name: str, types: list[str], amount: str) -> str:
    return f"{instance}.{name}({', '.join(_pair_args(types, amount))})"


def _pair_entry_call(pair: dict[str, Any], instance: str, amount: str) -> str:
    name = pair.get("entry_kind", "deposit")
    args = ", ".join(_pair_args(pair.get("entry_args") or [], amount))
    if pair.get("mode") == "eth":
        return f"{instance}.{name}{{value: {amount}}}({args})"
    return f"{instance}.{name}({args})"


def _pair_balance(pair: dict[str, Any], instance: str, token: str) -> str:
    if pair.get("mode") == "erc20":
        return f"{token}.balanceOf(address(this))"
    return "address(this).balance"


def _pair_fund(pair: dict[str, Any], token: str, amount: str, *, halmos: bool) -> str:
    if pair.get("mode") != "erc20":
        return f"        vm.deal(address(this), {amount});"
    if halmos:
        return (
            f"        {token}.mint(address(this), {amount});\n"
            f"        {token}.approve(address(target_{pair['contract']}), {amount});"
        )
    return (
        f"        _centurionDeal(address({token}), address(this), {amount});\n"
        f"        {token}.approve(address(target_{pair['contract']}), {amount});"
    )


def _property_body(
    target: dict[str, Any],
    property_name: str,
    *,
    halmos: bool = False,
) -> str:
    contract = target["contract"]
    instance = f"target_{contract}"
    token = f"token_{contract}"
    pair = target.get("pair") or {}
    pair["contract"] = contract
    if property_name == "roundtrip":
        assets = _call(target, instance, ["assets"])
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
    if property_name == "deposit_nonzero_shares":
        getter = pair.get("shares_getter")
        if not getter:
            return ""
        funding = _pair_fund(pair, token, "amount", halmos=halmos)
        entry = _pair_entry_call(pair, instance, "amount")
        return f"""        uint256 amount = 1 + (x % 1e24);
{funding}
        {entry};
        assertGt({instance}.{getter}(address(this)), 0, "deposit minted zero shares");"""
    if property_name == "deposit_withdraw_roundtrip":
        funding = _pair_fund(pair, token, "amount", halmos=halmos)
        before = _pair_balance(pair, instance, token)
        entry = _pair_entry_call(pair, instance, "amount")
        exit_call = _call_signature(
            instance,
            pair.get("exit_kind", "withdraw"),
            pair.get("exit_args") or [],
            "amount",
        )
        return f"""        uint256 amount = 1 + (x % 1e24);
{funding}
        uint256 before = {before};
        {entry};
        {exit_call};
        assertLe({before}, before, "withdraw returned more than deposited");"""
    if property_name == "dust_donation_no_share_leak":
        getter = pair.get("shares_getter")
        if not getter:
            return ""
        funding = _pair_fund(pair, token, "amount", halmos=halmos)
        entry = _pair_entry_call(pair, instance, "amount")
        if pair.get("mode") == "eth":
            donation = f"vm.deal(address({instance}), address({instance}).balance + 1);"
        else:
            if halmos:
                donation_fund = f"        {token}.mint(address(this), 1);\n"
            else:
                donation_fund = (
                    f"        _centurionDeal(address({token}), address(this), 1);\n"
                )
            donation = (
                f"{donation_fund}"
                f"        {token}.transfer(address({instance}), 1);"
            )
        exit_call = _call_signature(
            instance,
            pair.get("exit_kind", "withdraw"),
            pair.get("exit_args") or [],
            "1",
        )
        return f"""        uint256 amount = 1 ether;
{funding}
        {entry};
        uint256 sharesBefore = {instance}.{getter}(address(this));
        {donation}
        {exit_call};
        uint256 sharesAfter = {instance}.{getter}(address(this));
        assertLt(sharesAfter, sharesBefore, "dust withdrawal must burn shares");"""
    if property_name == "mint_redeem_no_arbitrage":
        if not pair.get("mint_redeem"):
            return ""
        funding = _pair_fund(pair, token, "shares", halmos=halmos)
        before = _pair_balance(pair, instance, token)
        mint_call = _call_signature(
            instance,
            "mint",
            pair.get("entry_args") or [],
            "shares",
        )
        redeem_call = _call_signature(
            instance,
            "redeem",
            pair.get("exit_args") or [],
            "shares",
        )
        return f"""        uint256 shares = 1 + (x % 1e24);
{funding}
        uint256 before = {before};
        {mint_call};
        {redeem_call};
        assertLe({before}, before, "mint/redeem roundtrip extracted value");"""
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


def _constructor_deploy(target: dict[str, Any], token: str) -> str:
    args: list[str] = []
    token_used = False
    for param_type, _ in _params(str(target.get("constructor_args") or "")):
        cleaned = _clean_type(param_type)
        if cleaned.startswith("address"):
            if token and not token_used:
                args.append(token)
                token_used = True
            else:
                args.append("address(this)")
        elif cleaned.startswith(("uint", "int")):
            args.append("1")
        elif cleaned == "bool":
            args.append("true")
        else:
            return ""
    return f"new {target['contract']}({', '.join(args)})"


def _mock_token_source() -> str:
    return """contract CenturionErc20 {
    string public name = "Centurion Token";
    string public symbol = "CTN";
    uint8 public decimals = 18;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external {
        totalSupply += amount;
        balanceOf[to] += amount;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "balance");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount)
        external
        returns (bool)
    {
        require(balanceOf[from] >= amount, "balance");
        require(allowance[from][msg.sender] >= amount, "allowance");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

interface CenturionVmStore {
    function store(address target, bytes32 slot, bytes32 value) external;
}
"""


def symbolic_source(targets: list[dict[str, Any]], harness: str = "CenturionSymbolic") -> str:
    """Generate real properties for Halmos (check_) and Forge fuzz (testFuzz_)."""
    usable = [target for target in targets if target.get("properties")]
    imports: dict[str, None] = {}
    contracts: dict[str, dict[str, Any]] = {}
    for target in usable:
        imports[target["file"]] = None
        if target["kind"] == "contract":
            contracts[target["contract"]] = target
    has_erc20 = any(
        (target.get("pair") or {}).get("mode") == "erc20" for target in usable
    )
    lines = ["// SPDX-License-Identifier: MIT", "pragma solidity ^0.8.20;", "",
             'import {Test} from "forge-std/Test.sol";']
    for file in imports:
        lines.append(f'import "../../{file}";')
    lines.extend(["", f"contract {harness} is Test {{"])
    for name in contracts:
        lines.append(f"    {name} internal target_{name};")
        if (contracts[name].get("pair") or {}).get("mode") == "erc20":
            lines.append(f"    CenturionErc20 internal token_{name};")
    lines.extend(["", "    receive() external payable {}"])
    if has_erc20:
        lines.extend(
            [
                "",
                "    function _centurionDeal(address token, address to, uint256 amount)",
                "        internal",
                "    {",
                '        (bool ok,) = token.call(',
                '            abi.encodeWithSignature("mint(address,uint256)", to, amount)',
                "        );",
                "        if (!ok) {",
                "            CenturionVmStore(address(vm)).store(",
                "                token,",
                "                keccak256(abi.encode(to, uint256(0))),",
                "                bytes32(amount)",
                "            );",
                "        }",
                "    }",
            ]
        )
    lines.extend(["", "    function setUp() public {"])
    for name, target in contracts.items():
        pair = target.get("pair") or {}
        if pair.get("mode") == "erc20":
            lines.append(f"        token_{name} = new CenturionErc20();")
            if pair.get("constructor_token"):
                constructor = _constructor_deploy(target, f"address(token_{name})")
                if not constructor:
                    continue
                lines.append(f"        target_{name} = {constructor};")
            else:
                lines.append(f"        target_{name} = new {name}();")
                getter = pair.get("token_getter") or "asset"
                lines.append(
                    f"        token_{name} = CenturionErc20(address(target_{name}.{getter}()));"
                )
        elif target.get("constructor_args"):
            lines.append(f"        // target_{name} requires constructor args; deploy externally")
        else:
            lines.append(f"        target_{name} = new {name}();")
    lines.extend(["    }", ""])
    for target in usable:
        for property_name in target["properties"]:
            fname = _function_name(target, property_name)
            arg_count = 3 if property_name == "muldiv_no_leak" else 2 if property_name == "monotonic" else 1
            sig_args = ", ".join(f"uint256 {name}" for name in ["x", "y", "z"][:arg_count])
            body_halmos = _property_body(target, property_name, halmos=True)
            body_forge = _property_body(target, property_name, halmos=False)
            if not body_halmos or not body_forge:
                continue
            pair = target.get("pair") or {}
            halmos_supported = not (
                pair.get("mode") == "erc20" and not pair.get("symbolic_token")
            )
            comment = (
                f"    /// @notice {property_name} for {target['contract']}.{target['function']} "
                f"({target['file']}:{target['line']})."
            )
            lines.append(comment)
            if halmos_supported:
                lines.append(f"    function check_{fname}({sig_args}) public {{")
                lines.append(_halmos_assertions(body_halmos))
                lines.append("    }")
                lines.append("")
            lines.append(f"    function testFuzz_{fname}({sig_args}) public {{")
            lines.append(body_forge)
            lines.append("    }")
            lines.append("")
    lines.append("}")
    if has_erc20:
        lines.extend(["", _mock_token_source()])
    return "\n".join(lines) + "\n"
