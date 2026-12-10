"""Deterministic stateful invariant harness for Centurion.

The engine consumes the Rust ``solguard surface`` report, selects state-writing
entry points, generates a bounded Foundry handler, and runs real ``invariant_*``
properties.  Stage 21 adds protocol-aware accounting (lending vs. vault),
struct/custom-type ABI support, guard wrappers and a standalone replay export.
It is deliberately deterministic: no LLM is involved in this step.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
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
_GUARD_MODIFIERS = {
    "onlywhenunlocked",
    "lock",
}
_SKIP_DIRS = {
    ".git",
    "lib",
    "node_modules",
    "target",
    "out",
    "cache",
    "artifacts",
    "build",
    "dependencies",
}
_INTEREST_MARKERS = (
    "interest",
    "accrue",
    "accrual",
    "borrowindex",
    "borrow_index",
    "liquidityindex",
    "liquidity_index",
)
_STATE_SYNC_FUNCTIONS = {
    "syncaccount",
    "switchratemode",
    "swapborrowratemode",
    "accrueinterest",
    "updatestate",
}
_HEALTH_GETTERS = ("health", "healthFactor", "getHealthFactor", "accountHealth")
# Stage 22: keep generated handlers small enough for via_ir/Medusa.  A single
# function with 8+ parameters (typically an initializer) is the main source of
# ``Stack too deep`` in the invariant harness.
MAX_HANDLER_ENTRIES = 8
MAX_HANDLER_PARAMS = 8


# ---------------------------------------------------------------------------
# Minimal Solidity type/function registry
# ---------------------------------------------------------------------------


@dataclass
class TypeDef:
    name: str
    kind: str  # struct | udvt | enum | contract
    fields: list[tuple[str, str]] = field(default_factory=list)
    underlying: str = ""
    file: str = ""


@dataclass
class FunctionDef:
    contract: str
    name: str
    params: list[str]
    canonical: list[str]
    signature: str
    file: str = ""


@dataclass
class TypeRegistry:
    types: dict[str, TypeDef] = field(default_factory=dict)
    file_types: dict[str, dict[str, TypeDef]] = field(default_factory=dict)
    file_imports: dict[str, dict[str, str]] = field(default_factory=dict)
    plain_imports: dict[str, list[str]] = field(default_factory=dict)
    functions: dict[str, list[FunctionDef]] = field(default_factory=dict)


_STRUCT_RE = re.compile(r"\bstruct\s+([A-Za-z_]\w*)\s*\{([^}]*)\}", re.DOTALL)
_UDVT_RE = re.compile(r"\btype\s+([A-Za-z_]\w*)\s+is\s+([^;]+);")
_ENUM_RE = re.compile(r"\benum\s+([A-Za-z_]\w*)")
_CONTRACT_DEF_RE = re.compile(
    r"\b(?:abstract\s+)?(?:contract|interface|library)\s+([A-Za-z_]\w*)"
)
_FUNCTION_DEF_RE = re.compile(
    r"\bfunction\s+([A-Za-z_]\w*)\s*\(([^)]*)\)([^;{]*)", re.DOTALL
)


def _strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def _split_types(raw: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    current: list[str] = []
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
    return parts


def _param_type_only(part: str) -> str:
    tokens = part.strip().split()
    if not tokens:
        return ""
    if len(tokens) == 1:
        return tokens[0]
    if tokens[-1] in {"memory", "calldata", "storage", "payable"}:
        return " ".join(tokens)
    return " ".join(tokens[:-1])


_IMPORT_SYMBOLS_RE = re.compile(
    r'\bimport\s*\{([^}]*)\}\s*from\s*["\']([^"\']+)["\']', re.DOTALL
)
_IMPORT_PLAIN_RE = re.compile(r'\bimport\s*["\']([^"\']+)["\']')


def _resolve_import_path(
    relative_file: str, import_path: str, known_files: set[str]
) -> str:
    import posixpath

    if import_path.startswith("."):
        resolved = posixpath.normpath(
            posixpath.join(posixpath.dirname(relative_file), import_path)
        )
        return resolved.lstrip("./")
    normalized = import_path.lstrip("./")
    if normalized in known_files:
        return normalized
    return ""


def _parse_imports(
    text: str, relative_file: str, known_files: set[str]
) -> tuple[dict[str, str], list[str]]:
    symbols: dict[str, str] = {}
    for match in _IMPORT_SYMBOLS_RE.finditer(text):
        target = _resolve_import_path(relative_file, match.group(2), known_files)
        if not target:
            continue
        for symbol in match.group(1).split(","):
            symbol = symbol.strip()
            if not symbol:
                continue
            symbols[symbol.split()[0]] = target
    plain: list[str] = []
    for match in _IMPORT_PLAIN_RE.finditer(text):
        target = _resolve_import_path(relative_file, match.group(1), known_files)
        if target:
            plain.append(target)
    return symbols, plain


def _resolve_type(
    registry: TypeRegistry, type_name: str, context_file: str = ""
) -> TypeDef | None:
    cleaned = _clean_type(type_name).strip()
    if context_file:
        local = registry.file_types.get(context_file, {}).get(cleaned)
        if local is not None:
            return local
        imported = registry.file_imports.get(context_file, {}).get(cleaned)
        if imported:
            definition = registry.file_types.get(imported, {}).get(cleaned)
            if definition is not None:
                return definition
        for imported_file in registry.plain_imports.get(context_file, []):
            definition = registry.file_types.get(imported_file, {}).get(cleaned)
            if definition is not None:
                return definition
    return registry.types.get(cleaned)


def _canonical_type(
    registry: TypeRegistry,
    type_name: str,
    depth: int = 0,
    context_file: str = "",
) -> str | None:
    if depth > 8:
        return None
    cleaned = _clean_type(type_name).strip()
    if not cleaned or "[" in cleaned or cleaned.startswith("mapping"):
        return None
    aliases = {
        "uint": "uint256",
        "int": "int256",
        "byte": "bytes1",
        "address payable": "address",
    }
    normalized = aliases.get(cleaned, cleaned)
    if _SUPPORTED_TYPE.match(normalized):
        return "address" if normalized.startswith("address") else normalized
    definition = _resolve_type(registry, normalized, context_file)
    if definition is None:
        # Imported interface/contract from a library path that was not scanned.
        if normalized.startswith("I") and normalized[1:2].isupper():
            return "address"
        return None
    if definition.kind == "udvt":
        return _canonical_type(
            registry, definition.underlying, depth + 1, definition.file
        )
    if definition.kind == "enum":
        return "uint8"
    if definition.kind == "contract":
        return "address"
    if definition.kind == "struct":
        fields: list[str] = []
        for _, field_type in definition.fields:
            canonical = _canonical_type(
                registry, field_type, depth + 1, definition.file
            )
            if canonical is None:
                return None
            fields.append(canonical)
        return "(" + ",".join(fields) + ")"
    return None


def _registry_files(root: Path, scope: Any | None = None) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()
    for base_name in ("src", "test", "script", "contracts"):
        base = root / base_name
        if not base.is_dir():
            continue
        for path in base.rglob("*.sol"):
            try:
                relative = path.relative_to(root)
            except ValueError:
                continue
            if any(part in _SKIP_DIRS for part in relative.parts):
                continue
            if scope is not None and not scope.contains(path):
                continue
            if path not in seen:
                seen.add(path)
                files.append(path)
    if not files:
        for path in root.rglob("*.sol"):
            try:
                relative = path.relative_to(root)
            except ValueError:
                continue
            if any(part in _SKIP_DIRS for part in relative.parts):
                continue
            if scope is not None and not scope.contains(path):
                continue
            files.append(path)

    def rank(path: Path) -> tuple[int, str]:
        relative = path.relative_to(root).as_posix()
        # Production types must win over test-only shadow structs with the
        # same name (v4-core has a test SwapParams that is not the ABI one).
        if relative.startswith("src/") and not relative.startswith("src/test/"):
            return (0, relative)
        if relative.startswith("src/"):
            return (1, relative)
        if relative.startswith("test/"):
            return (2, relative)
        return (3, relative)

    files.sort(key=rank)
    return files


def _nearest_contract(text: str, position: int) -> str:
    name = ""
    for match in _CONTRACT_DEF_RE.finditer(text):
        if match.start() > position:
            break
        name = match.group(1)
    return name


def build_type_registry(
    project_root: str | Path, scope: Any | None = None
) -> TypeRegistry:
    root = Path(project_root).resolve()
    registry = TypeRegistry()
    paths = _registry_files(root, scope=scope)
    known_files = {
        str(path.relative_to(root)).replace("\\", "/") for path in paths
    }
    sources: list[tuple[Path, str, str]] = []
    for path in paths:
        try:
            text = _strip_comments(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        relative = str(path.relative_to(root)).replace("\\", "/")
        sources.append((path, relative, text))
        symbols, plain = _parse_imports(text, relative, known_files)
        registry.file_imports[relative] = symbols
        registry.plain_imports[relative] = plain
    for _path, relative, text in sources:
        local_types = registry.file_types.setdefault(relative, {})
        for match in _STRUCT_RE.finditer(text):
            fields: list[tuple[str, str]] = []
            for statement in match.group(2).split(";"):
                statement = statement.strip()
                if not statement:
                    continue
                field = re.match(
                    r"(?P<type>[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)?(?:\s*\[\s*\w*\s*\])*)"
                    r"\s+(?P<name>[A-Za-z_]\w*)$",
                    statement,
                    re.DOTALL,
                )
                if field:
                    fields.append((field.group("name"), field.group("type").strip()))
            definition = TypeDef(
                name=match.group(1),
                kind="struct",
                fields=fields,
                file=relative,
            )
            local_types.setdefault(match.group(1), definition)
            registry.types.setdefault(match.group(1), definition)
        for match in _UDVT_RE.finditer(text):
            definition = TypeDef(
                name=match.group(1),
                kind="udvt",
                underlying=match.group(2).strip(),
                file=relative,
            )
            local_types.setdefault(match.group(1), definition)
            registry.types.setdefault(match.group(1), definition)
        for match in _ENUM_RE.finditer(text):
            definition = TypeDef(name=match.group(1), kind="enum", file=relative)
            local_types.setdefault(match.group(1), definition)
            registry.types.setdefault(match.group(1), definition)
        for match in _CONTRACT_DEF_RE.finditer(text):
            definition = TypeDef(name=match.group(1), kind="contract", file=relative)
            local_types.setdefault(match.group(1), definition)
            registry.types.setdefault(match.group(1), definition)
    for _path, relative, text in sources:
        for match in _FUNCTION_DEF_RE.finditer(text):
            contract = _nearest_contract(text, match.start())
            if not contract:
                continue
            params = [
                _clean_type(_param_type_only(part))
                for part in _split_types(match.group(2))
                if part.strip()
            ]
            canonical = [
                _canonical_type(registry, item, context_file=relative)
                for item in params
            ]
            signature = (
                f"{match.group(1)}("
                + ",".join(item for item in canonical if item is not None)
                + ")"
                if all(item is not None for item in canonical)
                else ""
            )
            registry.functions.setdefault(contract, []).append(
                FunctionDef(
                    contract=contract,
                    name=match.group(1),
                    params=params,
                    canonical=[item for item in canonical if item is not None],
                    signature=signature,
                    file=relative,
                )
            )
    return registry


class StructMirrorBuilder:
    """Create ABI-compatible mirror structs for local Solidity structs."""

    def __init__(self, registry: TypeRegistry):
        self.registry = registry
        self.mirrors: dict[tuple[str, str], str] = {}
        self.names: set[str] = set()
        self.definitions: list[str] = []
        self._building: set[tuple[str, str]] = set()

    def mirror_name(self, type_name: str, context_file: str = "") -> str | None:
        definition = _resolve_type(self.registry, type_name, context_file)
        if definition is None or definition.kind != "struct":
            return None
        key = (definition.file, definition.name)
        if key in self.mirrors:
            return self.mirrors[key]
        if key in self._building:
            return None
        base = "Centurion_" + re.sub(r"[^A-Za-z0-9_]", "_", definition.name)
        mirror = base
        suffix = 2
        while mirror in self.names:
            mirror = f"{base}_{suffix}"
            suffix += 1
        self.names.add(mirror)
        self._building.add(key)
        self.mirrors[key] = mirror
        fields: list[tuple[str, str]] = []
        for field_name, field_type in definition.fields:
            nested = self.mirror_name(field_type, definition.file)
            if nested:
                fields.append((nested, field_name))
                continue
            canonical = _canonical_type(
                self.registry, field_type, context_file=definition.file
            )
            if canonical is None or canonical.startswith("("):
                self._building.discard(key)
                return None
            fields.append((canonical, field_name))
        body = "\n".join(f"        {field_type} {name};" for field_type, name in fields)
        self.definitions.append(f"    struct {mirror} {{\n{body}\n    }}")
        self._building.discard(key)
        return mirror


class ArgumentBuilder:
    """Build handler arguments for elementary, UDVT and struct parameters."""

    def __init__(
        self,
        registry: TypeRegistry,
        mirrors: StructMirrorBuilder,
        *,
        key_struct: str = "",
        key_available: bool = False,
        initial_key_struct: str = "",
        initial_key_available: bool = False,
    ):
        self.registry = registry
        self.mirrors = mirrors
        self.key_struct = key_struct
        self.key_available = key_available
        self.initial_key_struct = initial_key_struct
        self.initial_key_available = initial_key_available
        self.declarations: list[str] = []
        self.arguments: list[str] = []
        self.abi_types: list[str] = []
        self._counter = 0
        self._last_bool = ""
        self.amount_expression = ""

    def _next(self) -> str:
        name = f"p{self._counter}"
        self._counter += 1
        return name

    def raw_uint(self) -> str:
        name = self._next()
        self.declarations.append(f"uint256 {name}")
        self.abi_types.append("uint256")
        return name

    def raw_int(self) -> str:
        name = self._next()
        self.declarations.append(f"int256 {name}")
        self.abi_types.append("int256")
        return name

    def raw_bool(self) -> str:
        name = self._next()
        self.declarations.append(f"bool {name}")
        self.abi_types.append("bool")
        return name

    def raw_bytes32(self) -> str:
        name = self._next()
        self.declarations.append(f"bytes32 {name}")
        self.abi_types.append("bytes32")
        return name

    def scalar(self, canonical: str, hint: str = "") -> str | None:
        if canonical == "bool":
            return self.raw_bool()
        if canonical == "address":
            name = self._next()
            self.declarations.append(f"address {name}")
            self.abi_types.append("address")
            if hint.lower() in {"to", "receiver", "recipient", "user", "account", "borrower"}:
                local = f"a{self._counter}"
                return f"_actor({name})"
            return f"_actor({name})"
        if canonical == "bytes":
            name = self._next()
            self.declarations.append(f"bytes memory {name}")
            self.abi_types.append("bytes")
            return name
        if canonical == "string":
            name = self._next()
            self.declarations.append(f"string memory {name}")
            self.abi_types.append("string")
            return name
        if canonical.startswith("bytes"):
            name = self._next()
            self.declarations.append(f"bytes32 {name}")
            self.abi_types.append(canonical)
            if canonical == "bytes32":
                return name
            return f"{canonical}({name})"
        if canonical.startswith("uint"):
            bits = canonical[4:] or "256"
            name = self._next()
            self.declarations.append(f"uint256 {name}")
            self.abi_types.append("uint256")
            if bits == "256":
                return f"uint256(bound({name}, 0, 1e24))"
            maximum = "1e6" if int(bits) < 64 else "1e24"
            return f"uint{bits}(bound({name}, 0, {maximum}))"
        if canonical.startswith("int"):
            bits = canonical[4:] or "256"
            name = self._next()
            self.declarations.append(f"int256 {name}")
            self.abi_types.append("int256")
            maximum = "1e6" if int(bits) < 64 else "1e24"
            return (
                f"int{bits}(int256(bound({name}, 0, {maximum}))"
                f" - int256({maximum} / 2))"
            )
        return None

    def build(
        self,
        type_name: str,
        hint: str = "",
        *,
        struct_mode: str = "",
        context_file: str = "",
    ) -> tuple[str, str] | None:
        cleaned = _clean_type(type_name)
        canonical = _canonical_type(
            self.registry, cleaned, context_file=context_file
        )
        if canonical is None:
            return None
        definition = _resolve_type(self.registry, cleaned, context_file)
        if definition is not None and definition.kind == "struct":
            mirror = self.mirrors.mirror_name(cleaned, context_file)
            if mirror is None:
                return None
            if struct_mode == "key" and self.key_available:
                return "_poolKey()", canonical
            if struct_mode == "initial" and self.initial_key_available:
                return "_initialKey()", canonical
            arguments: list[str] = []
            for field_name, field_type in definition.fields:
                lowered = field_name.lower()
                if lowered in {"currency0", "currency1"} and self.key_available:
                    arguments.append(f"_poolKey().{field_name}")
                    continue
                if lowered in {"hooks", "hook", "hookaddress"} and self.key_available:
                    arguments.append(f"_poolKey().{field_name}")
                    continue
                field_canonical = _canonical_type(
                    self.registry, field_type, context_file=definition.file
                )
                if field_canonical is None:
                    return None
                field_definition = _resolve_type(
                    self.registry, field_type, definition.file
                )
                if field_definition is not None and field_definition.kind == "struct":
                    nested = self.build(field_type, context_file=definition.file)
                    if nested is None:
                        return None
                    arguments.append(nested[0])
                    continue
                if lowered == "zeroforone":
                    expression = self.raw_bool()
                    self._last_bool = expression
                    arguments.append(expression)
                    continue
                if lowered == "amountspecified":
                    name = self.raw_int()
                    arguments.append(f"-int256(bound({name}, 1, 1e24))")
                    continue
                if lowered == "sqrtpricelimitx96":
                    name = self.raw_uint()
                    direction = self._last_bool or "true"
                    arguments.append(
                        f"({direction} ? uint160(4295128740) : "
                        "uint160(1461446703485210103287273052203988822378723970341))"
                    )
                    continue
                if lowered == "ticklower":
                    name = self.raw_int()
                    arguments.append(
                        f"int24(((int256(bound({name}, 0, 120)) - 120) / 60) * 60)"
                    )
                    continue
                if lowered == "tickupper":
                    name = self.raw_int()
                    arguments.append(
                        f"int24(((int256(bound({name}, 0, 120)) / 60) * 60) + 60)"
                    )
                    continue
                if lowered == "liquiditydelta":
                    name = self.raw_int()
                    arguments.append(f"int256(bound({name}, 0, 1e24)) - int256(5e23)")
                    continue
                expression = self.scalar(field_canonical, field_name)
                if expression is None:
                    return None
                arguments.append(expression)
            return f"{mirror}({', '.join(arguments)})", canonical
        expression = self.scalar(canonical, hint)
        if expression is None:
            return None
        return expression, canonical


@dataclass
class HandlerEntry:
    index: int
    function: str
    signature: str
    params: list[tuple[str, str]]
    payable: bool
    function_name: str
    declarations: list[str] = field(default_factory=list)
    arguments: list[str] = field(default_factory=list)
    canonical_signature: str = ""
    call_kind: str = "target"
    router_var: str = ""
    pre_lines: list[str] = field(default_factory=list)
    semantic: str = "other"
    native: bool = False
    amount_expression: str = ""
    value_expression: str = ""
    transfer_to: str = ""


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
    return _split_types(match.group(1))


def _clean_type(type_name: str) -> str:
    return " ".join(
        part
        for part in type_name.replace("memory", " ").replace("calldata", " ").split()
        if part not in {"storage", "payable"}
    )


def _type_expression(type_name: str, index: int) -> tuple[str, str, str] | None:
    """Legacy elementary-type helper kept for external callers/tests."""
    builder = ArgumentBuilder(TypeRegistry(), StructMirrorBuilder(TypeRegistry()))
    built = builder.build(type_name)
    if built is None:
        return None
    expression, canonical = built
    declaration = builder.declarations[0] if builder.declarations else ""
    return declaration, expression, canonical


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
    return names


def _entry_priority(entry: dict[str, Any]) -> tuple[int, int, str]:
    name = str(entry.get("function") or "")
    semantic = _semantic(name)
    order = {
        "liquidate": 0,
        "borrow": 1,
        "repay": 2,
        "withdraw": 3,
        "deposit": 4,
        "claim": 5,
        "state_sync": 6,
        "transfer": 7,
        "other": 8,
    }
    types = _param_types(str(entry.get("signature") or "")) or []
    return (100 if name == "initialize" else order.get(semantic, 8), len(types), name)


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
        guarded = any(
            item.lower().replace("_", "") in _GUARD_MODIFIERS for item in modifiers
        )
        if name in {"receive", "fallback"}:
            skipped.append(f"{signature}: receive/fallback has no selector")
            continue
        state_sync = name.lower() in _STATE_SYNC_FUNCTIONS
        if (
            not reasons.intersection({"state_writer", "payable"})
            and not guarded
            and not state_sync
        ):
            skipped.append(f"{signature}: no state_writer/payable reason")
            continue
        if name in privileged or any(_is_auth_modifier(item) for item in modifiers):
            skipped.append(f"{signature}: privileged/auth function")
            continue
        types = _param_types(signature)
        if types is None:
            skipped.append(f"{signature}: unreadable signature")
            continue
        if len(types) > MAX_HANDLER_PARAMS:
            skipped.append(
                f"{signature}: too many params for compact handler "
                f"(max {MAX_HANDLER_PARAMS})"
            )
            continue
        key = signature.replace(" ", "")
        if key in seen:
            continue
        seen.add(key)
        selected.append(entry)
    if len(selected) > MAX_HANDLER_ENTRIES:
        selected.sort(key=_entry_priority)
        dropped = selected[MAX_HANDLER_ENTRIES:]
        selected = selected[:MAX_HANDLER_ENTRIES]
        for entry in dropped:
            signature = str(entry.get("signature") or "")
            skipped.append(
                f"{signature}: compact-handler limit (max {MAX_HANDLER_ENTRIES})"
            )
    return selected, skipped


def _semantic(name: str) -> str:
    lowered = name.lower()
    if lowered in _STATE_SYNC_FUNCTIONS:
        return "state_sync"
    if "liquidat" in lowered:
        return "liquidate"
    if "repay" in lowered:
        return "repay"
    if "borrow" in lowered:
        return "borrow"
    if lowered.startswith(("deposit", "supply", "stake", "lock")):
        return "deposit"
    if "withdraw" in lowered or lowered in {"redeem", "unstake", "exit"}:
        return "withdraw"
    if lowered == "transfer":
        return "transfer"
    if any(token in lowered for token in ("claim", "harvest", "getreward", "collectreward")):
        return "claim"
    return "other"


def _entry_is_native(entry: dict[str, Any]) -> bool:
    if entry.get("payable"):
        return True
    for call in entry.get("external_calls") or []:
        if call.get("transfers_eth") or call.get("kind") in {"transfer", "send"}:
            return True
    return False


def _native_state(contract: dict[str, Any]) -> bool:
    if any(entry.get("payable") for entry in contract.get("entry_points") or []):
        return True
    return any(
        _entry_is_native(entry) for entry in contract.get("entry_points") or []
    )


def _is_lending(contract: dict[str, Any], source_text: str) -> bool:
    names = {
        str(entry.get("function") or "").lower()
        for entry in contract.get("entry_points") or []
    }
    variables = {
        str(variable.get("name") or "").lower()
        for variable in contract.get("state_variables") or []
    }
    if "borrow" in names:
        return True
    return "liquidat" in " ".join(names) and bool(
        variables.intersection({"debt", "collateral", "borrowed", "collateralvalue"})
    )


def _public_mapping_getter(contract: dict[str, Any], name: str) -> bool:
    for variable in contract.get("state_variables") or []:
        if str(variable.get("name") or "") != name:
            continue
        return variable.get("visibility") == "public" and "mapping(address" in str(
            variable.get("type") or ""
        )
    return False


def _uint_getter_spec(
    contract: dict[str, Any],
    source_text: str,
    names: Iterable[str],
) -> dict[str, Any] | None:
    """Find a public uint getter with either no args or an address arg."""
    wanted = {name.lower() for name in names}
    for variable in contract.get("state_variables") or []:
        name = str(variable.get("name") or "")
        if name.lower() not in wanted or variable.get("visibility") != "public":
            continue
        type_name = re.sub(r"\s+", "", str(variable.get("type") or "")).lower()
        if type_name.startswith("mapping(address=>uint"):
            return {"name": name, "arity": 1}
        if type_name.startswith(("uint", "int")):
            return {"name": name, "arity": 0}

    for match in _FUNCTION_DEF_RE.finditer(_strip_comments(source_text)):
        name = match.group(1)
        if name.lower() not in wanted:
            continue
        tail = match.group(3)
        if not re.search(r"\breturns\s*\(\s*uint\d*\b", tail):
            continue
        params = [
            _clean_type(_param_type_only(part))
            for part in _split_types(match.group(2))
            if part.strip()
        ]
        if not params:
            return {"name": name, "arity": 0}
        if len(params) == 1 and params[0].startswith("address"):
            return {"name": name, "arity": 1}
    return None


def _router_variables(
    fixture: FixtureMatch | None, registry: TypeRegistry
) -> list[tuple[str, str]]:
    if fixture is None:
        return []
    result: list[tuple[str, str]] = []
    for variable in fixture.fixture.variables:
        if "router" not in variable.name.lower():
            continue
        definition = registry.types.get(_clean_type(variable.type_name))
        if definition is not None and definition.kind == "contract":
            result.append((variable.name, _clean_type(variable.type_name)))
    return result


def _match_router(
    entry_function: str,
    target_canonical: list[str],
    routers: list[tuple[str, str]],
    registry: TypeRegistry,
) -> tuple[str, FunctionDef, list[int], list[str]] | None:
    best: tuple[str, FunctionDef, list[int], list[str]] | None = None
    best_score = 10**6
    for variable_name, router_type in routers:
        for function in registry.functions.get(router_type, []):
            if function.name != entry_function or not function.signature:
                continue
            positions: list[int] = []
            cursor = 0
            for canonical in target_canonical:
                while (
                    cursor < len(function.canonical)
                    and function.canonical[cursor] != canonical
                ):
                    cursor += 1
                if cursor >= len(function.canonical):
                    break
                positions.append(cursor)
                cursor += 1
            if len(positions) != len(target_canonical):
                continue
            score = len(function.canonical) - len(target_canonical)
            if score < best_score:
                best_score = score
                best = (variable_name, function, positions, function.canonical)
    return best


def _default_struct_expression(
    function: FunctionDef,
    registry: TypeRegistry,
    mirrors: StructMirrorBuilder,
    position: int,
) -> str | None:
    if position >= len(function.params):
        return None
    definition = _resolve_type(
        registry, function.params[position], function.file
    )
    if definition is None or definition.kind != "struct":
        return None
    mirror = mirrors.mirror_name(definition.name, definition.file)
    if mirror is None:
        return None
    defaults: list[str] = []
    for _, field_type in definition.fields:
        canonical = _canonical_type(registry, field_type, context_file=definition.file)
        if canonical == "bool":
            defaults.append("false")
        elif canonical == "address":
            defaults.append("address(0)")
        elif canonical == "bytes":
            defaults.append('""')
        elif canonical and canonical.startswith(("uint", "int")):
            defaults.append("0")
        else:
            return None
    return f"{mirror}({', '.join(defaults)})"


def _handler_entries(
    contract: dict[str, Any],
    registry: TypeRegistry,
    mirrors: StructMirrorBuilder,
    fixture: FixtureMatch | None,
    key_struct: str,
    key_available: bool,
    initial_key_struct: str,
    initial_key_available: bool,
    health_getter: dict[str, Any] | None = None,
    context_file: str = "",
) -> tuple[list[HandlerEntry], list[str], list[tuple[int, str]]]:
    selected, skipped = _entry_candidates(contract)
    entries: list[HandlerEntry] = []
    router_config: list[tuple[int, str]] = []
    routers = _router_variables(fixture, registry)
    unlock_available = any(
        str(entry.get("signature") or "").replace(" ", "") == "unlock(bytes)"
        for entry in contract.get("entry_points") or []
    )
    for _selected_index, entry in enumerate(selected):
        entry_index = len(entries)
        signature = str(entry.get("signature") or "").replace(" ", "")
        types = _param_types(signature) or []
        canonical = [
            _canonical_type(registry, item, context_file=context_file)
            for item in types
        ]
        if any(item is None for item in canonical):
            skipped.append(f"{signature}: unsupported custom type")
            continue
        target_canonical = [str(item) for item in canonical]
        modifiers = [str(item) for item in entry.get("modifiers") or []]
        guarded = any(
            item.lower().replace("_", "") in _GUARD_MODIFIERS for item in modifiers
        )
        builder = ArgumentBuilder(
            registry,
            mirrors,
            key_struct=key_struct,
            key_available=key_available,
            initial_key_struct=initial_key_struct,
            initial_key_available=initial_key_available,
        )
        call_kind = "target"
        router_var = ""
        canonical_signature = (
            f"{entry.get('function')}({','.join(target_canonical)})"
        )
        arguments: list[str] = []
        if guarded:
            match = _match_router(
                str(entry.get("function") or ""), target_canonical, routers, registry
            )
            if match is not None:
                router_var, function, positions, _ = match
                call_kind = "router"
                canonical_signature = function.signature
                args: list[str | None] = [None] * len(function.canonical)
                for position, type_name in zip(positions, types):
                    struct_mode = ""
                    if key_available and _clean_type(type_name) == key_struct:
                        struct_mode = "key"
                    built = builder.build(
                        type_name,
                        struct_mode=struct_mode,
                        context_file=function.file,
                    )
                    if built is None:
                        args = []
                        break
                    args[position] = built[0]
                if not args:
                    call_kind = "skip"
                else:
                    for extra in range(len(function.canonical)):
                        if args[extra] is not None:
                            continue
                        default = _default_struct_expression(
                            function, registry, mirrors, extra
                        )
                        if default is not None:
                            args[extra] = default
                        elif function.canonical[extra] == "bool":
                            args[extra] = "false"
                        elif function.canonical[extra] == "bytes":
                            args[extra] = '""'
                        else:
                            call_kind = "skip"
                            break
                    if any(item is None for item in args):
                        call_kind = "skip"
                    else:
                        arguments = [str(item) for item in args]
            elif unlock_available:
                call_kind = "unlock"
            else:
                call_kind = "skip"
        top_amount_expression = ""
        if call_kind in {"target", "unlock"}:
            for type_name in types:
                struct_mode = ""
                cleaned = _clean_type(type_name)
                if (
                    initial_key_available
                    and cleaned == initial_key_struct
                    and str(entry.get("function") or "") == "initialize"
                ):
                    struct_mode = "initial"
                elif key_available and cleaned == key_struct:
                    struct_mode = "key"
                built = builder.build(
                    type_name,
                    struct_mode=struct_mode,
                    context_file=context_file,
                )
                if built is None:
                    call_kind = "skip"
                    break
                if (
                    built[1] == "uint160"
                    and str(entry.get("function") or "") == "initialize"
                    and builder.declarations
                ):
                    price_name = builder.declarations[-1].split()[-1]
                    built = (
                        f"uint160(bound({price_name}, 4295128739, "
                        "1461446703485210103287273052203988822378723970342))",
                        built[1],
                    )
                if not top_amount_expression and built[1].startswith(
                    ("uint", "int")
                ):
                    top_amount_expression = built[0]
                arguments.append(built[0])
        if call_kind == "skip":
            if guarded:
                skipped.append(
                    f"{signature}: guard-only entry needs an unlock/router wrapper"
                )
            else:
                skipped.append(f"{signature}: unsupported generated argument")
            continue
        if call_kind == "router" and router_var:
            router_config.append((entry_index, router_var))
        value_expression = ""
        if entry.get("payable") and call_kind == "target":
            value_name = "valueSeed"
            builder.declarations.append(f"uint256 {value_name}")
            builder.abi_types.append("uint256")
            value_expression = "value"
        amount_expression = ""
        semantic = _semantic(str(entry.get("function") or ""))
        if entry.get("payable") and semantic in {"deposit", "withdraw", "repay"}:
            amount_expression = "value"
        elif semantic in {"deposit", "withdraw", "borrow", "repay", "transfer"}:
            amount_expression = top_amount_expression
        if not amount_expression and entry.get("payable"):
            amount_expression = "value"
        pre_lines: list[str] = []
        transfer_to = ""
        if semantic == "transfer" and len(arguments) >= 2:
            transfer_to = arguments[0]
            pre_lines.append(f"address transferTo = {transfer_to};")
            arguments[0] = "transferTo"
        if semantic == "liquidate" and arguments:
            user_expression = arguments[0]
            pre_lines.append(f"address liquidatedUser = {user_expression};")
            pre_lines.append(
                "uint256 debtBefore = _readUintAddress("
                'target, bytes4(keccak256("debt(address)")), liquidatedUser);'
            )
            if health_getter and health_getter.get("arity") == 1:
                getter_name = str(health_getter["name"])
                pre_lines.append(
                    "uint256 healthBefore = _readUintAddress("
                    f'target, bytes4(keccak256("{getter_name}(address)")), '
                    "liquidatedUser);"
                )
            arguments[0] = "liquidatedUser"
        payable = bool(entry.get("payable"))
        params = list(zip(builder.declarations, arguments))
        entries.append(
            HandlerEntry(
                index=entry_index,
                function=str(entry.get("function") or ""),
                signature=signature,
                params=params,
                payable=payable,
                function_name=(
                    f"call_{entry_index}_"
                    f"{re.sub(r'[^A-Za-z0-9_]', '_', str(entry.get('function') or 'f'))}"
                ),
                declarations=builder.declarations,
                arguments=arguments,
                canonical_signature=canonical_signature,
                call_kind=call_kind,
                router_var=router_var,
                pre_lines=pre_lines,
                semantic=semantic,
                native=_entry_is_native(entry),
                amount_expression=amount_expression,
                value_expression=value_expression,
                transfer_to=transfer_to,
            )
        )
    return entries, skipped, router_config


def _ghost_operation(entry: HandlerEntry) -> str:
    amount = entry.amount_expression or "_outflow"
    if entry.semantic == "deposit":
        return (
            f"ghost_totalDeposited += {amount};\n"
            f"ghost_actorDeposited[actor] += {amount};\n"
            f"if (actor == attacker) ghost_attackerDeposited += {amount};"
        )
    if entry.semantic == "withdraw":
        return (
            f"ghost_totalWithdrawn += {amount};\n"
            f"ghost_actorWithdrawn[actor] += {amount};\n"
            f"if (actor == attacker) ghost_attackerWithdrawn += {amount};"
        )
    if entry.semantic == "claim":
        return (
            "ghost_rewardsClaimed += 1 ether;\n"
            "ghost_actorClaimed[actor] += 1 ether;\n"
            "if (actor == attacker) ghost_attackerClaimed += 1 ether;"
        )
    if entry.semantic == "transfer" and entry.transfer_to:
        return (
            f"ghost_actorTransferredIn[{entry.transfer_to}] += {amount};"
        )
    if entry.semantic == "borrow":
        return (
            f"ghost_totalBorrowed += {amount};\n"
            f"ghost_actorBorrowed[actor] += {amount};\n"
            f"ghost_actorDebt[actor] += {amount};"
        )
    if entry.semantic == "repay":
        return (
            f"ghost_totalRepaid += {amount};\n"
            f"ghost_actorRepaid[actor] += {amount};\n"
            f"if (ghost_actorDebt[actor] > {amount}) ghost_actorDebt[actor] -= {amount};"
            " else ghost_actorDebt[actor] = 0;"
        )
    if entry.semantic == "liquidate":
        paid = entry.value_expression or "0"
        lines = [
            f"ghost_liquidationPaid += {paid};",
            f"ghost_actorLiquidationPaid[actor] += {paid};",
            "ghost_liquidationSeized += _outflow;",
            "ghost_actorSeized[actor] += _outflow;",
            "if (actor == attacker) ghost_attackerSeized += _outflow;",
            f"if ({paid} >= debtBefore) ghost_actorDebt[liquidatedUser] = 0;",
            "else if (ghost_actorDebt[liquidatedUser] > "
            f"{paid}) ghost_actorDebt[liquidatedUser] -= {paid};",
            "else ghost_actorDebt[liquidatedUser] = 0;",
        ]
        return "\n".join(lines)
    return ""


def _render_handler(
    entries: list[HandlerEntry],
    pragma: str,
    struct_definitions: list[str],
    *,
    key_available: bool,
    initial_key_available: bool,
    debt_getter: bool,
    total_debt_getter: dict[str, Any] | None = None,
    idle_liquidity_getter: dict[str, Any] | None = None,
    health_getter: dict[str, Any] | None = None,
) -> str:
    total_debt_read = ""
    if total_debt_getter:
        getter_name = str(total_debt_getter["name"])
        total_debt_read = (
            f'_readUint(target, bytes4(keccak256("{getter_name}()")))'
        )
    idle_liquidity_read = ""
    if idle_liquidity_getter:
        getter_name = str(idle_liquidity_getter["name"])
        if idle_liquidity_getter.get("arity") == 1:
            idle_liquidity_read = (
                f'_readUintAddress(target, bytes4(keccak256("{getter_name}(address)")), '
            )
        else:
            idle_liquidity_read = (
                f'_readUint(target, bytes4(keccak256("{getter_name}()")))'
            )
    snapshot_fields = ""
    snapshot_updates: list[str] = []
    if total_debt_getter:
        snapshot_fields += "    uint256 public ghost_totalDebtSnapshot;\n"
        snapshot_updates.append(
            f"        ghost_totalDebtSnapshot = {total_debt_read};"
        )
    if idle_liquidity_getter:
        if idle_liquidity_getter.get("arity") == 1:
            for label, actor in (
                ("Alice", "alice"),
                ("Bob", "bob"),
                ("Attacker", "attacker"),
            ):
                snapshot_fields += (
                    f"    uint256 public ghost_idleLiquidity{label}Snapshot;\n"
                )
                snapshot_updates.append(
                    f"        ghost_idleLiquidity{label}Snapshot = "
                    f"{idle_liquidity_read}{actor});"
                )
        else:
            snapshot_fields += (
                "    uint256 public ghost_idleLiquiditySnapshot;\n"
            )
            snapshot_updates.append(
                f"        ghost_idleLiquiditySnapshot = {idle_liquidity_read};"
            )
    snapshot_method = ""
    if snapshot_updates:
        snapshot_fields += "    uint256 public ghost_protocolSnapshotTimestamp;\n"
        snapshot_method = (
            "    function snapshotProtocolState() public {\n"
            + "\n".join(snapshot_updates)
            + "\n        ghost_protocolSnapshotTimestamp = block.timestamp;\n"
            "    }\n\n"
        )

    functions: list[str] = []
    for entry in entries:
        declarations = list(entry.declarations)
        value_setup = ""
        call_value = ""
        if entry.payable and entry.call_kind == "target":
            value_setup = "        uint256 value = bound(valueSeed, 0, 10 ether);\n"
            call_value = "{value: value}"
        parameter_text = ", ".join(declarations)
        arguments = ", ".join(entry.arguments)
        if entry.call_kind == "unlock":
            encoded = (
                'abi.encodeWithSignature("unlock(bytes)", '
                f'abi.encodeWithSignature("{entry.canonical_signature}"'
                + (f", {arguments}" if arguments else "")
                + "))"
            )
            call = f"target.call{call_value}({encoded})"
        else:
            encoded = (
                f'abi.encodeWithSignature("{entry.canonical_signature}"'
                + (f", {arguments}" if arguments else "")
                + ")"
            )
            receiver = (
                f"routers[{entry.index}]" if entry.call_kind == "router" else "target"
            )
            call = f"{receiver}.call{call_value}({encoded})"
        pre_lines = "".join(f"        {line}\n" for line in entry.pre_lines)
        ghost = _ghost_operation(entry)
        ghost_line = (
            "".join(f"            {line}\n" for line in ghost.splitlines())
            if ghost
            else ""
        )
        amount_line = (
            "            uint256 _outflow = targetBefore > target.balance "
            "? targetBefore - target.balance : 0;\n"
        )
        prank_line = (
            "" if entry.call_kind in {"router", "unlock"} else "        vm.prank(actor);\n"
        )
        post_call_checks: list[str] = []
        if entry.semantic == "state_sync":
            if total_debt_getter:
                post_call_checks.extend(
                    [
                        "            if (block.timestamp == ghost_protocolSnapshotTimestamp) {",
                        f"                assertLe({total_debt_read}, ghost_totalDebtSnapshot,",
                        '                    "same-timestamp sync/rate-mode call inflated totalDebt");',
                        "            }",
                    ]
                )
            if idle_liquidity_getter:
                if idle_liquidity_getter.get("arity") == 1:
                    for label, actor in (
                        ("Alice", "alice"),
                        ("Bob", "bob"),
                        ("Attacker", "attacker"),
                    ):
                        post_call_checks.extend(
                            [
                                "            if (block.timestamp == ghost_protocolSnapshotTimestamp) {",
                                f"                assertGe({idle_liquidity_read}{actor}),",
                                f"                    ghost_idleLiquidity{label}Snapshot,",
                                '                    "same-timestamp sync/rate-mode call reduced LP idleLiquidity");',
                                "            }",
                            ]
                        )
                else:
                    post_call_checks.extend(
                        [
                            "            if (block.timestamp == ghost_protocolSnapshotTimestamp) {",
                            f"                assertGe({idle_liquidity_read}, ghost_idleLiquiditySnapshot,",
                            '                    "same-timestamp sync/rate-mode call reduced idleLiquidity");',
                            "            }",
                        ]
                    )
        if entry.semantic == "liquidate" and debt_getter and health_getter:
            health_name = str(health_getter["name"])
            post_call_checks.extend(
                [
                    "            uint256 debtAfter = _readUintAddress(",
                    '                target, bytes4(keccak256("debt(address)")), liquidatedUser);',
                    "            if (debtBefore > debtAfter && debtAfter > 0 && healthBefore > 0) {",
                    "                uint256 healthAfter = _readUintAddress(",
                    f'                    target, bytes4(keccak256("{health_name}(address)")), liquidatedUser);',
                    "                assertGe(healthAfter, healthBefore,",
                    '                    "partial liquidation deteriorated account health");',
                    "            }",
                ]
            )
        post_call_checks.extend(snapshot_updates)
        if snapshot_updates:
            post_call_checks.append(
                "            ghost_protocolSnapshotTimestamp = block.timestamp;"
            )
        post_call_checks_text = (
            "\n".join(post_call_checks) + "\n" if post_call_checks else ""
        )
        functions.append(
            f"""    function {entry.function_name}({parameter_text}) public {{
{value_setup}        address actor = ghost_calls % 3 == 0 ? alice : ghost_calls % 3 == 1 ? bob : attacker;
{pre_lines}        uint256 targetBefore = target.balance;
{prank_line}        (bool ok, bytes memory ret) = {call};
        if (!ok && ret.length >= 4) {{
            bytes4 selector;
            assembly {{ selector := mload(add(ret, 32)) }}
        if (selector == bytes4(0x4e487b71)) {{
                assembly {{ revert(add(ret, 32), mload(ret)) }}
            }}
        }}
        if (ok) {{
            ghost_calls += 1;
{amount_line}{ghost_line}{post_call_checks_text}        }}
    }}
"""
        )
    struct_block = "\n".join(struct_definitions)
    key_helpers = ""
    if key_available:
        key_helpers += """    function _poolKey() internal view returns (Centurion_PoolKey memory key_) {
        key_ = abi.decode(poolKeyData, (Centurion_PoolKey));
    }

    function keyCurrency0() public view returns (address) {
        return _poolKey().currency0;
    }

    function keyCurrency1() public view returns (address) {
        return _poolKey().currency1;
    }

"""
    if initial_key_available:
        fallback = ""
        if key_available:
            fallback = """        if (key_.currency0 == address(0) && key_.currency1 == address(0)) {
            key_ = _poolKey();
            key_.fee = 12345;
            key_.tickSpacing = 1;
            key_.hooks = address(0);
        }
"""
        key_helpers += f"""    function _initialKey() internal view returns (Centurion_PoolKey memory key_) {{
        key_ = abi.decode(initialKeyData, (Centurion_PoolKey));
{fallback}    }}

"""
    debt_helper = """    function _readUintAddress(address who, bytes4 selector, address arg)
        internal
        view
        returns (uint256 value)
    {
        (bool ok, bytes memory data) = who.staticcall(
            abi.encodeWithSelector(selector, arg)
        );
        if (ok && data.length >= 32) {
            value = abi.decode(data, (uint256));
        }
    }

"""
    uint_helper = ""
    if total_debt_getter or (
        idle_liquidity_getter and idle_liquidity_getter.get("arity") == 0
    ):
        uint_helper = """    function _readUint(address who, bytes4 selector)
        internal
        view
        returns (uint256 value)
    {
        (bool ok, bytes memory data) = who.staticcall(abi.encodeWithSelector(selector));
        if (ok && data.length >= 32) {
            value = abi.decode(data, (uint256));
        }
    }

"""
    return f"""// SPDX-License-Identifier: MIT
pragma solidity {pragma};

import {{Test}} from "forge-std/Test.sol";

/// @notice Bounded stateful handler generated by Centurion Stage 21.
contract CenturionHandler is Test {{
    address public target;

    address public constant alice = address(0xA11CE);
    address public constant bob = address(0xB0B);
    address public constant attacker = address(0xBAD);

    bytes public poolKeyData;
    bytes public initialKeyData;
    mapping(uint256 => address) public routers;

    uint256 public ghost_totalDeposited;
    uint256 public ghost_totalWithdrawn;
    uint256 public ghost_rewardsClaimed;
    uint256 public ghost_totalBorrowed;
    uint256 public ghost_totalRepaid;
    uint256 public ghost_liquidationPaid;
    uint256 public ghost_liquidationSeized;
    uint256 public ghost_attackerDeposited;
    uint256 public ghost_attackerWithdrawn;
    uint256 public ghost_attackerClaimed;
    uint256 public ghost_attackerSeized;
    uint256 public ghost_calls;
    uint256 public ghost_attackerInitialBalance;
    bool private _initialRecorded;

{snapshot_fields}
    mapping(address => uint256) public ghost_actorDeposited;
    mapping(address => uint256) public ghost_actorWithdrawn;
    mapping(address => uint256) public ghost_actorClaimed;
    mapping(address => uint256) public ghost_actorBorrowed;
    mapping(address => uint256) public ghost_actorRepaid;
    mapping(address => uint256) public ghost_actorDebt;
    mapping(address => uint256) public ghost_actorSeized;
    mapping(address => uint256) public ghost_actorLiquidationPaid;
    mapping(address => uint256) public ghost_actorTransferredIn;

{struct_block}

    constructor(address target_) {{
        target = target_;
    }}

    receive() external payable {{}}

    function recordAttackerInitial() public {{
        require(!_initialRecorded, "already recorded");
        _initialRecorded = true;
        ghost_attackerInitialBalance = attacker.balance;
    }}

    function configurePoolKey(bytes calldata data) public {{
        poolKeyData = data;
    }}

    function configureInitialKey(bytes calldata data) public {{
        initialKeyData = data;
    }}

    function setRouter(uint256 index, address router_) public {{
        routers[index] = router_;
    }}

    function approveToken(address token, address spender) public {{
        if (token == address(0) || spender == address(0)) return;
        (bool ok,) = token.call(
            abi.encodeWithSignature(
                "approve(address,uint256)",
                spender,
                type(uint256).max
            )
        );
        ok;
    }}

    function unlockCallback(bytes calldata data) external returns (bytes memory) {{
        require(msg.sender == target, "unlock callback");
        (bool ok, bytes memory ret) = target.call(data);
        if (!ok) {{
            assembly {{
                revert(add(ret, 32), mload(ret))
            }}
        }}
        return ret;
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

{key_helpers}{debt_helper}{uint_helper}{snapshot_method}{''.join(functions)}}}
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


def _target_source(project_root: Path, contract: dict[str, Any]) -> str:
    path = Path(str(contract.get("file") or ""))
    if not path.is_absolute():
        path = project_root / path
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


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
    for part in _split_types(match.group(1)):
        part = part.strip()
        if not part:
            continue
        type_name = _clean_type(_param_type_only(part))
        if type_name.startswith("address"):
            args.append("address(this)")
        elif type_name.startswith(("uint", "int")):
            args.append("1")
        elif type_name == "bool":
            args.append("true")
        else:
            return None
    return f"new {contract['name']}({', '.join(args)})"


def _fixture_variable(fixture: FixtureMatch | None, *names: str) -> str:
    if fixture is None:
        return ""
    wanted = {name.lower() for name in names}
    for variable in fixture.fixture.variables:
        if variable.name.lower() in wanted:
            return variable.name
    return ""


def _fixture_struct_variable(
    fixture: FixtureMatch | None, registry: TypeRegistry, names: tuple[str, ...]
) -> tuple[str, str]:
    if fixture is None:
        return "", ""
    for variable in fixture.fixture.variables:
        if variable.name.lower() not in {name.lower() for name in names}:
            continue
        definition = registry.types.get(_clean_type(variable.type_name))
        if definition is not None and definition.kind == "struct":
            return variable.name, definition.name
    return "", ""


def _harness_var_expression(
    fixture: FixtureMatch | None, variable: str, *, non_virtual: bool
) -> str:
    if non_virtual:
        return f"harness.centurionVar_{variable}()"
    return variable


def _harness_var_methods(
    fixture: FixtureMatch | None, registry: TypeRegistry, variables: Iterable[str]
) -> str:
    if fixture is None:
        return ""
    methods: list[str] = []
    by_name = {variable.name: variable for variable in fixture.fixture.variables}
    for name in sorted(set(variables)):
        variable = by_name.get(name)
        if variable is None:
            continue
        definition = registry.types.get(_clean_type(variable.type_name))
        if definition is not None and definition.kind == "struct":
            methods.append(
                f"    function centurionVar_{name}() public view returns (bytes memory) {{\n"
                f"        return abi.encode({name});\n"
                "    }\n"
            )
        else:
            methods.append(
                f"    function centurionVar_{name}() public view returns (address) {{\n"
                f"        return address({name});\n"
                "    }\n"
            )
    return "\n".join(methods)


def _fixture_token_transfer_lines(
    fixture: FixtureMatch | None,
    registry: TypeRegistry,
    *,
    non_virtual: bool,
    handler_expr: str,
) -> tuple[str, list[str]]:
    if fixture is None:
        return "", []
    tokens = [
        name
        for name in ("currency0", "currency1", "token", "asset")
        if any(variable.name == name for variable in fixture.fixture.variables)
    ]
    if not tokens:
        return "", []
    lines: list[str] = []
    if non_virtual:
        lines.append(f"        harness.centurionFundHandler({handler_expr});")
    else:
        for token in tokens:
            lines.append(
                f"        _transferFixtureToken(abi.encode({token}), {handler_expr});"
            )
    return "\n".join(lines), tokens


def _fixture_harness_funding(
    fixture: FixtureMatch | None, registry: TypeRegistry
) -> str:
    if fixture is None:
        return ""
    tokens = [
        variable.name
        for variable in fixture.fixture.variables
        if variable.name in {"currency0", "currency1", "token", "asset"}
    ]
    if not tokens:
        return ""
    transfers = "\n".join(
        "        _centurionTransferToken(abi.encode("
        f"{token}), handler_, uint256(1e24));"
        for token in tokens
    )
    return f"""
    function centurionFundHandler(address handler_) public {{
{transfers}
    }}

    function _centurionTransferToken(
        bytes memory encoded,
        address to,
        uint256 amount
    ) internal {{
        address token = abi.decode(encoded, (address));
        (bool ok,) = token.call(
            abi.encodeWithSignature("transfer(address,uint256)", to, amount)
        );
        ok;
    }}
"""


def _wormhole(value: Any) -> Any:
    return value


def build_invariant_plan(
    project_root: str | Path,
    surface: dict[str, Any],
    classification: dict[str, Any] | None = None,
    fixture: FixtureMatch | None = None,
    contract: str = "",
    scope: Any | None = None,
) -> InvariantPlan | dict[str, Any]:
    root = Path(project_root).resolve()
    report = _normalize_surface(surface)
    target = _select_contract(report, contract)
    if target is None:
        return {"status": "skipped", "reason": "no attack-surface contract"}
    name = str(target.get("name") or "")
    target_file = str(target.get("file") or "")
    source_text = _target_source(root, target)
    health_getter = _uint_getter_spec(target, source_text, _HEALTH_GETTERS)
    total_debt_getter = _uint_getter_spec(target, source_text, ("totalDebt",))
    idle_liquidity_getter = _uint_getter_spec(
        target, source_text, ("idleLiquidity",)
    )
    registry = build_type_registry(root, scope=scope)
    mirrors = StructMirrorBuilder(registry)
    key_var, key_struct = _fixture_struct_variable(
        fixture, registry, ("key", "poolKey", "pool_key")
    )
    initial_key_var, initial_key_struct = _fixture_struct_variable(
        fixture, registry, ("uninitializedKey", "uninitialized_key")
    )
    fixture_file = fixture.fixture.relative_path if fixture is not None else ""
    key_available = bool(
        key_var and mirrors.mirror_name(key_struct, fixture_file)
    )
    initial_key_available = bool(
        initial_key_var
        and initial_key_struct
        and mirrors.mirror_name(initial_key_struct, fixture_file)
    )
    entries, skipped, router_config = _handler_entries(
        target,
        registry,
        mirrors,
        fixture,
        key_struct,
        key_available,
        initial_key_struct,
        initial_key_available,
        health_getter=health_getter,
        context_file=str(target.get("file") or ""),
    )
    if not entries:
        return {
            "status": "skipped",
            "reason": "no supported state_writer entry points",
            "skipped_functions": skipped,
        }
    lending = _is_lending(target, source_text)
    debt_getter = _public_mapping_getter(target, "debt")
    collateral_getter = _public_mapping_getter(target, "collateral")
    interest = any(marker in source_text.lower() for marker in _INTEREST_MARKERS)
    pragma = _target_pragma(root, target_file, "^0.8.20")
    handler_source = _render_handler(
        entries,
        pragma,
        mirrors.definitions,
        key_available=key_available,
        initial_key_available=initial_key_available,
        debt_getter=debt_getter,
        total_debt_getter=total_debt_getter,
        idle_liquidity_getter=idle_liquidity_getter,
        health_getter=health_getter,
    )
    test_dir = root / "test" / "centurion"
    harness_source = ""
    harness_methods = ""
    non_virtual = False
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
            fixture_expr = lambda variable: variable  # noqa: E731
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
            harness_methods = _harness_var_methods(
                fixture,
                registry,
                [key_var, initial_key_var]
                + [item[1] for item in router_config],
            )
            harness_funding = _fixture_harness_funding(fixture, registry)
            harness_source = f"""contract CenturionHarness is {shell.base_contract} {{
    function centurionSetUp() public {{
        setUp();
    }}

    function centurionTarget() public view returns (address) {{
        return address({shell.target_variable});
    }}

{harness_methods}{harness_funding}}}

"""
            non_virtual = True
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
            fixture_expr = lambda variable: _harness_var_expression(  # noqa: E731
                fixture, variable, non_virtual=True
            )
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
        fixture_expr = lambda variable: variable  # noqa: E731
    selector_lines = []
    for entry in entries:
        selector_lines.append(
            f"        selectors[{entry.index}] = CenturionHandler.{entry.function_name}.selector;"
        )
    selector_lines.append(
        "        selectors[selectors.length - 1] = CenturionHandler.warpTime.selector;"
    )
    selector_lines.append(f"        // {len(entries)} target wrappers + warpTime")
    medusa_wrappers = ""
    if fixture is None:
        wrapper_lines: list[str] = []
        for entry in entries:
            declarations = ", ".join(entry.declarations)
            argument_names = ", ".join(
                declaration.split()[-1] for declaration in entry.declarations
            )
            wrapper_lines.append(
                f"    function {entry.function_name}({declarations}) public {{\n"
                f"        handler.{entry.function_name}({argument_names});\n"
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
            item
            for item in ("totalAssets", "totalStaked", "totalDebt", "totalCollateral")
            if item in public_state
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
    invariant_functions: list[str] = []
    if lending:
        invariant_functions.append(
            f"""    function invariant_lending_solvency() public view returns (bool) {{
        assertGe(
            {target_expr}.balance
                + handler.ghost_totalWithdrawn()
                + handler.ghost_totalBorrowed()
                + handler.ghost_liquidationSeized(),
            handler.ghost_totalDeposited()
                + handler.ghost_totalRepaid()
                + handler.ghost_liquidationPaid(),
            "lending solvency: protocol outflows exceed recorded inflows"
        );
        return true;
    }}
"""
        )
        invariant_functions.append(
            """    function invariant_liquidation_backed() public view returns (bool) {
        assertTrue(
            handler.ghost_liquidationSeized() == 0
                || handler.ghost_liquidationPaid() > 0,
            "liquidation seized collateral without any repayment"
        );
        return true;
    }
"""
        )
        if debt_getter and collateral_getter:
            invariant_functions.append(
                f"""    function invariant_borrow_collateralized() public view returns (bool) {{
        assertLe(
            _readUintAddress({target_expr}, bytes4(keccak256("debt(address)")), handler.alice()),
            _readUintAddress({target_expr}, bytes4(keccak256("collateral(address)")), handler.alice()),
            "lending: debt exceeds collateral for alice"
        );
        assertLe(
            _readUintAddress({target_expr}, bytes4(keccak256("debt(address)")), handler.bob()),
            _readUintAddress({target_expr}, bytes4(keccak256("collateral(address)")), handler.bob()),
            "lending: debt exceeds collateral for bob"
        );
        assertLe(
            _readUintAddress({target_expr}, bytes4(keccak256("debt(address)")), handler.attacker()),
            _readUintAddress({target_expr}, bytes4(keccak256("collateral(address)")), handler.attacker()),
            "lending: debt exceeds collateral for attacker"
        );
        return true;
    }}
"""
            )
        if debt_getter and not interest:
            invariant_functions.append(
                f"""    function invariant_debt_ghost_matches() public view returns (bool) {{
        assertEq(
            _readUintAddress({target_expr}, bytes4(keccak256("debt(address)")), handler.alice()),
            handler.ghost_actorDebt(handler.alice()),
            "lending: alice debt disappeared without repayment"
        );
        assertEq(
            _readUintAddress({target_expr}, bytes4(keccak256("debt(address)")), handler.bob()),
            handler.ghost_actorDebt(handler.bob()),
            "lending: bob debt disappeared without repayment"
        );
        assertEq(
            _readUintAddress({target_expr}, bytes4(keccak256("debt(address)")), handler.attacker()),
            handler.ghost_actorDebt(handler.attacker()),
            "lending: attacker debt disappeared without repayment"
        );
        return true;
    }}
"""
            )
        invariant_functions.append(
            """    function invariant_lending_no_free_profit() public view returns (bool) {
        uint256 seized = handler.ghost_actorSeized(handler.attacker());
        uint256 paid = handler.ghost_actorLiquidationPaid(handler.attacker());
        // A liquidation bonus is legitimate once the liquidator actually pays.
        // Only zero-payment seizures are treated as free profit.
        uint256 allowedSeized = paid > 0 ? seized : 0;
        assertLe(
            handler.attacker().balance
                + handler.ghost_actorDeposited(handler.attacker())
                + handler.ghost_actorRepaid(handler.attacker()),
            handler.ghost_attackerInitialBalance()
                + handler.ghost_actorBorrowed(handler.attacker())
                + handler.ghost_attackerWithdrawn()
                + handler.ghost_attackerClaimed()
                + allowedSeized,
            "lending: attacker extracted value without a matching liability"
        );
        return true;
    }
"""
        )
    else:
        invariant_functions.append(
            f"""    function invariant_solvency() public view returns (bool) {{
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

    function invariant_actor_balance() public view returns (bool) {{
        assertLe(
            handler.ghost_attackerWithdrawn(),
            handler.ghost_actorDeposited(handler.attacker())
                + handler.ghost_actorTransferredIn(handler.attacker())
                + handler.ghost_attackerClaimed(),
            "actor withdrew more than deposited plus received shares/rewards"
        );
        return true;
    }}
"""
        )
    config_lines: list[str] = []
    if key_available:
        key_expression = fixture_expr(key_var) if fixture is not None else ""
        if key_expression:
            config_lines.append(f"        handler.configurePoolKey({key_expression});")
    if initial_key_available:
        initial_expression = (
            fixture_expr(initial_key_var) if fixture is not None else ""
        )
        if initial_expression:
            config_lines.append(
                f"        handler.configureInitialKey({initial_expression});"
            )
    for index, router_var in router_config:
        router_expression = (
            fixture_expr(router_var) if fixture is not None else "address(0)"
        )
        config_lines.append(
            f"        handler.setRouter({index}, {router_expression});"
        )
    if key_available and router_config and fixture is not None:
        for router_var in sorted({item[1] for item in router_config}):
            router_expression = fixture_expr(router_var)
            config_lines.append(
                f"        handler.approveToken(handler.keyCurrency0(), {router_expression});"
            )
            config_lines.append(
                f"        handler.approveToken(handler.keyCurrency1(), {router_expression});"
            )
    token_funding, _tokens = _fixture_token_transfer_lines(
        fixture,
        registry,
        non_virtual=non_virtual,
        handler_expr="address(handler)",
    )
    if token_funding:
        config_lines.append(token_funding)
    config_block = "\n".join(config_lines)
    protocol_snapshot_call = (
        "        handler.snapshotProtocolState();"
        if total_debt_getter or idle_liquidity_getter
        else ""
    )
    funding_helper = ""
    if token_funding and not non_virtual:
        funding_helper = """    function _transferFixtureToken(bytes memory encoded, address to) internal {
        address token = abi.decode(encoded, (address));
        (bool ok,) = token.call(
            abi.encodeWithSignature("transfer(address,uint256)", to, uint256(1e24))
        );
        ok;
    }

"""
    invariant_source = f"""// SPDX-License-Identifier: MIT
pragma solidity {pragma};

import {{Test}} from "forge-std/Test.sol";
{chr(10).join(imports)}

{harness_source}contract CenturionInvariant is {base} {{
    CenturionHandler internal handler;

{setup}    function _bootstrapHandler() internal {{
        vm.deal(handler.alice(), 100 ether);
        vm.deal(handler.bob(), 100 ether);
        vm.deal(handler.attacker(), 100 ether);
        vm.deal(address(handler), 1_000 ether);
        handler.recordAttackerInitial();
{config_block}
{protocol_snapshot_call}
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

    function _readUintAddress(address who, bytes4 selector, address arg)
        internal
        view
        returns (uint256 value)
    {{
        (bool ok, bytes memory data) = who.staticcall(
            abi.encodeWithSelector(selector, arg)
        );
        if (ok && data.length >= 32) {{
            value = abi.decode(data, (uint256));
        }}
    }}

{funding_helper}{medusa_wrappers}
{supply_invariant}{''.join(invariant_functions)}}}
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


def _broken_invariant_name(trace: str) -> str:
    for line in trace.splitlines():
        if "[FAIL:" not in line:
            continue
        match = re.search(r"(invariant_[A-Za-z0-9_]+)\s*$", line.strip())
        if match:
            return match.group(1)
    match = re.search(r"(invariant_[A-Za-z0-9_]+)", trace)
    return match.group(1) if match else ""


def _invariant_failures(trace: str) -> list[dict[str, Any]]:
    """Split Forge's multi-invariant trace into per-invariant sequences."""
    failures: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in trace.splitlines():
        stripped = line.strip()
        if stripped.startswith("[FAIL"):
            if current is not None and current["sequence"]:
                failures.append(current)
            match = re.search(r"\[FAIL(?::\s*([^\]]+))?\]\s*(invariant_[A-Za-z0-9_]+)?", stripped)
            current = {
                "message": (
                    match.group(1).strip() if match and match.group(1) else stripped
                ),
                "invariant": (
                    match.group(2)
                    if match and match.group(2)
                    else _broken_invariant_name(stripped)
                ),
                "sequence": [],
            }
            continue
        if current is None:
            continue
        if "Sequence" in stripped:
            continue
        if "calldata=" in stripped:
            current["sequence"].append(stripped)
        elif current["sequence"] and not stripped:
            failures.append(current)
            current = None
    if current is not None and current["sequence"]:
        failures.append(current)
    return failures


def _render_replay_argument(type_name: str, value: str) -> str:
    cleaned = _clean_type(type_name)
    # Forge annotates large values with a human-readable suffix such as
    # ``9999999999999999968 [9.999e18]``; strip it before rendering Solidity.
    value = re.sub(r"\s*\[[^\]]*\]\s*$", "", value.strip())
    if cleaned.startswith("address"):
        return f"address(uint160({value}))"
    if cleaned.startswith("uint") or cleaned.startswith("int"):
        return f"{cleaned}({value})"
    if cleaned == "bool":
        return value
    if cleaned.startswith("bytes") and cleaned != "bytes":
        return f"{cleaned}({value})"
    return value


def _balanced_call(text: str) -> str:
    match = re.match(r"\s*([A-Za-z_]\w*)\(", text)
    if match is None:
        return ""
    start = match.end() - 1
    depth = 0
    for index in range(start, len(text)):
        char = text[index]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return text[match.start(1) : index + 1].strip()
    return ""


def replay_calls(sequence: list[str]) -> list[str]:
    calls: list[str] = []
    for line in sequence:
        text = line.strip()
        match = re.search(
            r"calldata=([A-Za-z_]\w*)\(([^)]*)\)\s+args=\[(.*)\]\s*$", text
        )
        if match:
            name = match.group(1)
            types = _split_types(match.group(2))
            values = _split_types(match.group(3))
            if not types and not values:
                calls.append(f"{name}()")
                continue
            if len(types) != len(values):
                continue
            rendered = ", ".join(
                _render_replay_argument(type_name, value)
                for type_name, value in zip(types, values)
            )
            calls.append(f"{name}({rendered})")
            continue
        call = _balanced_call(
            text.replace("CenturionHandler.", "").replace("CenturionInvariant.", "")
        )
        if call:
            calls.append(call)
    return calls


def export_replay(
    project_root: str | Path,
    plan: InvariantPlan,
    invariant: str,
    sequence: list[str],
    output_dir: str | Path,
    *,
    forge_runner: Any | None = None,
) -> dict[str, Any]:
    """Write a standalone replay bundle and verify it with real ``forge test``."""
    calls = replay_calls(sequence)
    if not calls:
        return {"status": "skipped", "reason": "empty invariant sequence"}
    if not invariant:
        return {"status": "skipped", "reason": "missing invariant name"}
    root = Path(project_root).resolve()
    folder = Path(output_dir)
    folder.mkdir(parents=True, exist_ok=True)
    target = re.sub(r"[^A-Za-z0-9_]", "_", str(plan.contract.get("name") or "target"))
    handler_name = f"CenturionReplayHandler_{target}"
    invariant_name = f"CenturionReplayInvariant_{target}"
    attack_name = f"CenturionAttack_{target}"
    handler_source = plan.handler_source.replace("CenturionHandler", handler_name)
    invariant_source = (
        plan.invariant_source.replace("CenturionHandler", handler_name)
        .replace("CenturionInvariant", invariant_name)
        .replace(
            f'import {{{handler_name}}} from "./CenturionHandler.sol";',
            f'import {{{handler_name}}} from "./{handler_name}.sol";',
        )
    )
    call_lines = "\n".join(f"        handler.{call};" for call in calls)
    attack_source = f"""// SPDX-License-Identifier: MIT
pragma solidity {plan.pragma};

import {{{invariant_name}}} from "./{invariant_name}.t.sol";

/// @notice Standalone replay of the shrunk invariant counterexample.
contract {attack_name} is {invariant_name} {{
    function test_replay_invariant_breach() public {{
{call_lines}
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
    attack_path = folder / f"{attack_name}.t.sol"
    invariant_path = folder / f"{invariant_name}.t.sol"
    handler_path = folder / f"{handler_name}.sol"
    attack_path.write_text(attack_source, encoding="utf-8")
    invariant_path.write_text(invariant_source, encoding="utf-8")
    handler_path.write_text(handler_source, encoding="utf-8")
    forge = forge_runner or ForgeExecutor(root)
    if not getattr(forge, "available", True):
        return {
            "status": "skipped",
            "reason": "forge not installed",
            "source": str(attack_path),
            "files": [str(attack_path), str(invariant_path), str(handler_path)],
        }
    test_dir = root / "test" / "centurion"
    test_dir.mkdir(parents=True, exist_ok=True)
    runtime = [
        test_dir / attack_path.name,
        test_dir / invariant_path.name,
        test_dir / handler_path.name,
    ]
    try:
        for source, destination in zip(
            (attack_source, invariant_source, handler_source), runtime
        ):
            destination.write_text(source, encoding="utf-8")
        result = forge.run_test_filtered(
            attack_source,
            attack_name,
            match_contract=attack_name,
            match_test="test_replay_invariant_breach",
        )
    finally:
        for path in runtime:
            try:
                path.unlink()
            except OSError:
                pass
    status = str(result.get("status") or "unknown")
    return {
        "status": "passed" if status == "passed" else "failed",
        "forge_status": status,
        "returncode": result.get("returncode"),
        "trace": str(result.get("trace") or "")[-8000:],
        "source": str(attack_path),
        "files": [str(attack_path), str(invariant_path), str(handler_path)],
        "calls": calls,
    }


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
    scope: Any | None = None,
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
        scope=scope,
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
    failures = _invariant_failures(trace)
    if failures:
        chosen = failures[0]
        sequence = list(chosen["sequence"])
        broken = str(chosen["message"])
        invariant_name = str(chosen["invariant"])
    else:
        sequence = _parse_sequence(trace)
        broken = _broken_invariant(trace)
        invariant_name = _broken_invariant_name(trace)
    replay: dict[str, Any] = {"status": "skipped", "reason": "not confirmed"}
    if result.get("compiler_error"):
        status = "failed"
        reason = str(result.get("compiler_error"))[-1000:]
    elif result.get("status") == "passed":
        status = "passed"
        reason = ""
    elif result.get("status") in {"failed", "unknown"}:
        status = "confirmed" if sequence or broken else "failed"
        reason = "invariant failure" if status == "confirmed" else "forge failed without sequence"
        if status == "confirmed":
            replay = export_replay(
                root,
                plan,
                invariant_name,
                sequence,
                output.parent / "CONFIRMED_POCS",
                forge_runner=forge,
            )
            if replay.get("status") != "passed":
                status = "unverified"
                reason = (
                    "invariant counterexample could not be replayed by forge: "
                    f"{replay.get('reason') or replay.get('forge_status') or replay.get('status')}"
                )
    else:
        status = "skipped"
        reason = str(result.get("reason") or "forge unavailable")
    broken = _broken_invariant(trace) if status in {"confirmed", "unverified"} else ""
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
        "replay": replay,
    }
    (output / "invariant_result.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return payload
