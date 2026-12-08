"""Reuse an audited Foundry test fixture instead of guessing constructors.

The harvester scans ``test/**/*.t.sol`` and ``script/**/*.s.sol`` for contracts
that inherit a test base and define ``setUp()``.  When a fixture already
deploys the target contract, Centurion can inherit that fixture, call
``super.setUp()`` (when the base is virtual) and attack the already-deployed
instance.  Everything here is best-effort discovery; callers must fall back to
the Stage 14.1 standalone adapter when no unambiguous match exists.
"""

from __future__ import annotations

import os
import posixpath
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Iterable

FIXTURE_BASES = {
    "test",
    "dstest",
    "basetest",
    "commontest",
    "protocoltest",
    "fixture",
    "basemixintest",
    "script",
}

CONVENTIONAL_TARGET_NAMES = {"target", "vault", "pool", "protocol", "instance", "subject"}

_PRAGMA_RE = re.compile(r"\bpragma\s+solidity\s+([^;]+);")
_IMPORT_BLOCK_RE = re.compile(
    r"\bimport\s*\{([^}]*)\}\s*from\s*[\"']([^\"']+)[\"']\s*;", re.DOTALL
)
_IMPORT_STAR_RE = re.compile(
    r"\bimport\s+\*\s+as\s+(\w+)\s+from\s*[\"']([^\"']+)[\"']\s*;"
)
_IMPORT_PLAIN_RE = re.compile(r"\bimport\s*[\"']([^\"']+)[\"']\s*;")
_CONTRACT_RE = re.compile(
    r"\b(?:abstract\s+)?contract\s+(\w+)(?:\s+is\s+([^{]+?))?\s*\{", re.DOTALL
)
_SETUP_RE = re.compile(r"\bfunction\s+setUp\s*\(\s*\)\s*([^{;]*)\{")
_VAR_RE = re.compile(
    r"^\s*(?P<type>(?:address(?:\s+payable)?|[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)?"
    r"(?:\s*\[\s*\w*\s*\])*))"
    r"\s+(?:(?:public|internal|private|constant|immutable)\s+)*"
    r"(?P<name>[A-Za-z_]\w*)"
    r"(?:\s*=\s*(?P<init>[^;]+))?\s*;\s*$",
    re.DOTALL,
)
_DECLARATION_KEYWORDS = {
    "event",
    "error",
    "using",
    "struct",
    "enum",
    "type",
    "function",
    "modifier",
    "constructor",
    "receive",
    "fallback",
    "import",
    "pragma",
    "for",
}


@dataclass(frozen=True)
class FixtureVariable:
    name: str
    type_name: str
    initialized: bool
    initializer_type: str | None
    is_constant: bool
    line: int


@dataclass(frozen=True)
class Fixture:
    path: Path
    relative_path: str
    pragma: str
    contract: str
    bases: tuple[str, ...]
    imports: dict[str, str]
    variables: tuple[FixtureVariable, ...]
    set_up_virtual: bool
    set_up_visibility: str
    set_up_line: int
    source: str
    is_abstract: bool
    test_function_count: int = 0
    set_up_inherited: bool = False


@dataclass(frozen=True)
class FunctionSource:
    name: str
    params: tuple[str, ...]
    body: str
    line: int
    virtual: bool
    visibility: str


@dataclass(frozen=True)
class ContractSource:
    path: Path
    relative_path: str
    pragma: str
    name: str
    bases: tuple[str, ...]
    imports: dict[str, str]
    variables: tuple[FixtureVariable, ...]
    functions: dict[tuple[str, int], FunctionSource]
    setup: FunctionSource | None
    is_abstract: bool
    source: str


@dataclass(frozen=True)
class FixtureMatch:
    fixture: Fixture
    variable: FixtureVariable
    confidence: int
    evidence: tuple[str, ...]


@dataclass(frozen=True)
class HarvestedShell:
    pragma: str
    import_path: str
    base_contract: str
    set_up_override: str
    target_variable: str
    set_up_virtual: bool = False
    set_up_inherited: bool = False
    set_up_visibility: str = "public"


# ---------------------------------------------------------------------------
# Source scanning
# ---------------------------------------------------------------------------


def _mask_non_code(text: str) -> str:
    """Replace comments and string literals with spaces, preserving offsets."""
    chars = list(text)
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        nxt = text[index + 1] if index + 1 < length else ""
        if char == "/" and nxt == "/":
            while index < length and text[index] != "\n":
                chars[index] = " "
                index += 1
        elif char == "/" and nxt == "*":
            chars[index] = " "
            chars[index + 1] = " "
            index += 2
            while index < length:
                if text[index] == "*" and index + 1 < length and text[index + 1] == "/":
                    chars[index] = " "
                    chars[index + 1] = " "
                    index += 2
                    break
                if text[index] != "\n":
                    chars[index] = " "
                index += 1
        elif char in {'"', "'"}:
            quote = char
            chars[index] = " "
            index += 1
            while index < length:
                if text[index] == "\\":
                    chars[index] = " "
                    if index + 1 < length and text[index + 1] != "\n":
                        chars[index + 1] = " "
                    index += 2
                    continue
                if text[index] == quote:
                    chars[index] = " "
                    index += 1
                    break
                if text[index] != "\n":
                    chars[index] = " "
                index += 1
        else:
            index += 1
    return "".join(chars)


def _find_matching_brace(masked: str, open_brace: int) -> int:
    depth = 0
    for index in range(open_brace, len(masked)):
        if masked[index] == "{":
            depth += 1
        elif masked[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    return -1


def _split_bases(raw: str) -> tuple[str, ...]:
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    for char in raw:
        if char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        if char == "," and depth == 0:
            parts.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    if "".join(current).strip():
        parts.append("".join(current).strip())
    names = []
    for part in parts:
        name = part.split("(", 1)[0].strip()
        name = name.split(".")[-1].strip()
        if name:
            names.append(name)
    return tuple(names)


def _parse_imports(text: str) -> dict[str, str]:
    imports: dict[str, str] = {}
    for match in _IMPORT_BLOCK_RE.finditer(text):
        path = match.group(2)
        for item in match.group(1).split(","):
            symbol = item.strip().split(" as ")[-1].strip()
            if symbol:
                imports[symbol] = path
    for match in _IMPORT_STAR_RE.finditer(text):
        imports[match.group(1)] = match.group(2)
    return imports


def _top_level_declarations(body: str, masked_body: str) -> list[tuple[str, int]]:
    declarations: list[tuple[str, int]] = []
    start = 0
    index = 0
    while index < len(masked_body):
        char = masked_body[index]
        if char == "{":
            header = masked_body[start:index].strip()
            close = _find_matching_brace(masked_body, index)
            if close == -1:
                break
            if re.match(r"(function|modifier|constructor|receive|fallback|struct|enum|using)\b", header):
                index = close + 1
                start = index
                continue
            index = close + 1
            start = index
            continue
        if char == ";":
            declaration = body[start : index + 1].strip()
            if declaration:
                declarations.append((declaration, start))
            index += 1
            start = index
            continue
        index += 1
    return declarations


def _initializer_type(init: str) -> str | None:
    new_match = re.search(r"\bnew\s+([A-Za-z_]\w*)", init)
    if new_match:
        return new_match.group(1)
    cast_match = re.match(r"\s*([A-Za-z_]\w*)\s*\(", init)
    if cast_match:
        return cast_match.group(1)
    return None


def _parse_variables(
    body: str, masked_body: str, body_offset: int, text: str
) -> tuple[FixtureVariable, ...]:
    variables: list[FixtureVariable] = []
    for declaration, start in _top_level_declarations(body, masked_body):
        lowered = declaration.lstrip().lower()
        if any(lowered.startswith(keyword) for keyword in _DECLARATION_KEYWORDS):
            continue
        match = _VAR_RE.match(declaration)
        if match is None:
            continue
        type_name = " ".join(match.group("type").split())
        name = match.group("name")
        init = match.group("init")
        line = text.count("\n", 0, body_offset + start) + 1
        variables.append(
            FixtureVariable(
                name=name,
                type_name=type_name,
                initialized=init is not None,
                initializer_type=_initializer_type(init) if init else None,
                is_constant=bool(re.search(r"\b(constant|immutable)\b", declaration)),
                line=line,
            )
        )
    return tuple(variables)


def _apply_setup(
    variables: tuple[FixtureVariable, ...], setup_body: str
) -> tuple[FixtureVariable, ...]:
    updates: dict[str, str] = {}
    for match in re.finditer(
        r"\b([A-Za-z_]\w*)\s*=\s*(?:new\s+([A-Za-z_]\w*)\s*\(|([A-Za-z_]\w*)\s*\()",
        setup_body,
    ):
        updates[match.group(1)] = match.group(2) or match.group(3)
    for match in re.finditer(r"\b([A-Za-z_]\w*)\s*=\s*makeAddr\s*\(", setup_body):
        updates[match.group(1)] = "address"
    result = []
    for variable in variables:
        if variable.name in updates:
            result.append(
                replace(
                    variable,
                    initialized=True,
                    initializer_type=updates[variable.name],
                )
            )
        else:
            result.append(variable)
    return tuple(result)


_FUNCTION_START_RE = re.compile(
    r"\bfunction\s+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*([^{;]*)\{", re.DOTALL
)
_ASSIGN_NEW_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*new\s+([A-Za-z_]\w*)\s*\("
)
_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_CALL_KEYWORDS = {
    "if",
    "for",
    "while",
    "return",
    "require",
    "assert",
    "revert",
    "emit",
    "new",
    "function",
    "keccak256",
    "abi",
    "type",
    "super",
    "this",
}


@dataclass
class MergedContract:
    variables: dict[str, FixtureVariable]
    functions: dict[tuple[str, int], FunctionSource]
    setup: FunctionSource | None


def _function_params(raw: str) -> tuple[str, ...]:
    names: list[str] = []
    for index, part in enumerate(raw.split(",")):
        part = part.strip()
        if not part:
            continue
        match = re.search(r"([A-Za-z_]\w*)\s*$", part)
        names.append(match.group(1) if match else f"arg{index}")
    return tuple(names)


def _parse_functions(
    body: str, masked_body: str, text: str, body_offset: int
) -> dict[tuple[str, int], FunctionSource]:
    functions: dict[tuple[str, int], FunctionSource] = {}
    for match in _FUNCTION_START_RE.finditer(masked_body):
        open_relative = match.end() - 1
        close_relative = _find_matching_brace(masked_body, open_relative)
        if close_relative == -1:
            continue
        name = match.group(1)
        params = _function_params(match.group(2))
        header = match.group(3)
        visibility_match = re.search(r"\b(public|internal|external|private)\b", header)
        visibility = visibility_match.group(1) if visibility_match else "public"
        open_absolute = body_offset + open_relative
        close_absolute = body_offset + close_relative
        functions[(name, len(params))] = FunctionSource(
            name=name,
            params=params,
            body=text[open_absolute + 1 : close_absolute],
            line=text.count("\n", 0, open_absolute) + 1,
            virtual=bool(re.search(r"\bvirtual\b", header)),
            visibility=visibility,
        )
    return functions


def _parse_contracts(path: Path, root: Path, text: str) -> list[ContractSource]:
    masked = _mask_non_code(text)
    pragma_match = _PRAGMA_RE.search(masked)
    pragma = pragma_match.group(1).strip() if pragma_match else ""
    imports = _parse_imports(text)
    contracts: list[ContractSource] = []
    for match in _CONTRACT_RE.finditer(masked):
        name = match.group(1)
        open_brace = match.end() - 1
        close_brace = _find_matching_brace(masked, open_brace)
        if close_brace == -1:
            continue
        body = text[open_brace + 1 : close_brace]
        body_masked = masked[open_brace + 1 : close_brace]
        functions = _parse_functions(body, body_masked, text, open_brace + 1)
        contracts.append(
            ContractSource(
                path=path,
                relative_path=path.relative_to(root).as_posix(),
                pragma=pragma,
                name=name,
                bases=_split_bases(match.group(2) or ""),
                imports=imports,
                variables=_parse_variables(body, body_masked, open_brace + 1, text),
                functions=functions,
                setup=functions.get(("setUp", 0)),
                is_abstract=match.group(0).lstrip().startswith("abstract"),
                source=text,
            )
        )
    return contracts


def _merge_contract(
    contract: ContractSource,
    by_name: dict[str, ContractSource],
    visiting: set[str] | None = None,
) -> MergedContract:
    visiting = visiting or set()
    if contract.name in visiting:
        return MergedContract({}, {}, contract.setup)
    visiting.add(contract.name)
    variables: dict[str, FixtureVariable] = {}
    functions: dict[tuple[str, int], FunctionSource] = {}
    setup = contract.setup
    for base_name in contract.bases:
        base = by_name.get(base_name)
        if base is None:
            continue
        merged = _merge_contract(base, by_name, visiting)
        variables.update(merged.variables)
        functions.update(merged.functions)
        if setup is None and merged.setup is not None:
            setup = merged.setup
    variables.update({variable.name: variable for variable in contract.variables})
    functions.update(contract.functions)
    if contract.setup is not None:
        setup = contract.setup
    visiting.remove(contract.name)
    return MergedContract(variables, functions, setup)


def _deployment_variables(
    merged: MergedContract, setup: FunctionSource | None
) -> dict[str, FixtureVariable]:
    if setup is None:
        return merged.variables
    deployments: dict[str, str] = {}

    def trace(function: FunctionSource, visited: set[tuple[str, int]]) -> None:
        key = (function.name, len(function.params))
        if key in visited:
            return
        visited.add(key)
        for match in _ASSIGN_NEW_RE.finditer(function.body):
            deployments[match.group(1)] = match.group(2)
        for match in _CALL_RE.finditer(function.body):
            name = match.group(1)
            if name in _CALL_KEYWORDS:
                continue
            candidates = [
                candidate
                for (candidate_name, _), candidate in merged.functions.items()
                if candidate_name == name
            ]
            for candidate in candidates:
                trace(candidate, visited)

    trace(setup, set())
    variables = _apply_setup(tuple(merged.variables.values()), setup.body)
    by_name = {variable.name: variable for variable in variables}
    for name, type_name in deployments.items():
        if name in by_name:
            by_name[name] = replace(
                by_name[name], initialized=True, initializer_type=type_name
            )
    return by_name


def _looks_like_test(name: str, bases: tuple[str, ...], imports: dict[str, str]) -> bool:
    if not bases:
        return name.lower().endswith("test")
    for base in bases:
        lowered = base.lower()
        if (
            lowered in FIXTURE_BASES
            or lowered.endswith("test")
            or lowered.endswith("fixture")
            or lowered.endswith("base")
        ):
            return True
        if "forge-std/test.sol" in imports.get(base, "").lower():
            return True
    return name.lower().endswith("test")


def _parse_file(path: Path, root: Path, text: str) -> list[Fixture]:
    masked = _mask_non_code(text)
    pragma_match = _PRAGMA_RE.search(masked)
    pragma = pragma_match.group(1).strip() if pragma_match else ""
    imports = _parse_imports(text)
    fixtures: list[Fixture] = []
    for match in _CONTRACT_RE.finditer(masked):
        contract = match.group(1)
        is_abstract = match.group(0).lstrip().startswith("abstract")
        bases = _split_bases(match.group(2) or "")
        open_brace = match.end() - 1
        close_brace = _find_matching_brace(masked, open_brace)
        if close_brace == -1:
            continue
        body = text[open_brace + 1 : close_brace]
        body_masked = masked[open_brace + 1 : close_brace]
        setup_match = _SETUP_RE.search(body_masked)
        if setup_match is None:
            continue
        if not _looks_like_test(contract, bases, imports):
            continue
        header = setup_match.group(1)
        visibility_match = re.search(r"\b(public|internal|external|private)\b", header)
        visibility = visibility_match.group(1) if visibility_match else "public"
        set_up_virtual = bool(re.search(r"\bvirtual\b", header))
        setup_open = open_brace + 1 + setup_match.end() - 1
        setup_close = _find_matching_brace(masked, setup_open)
        setup_body = text[setup_open + 1 : setup_close] if setup_close != -1 else ""
        variables = _apply_setup(
            _parse_variables(body, body_masked, open_brace + 1, text), setup_body
        )
        fixtures.append(
            Fixture(
                path=path,
                relative_path=path.relative_to(root).as_posix(),
                pragma=pragma,
                contract=contract,
                bases=bases,
                imports=imports,
                variables=variables,
                set_up_virtual=set_up_virtual,
                set_up_visibility=visibility,
                set_up_line=text.count("\n", 0, open_brace + 1 + setup_match.start()) + 1,
                source=text,
                is_abstract=is_abstract,
            )
        )
    return fixtures


def discover_fixtures(project_root: str | Path) -> list[Fixture]:
    """Return all usable Foundry fixtures in a project."""
    root = Path(project_root).resolve()
    paths = sorted(
        {
            *root.glob("test/**/*.sol"),
            *root.glob("script/**/*.s.sol"),
        }
    )
    contracts: list[ContractSource] = []
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        contracts.extend(_parse_contracts(path, root, text))

    by_name: dict[str, ContractSource] = {}
    for contract in contracts:
        existing = by_name.get(contract.name)
        if existing is None or len(contract.functions) > len(existing.functions):
            by_name[contract.name] = contract

    fixtures: list[Fixture] = []
    for contract in contracts:
        merged = _merge_contract(contract, by_name)
        if merged.setup is None:
            continue
        if not _looks_like_test(contract.name, contract.bases, contract.imports):
            continue
        variables = _deployment_variables(merged, merged.setup)
        fixtures.append(
            Fixture(
                path=contract.path,
                relative_path=contract.relative_path,
                pragma=contract.pragma,
                contract=contract.name,
                bases=contract.bases,
                imports=contract.imports,
                variables=tuple(variables.values()),
                set_up_virtual=merged.setup.virtual,
                set_up_visibility=merged.setup.visibility,
                set_up_line=merged.setup.line,
                source=contract.source,
                is_abstract=contract.is_abstract,
                test_function_count=sum(
                    1 for name, _ in merged.functions if name.startswith("test")
                ),
                set_up_inherited=contract.setup is None and merged.setup is not None,
            )
        )
    return fixtures


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------


def _type_matches(type_name: str, contract: str) -> bool:
    normalized = type_name.replace("[]", "").strip()
    normalized = normalized.split(".")[-1].strip()
    return normalized == contract


def _import_matches(import_path: str, fixture_relative: str, finding_relative: str) -> bool:
    if not import_path.startswith("."):
        return False
    resolved = posixpath.normpath(
        posixpath.join(posixpath.dirname(fixture_relative), import_path)
    )
    finding = finding_relative.replace("\\", "/").lstrip("./")
    return (
        resolved == finding
        or resolved.endswith("/" + finding)
        or finding.endswith("/" + resolved)
    )


def match_fixture(
    fixtures: Iterable[Fixture],
    contract: str,
    finding_file: str = "",
    purpose: str = "adapter",
) -> FixtureMatch | None:
    """Find an unambiguous fixture variable that already holds ``contract``."""
    candidates: list[FixtureMatch] = []
    finding = finding_file.replace("\\", "/").lstrip("./")
    for fixture in fixtures:
        for variable in fixture.variables:
            if variable.is_constant:
                continue
            type_match = _type_matches(variable.type_name, contract)
            init_match = variable.initializer_type is not None and _type_matches(
                variable.initializer_type, contract
            )
            if not (type_match or init_match):
                continue
            score = 100 if type_match else 80
            evidence = []
            if type_match:
                evidence.append(f"{variable.name} has type {contract}")
            if init_match:
                evidence.append(
                    f"{variable.name} is initialized as {variable.initializer_type}"
                )
            # Implementation handles are not the user-facing target instance.
            if variable.name.startswith("_") or "impl" in variable.name.lower():
                score -= 60
                evidence.append("implementation variable, not the target instance")
            import_path = fixture.imports.get(contract)
            if import_path:
                if not finding or _import_matches(
                    import_path, fixture.relative_path, finding
                ):
                    score += 50
                    evidence.append("fixture imports the target source")
                else:
                    score += 20
                    evidence.append("fixture imports a symbol named like the target")
            if (
                contract.lower() in fixture.relative_path.lower()
                or contract.lower() in fixture.contract.lower()
            ):
                score += 20
                evidence.append("fixture path or name mentions the target")
            if any(base.lower() in FIXTURE_BASES for base in fixture.bases):
                score += 10
                evidence.append("fixture inherits a known test base")
            # Audit repos usually ship a full-app PoC base. Prefer it: its
            # setUp already deploys the protocol and handles roles/mocks.
            if "poc" in fixture.relative_path.lower() or fixture.contract.lower().startswith(
                "poc"
            ):
                score += 40
                evidence.append("proof-of-concept fixture")
            if not fixture.is_abstract:
                score += 10
                evidence.append("concrete fixture")
            if fixture.set_up_virtual:
                score += 5
                evidence.append("virtual setUp")
            if purpose == "invariant":
                count = fixture.test_function_count
                if count <= 3:
                    score += 20
                    evidence.append(f"minimal fixture ({count} tests)")
                elif count <= 10:
                    score += 10
                    evidence.append(f"light fixture ({count} tests)")
                elif count > 20:
                    score -= 25
                    evidence.append(f"heavy leaf fixture ({count} tests)")
                elif count > 10:
                    score -= 10
                    evidence.append(f"large fixture ({count} tests)")
                lowered_contract = fixture.contract.lower()
                if (
                    "basetest" in lowered_contract
                    or "deployer" in lowered_contract
                    or lowered_contract.endswith(("base", "fixture"))
                ):
                    score += 15
                    evidence.append("base/setup fixture")
            if variable.initialized:
                score += 5
                evidence.append("variable is initialized in setUp")
            if variable.name.lower() in CONVENTIONAL_TARGET_NAMES:
                score += 5
                evidence.append("conventional target variable name")
            candidates.append(
                FixtureMatch(
                    fixture=fixture,
                    variable=variable,
                    confidence=score,
                    evidence=tuple(evidence),
                )
            )
    if not candidates:
        return None
    # Several fixtures (unit, fuzz, invariant, PoC) commonly deploy the same
    # target. That is not ambiguity: any of them is a valid shell. Rank them
    # deterministically and use the best one instead of falling back.
    candidates.sort(
        key=lambda item: (
            -item.confidence,
            item.fixture.relative_path,
            item.variable.name,
        )
    )
    best = candidates[0]
    if best.confidence < 80:
        return None
    return best


def fixture_token_variable(match: FixtureMatch) -> str | None:
    """Return a token-like variable already deployed by the fixture, if any."""
    preferred = {"token", "asset", "underlying", "usdc", "dai", "weth", "erc20"}
    for variable in match.fixture.variables:
        if variable.name.lower() in preferred:
            return variable.name
    for variable in match.fixture.variables:
        lowered = variable.type_name.lower()
        if "erc20" in lowered or "token" in lowered:
            return variable.name
    return None


def render_shell(
    match: FixtureMatch,
    test_dir: str | Path,
    fallback_pragma: str = ">=0.8.20 <0.9.0",
) -> HarvestedShell:
    """Build the inheritance/import/setUp shell for a harvested adapter."""
    fixture = match.fixture
    relative = os.path.relpath(fixture.path, Path(test_dir)).replace("\\", "/")
    if not relative.startswith("."):
        relative = "./" + relative
    override = ""
    if fixture.set_up_virtual and fixture.set_up_visibility in {"public", "internal"}:
        override = (
            f"    function setUp() {fixture.set_up_visibility} override {{\n"
            "        super.setUp();\n"
            "    }\n"
        )
    return HarvestedShell(
        pragma=fixture.pragma or fallback_pragma,
        import_path=relative,
        base_contract=fixture.contract,
        set_up_override=override,
        target_variable=match.variable.name,
        set_up_virtual=fixture.set_up_virtual,
        set_up_inherited=fixture.set_up_inherited,
        set_up_visibility=fixture.set_up_visibility,
    )
