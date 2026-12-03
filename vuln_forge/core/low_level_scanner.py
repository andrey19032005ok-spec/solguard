"""Low-level EVM / compiler trap scanner for Centurion.

This scanner intentionally does not replace the Rust semantic detectors. It
catches source-level heuristics that are easy to miss in an AST pass:

* solc 0.8.28-0.8.33 + transient storage poison (TSTORE -> SSTORE);
* Yul spill-slot and memory-byte deletion hazards;
* tx.origin/extcodesize EIP-7702 assumptions;
* TSTORE/TLOAD lifecycle, SELFDESTRUCT post-Dencun, balance equality;
* unbounded low-level call gas and returndata (returnbomb);
* assembly narrowing, 0x40/0x60 overwrite, sdiv(int256.min, -1);
* abi.encodePacked dynamic collisions and modifier returns;
* L2 sequencer/alias/block-number traps and ERC-4337 validation packing.
"""

from __future__ import annotations

import argparse
import json
import re
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
TRANSIENT_SOLC = (0, 8, 28)
TRANSIENT_SOLC_END = (0, 8, 33)


def _version_tuple(value: str) -> tuple[int, ...] | None:
    match = re.search(r"(\d+)\.(\d+)\.(\d+)", value)
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _snippet(text: str, match: re.Match[str]) -> str:
    start = max(0, text.rfind("\n", 0, match.start()) + 1)
    end = text.find("\n", match.end())
    if end == -1:
        end = len(text)
    return text[start:end].strip()[:220]


def _without_comments(text: str) -> str:
    """Blank comments while preserving byte offsets, line numbers and snippets."""

    def blank(match: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", match.group(0))

    return re.sub(r"//[^\n]*|/\*.*?\*/", blank, text, flags=re.DOTALL)


FIXED_TYPE_DECLARATION = re.compile(
    r"\b(?:address|bool|bytes(?:[1-9]|[12]\d|3[0-2])|u?int\d*)\s+([A-Za-z_]\w*)"
)


def _all_fixed_size(args: list[str], text: str) -> bool:
    """True when every bare identifier is declared with a fixed-size type."""

    fixed = {match.group(1) for match in FIXED_TYPE_DECLARATION.finditer(text)}
    for part in args:
        name = part.strip()
        if re.fullmatch(r"[A-Za-z_]\w*", name) and name not in fixed:
            return False
    return True


def _read_foundry(foundry_toml: str | Path | None) -> dict[str, Any]:
    if not foundry_toml:
        return {}
    path = Path(foundry_toml)
    if not path.is_file():
        return {}
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except Exception:
        return {}


def _iter_sources(src_dir: str | Path) -> list[Path]:
    root = Path(src_dir)
    if root.is_file():
        return [root]
    if not root.is_dir():
        return []
    files = []
    for path in sorted(root.rglob("*")):
        if path.suffix.lower() not in {".sol", ".vy"} or not path.is_file():
            continue
        parts = {part.lower() for part in path.parts}
        if parts & {".git", "target", "node_modules", "lib", "out", "cache", "test", "tests", "script", "scripts"}:
            continue
        files.append(path)
    return files


def _add(
    findings: list[dict[str, Any]],
    code: str,
    severity: str,
    category: str,
    message: str,
    file: str,
    line: int,
    recommendation: str,
    evidence: str = "",
) -> None:
    findings.append(
        {
            "code": code,
            "severity": severity,
            "category": category,
            "message": message,
            "file": file,
            "line": line,
            "recommendation": recommendation,
            "evidence": evidence,
        }
    )


def _solc_versions(foundry: dict[str, Any], files: list[Path]) -> list[str]:
    versions: list[str] = []
    for profile in foundry.get("profile", {}).values() if isinstance(foundry.get("profile"), dict) else []:
        if isinstance(profile, dict):
            for key in ("solc_version", "solc"):
                if isinstance(profile.get(key), str):
                    versions.append(profile[key])
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for match in re.finditer(r"pragma\s+solidity\s+([^;]+);", text):
            versions.append(match.group(1).strip())
    return versions


def _is_transient_range(foundry: dict[str, Any], files: list[Path]) -> bool:
    for raw in _solc_versions(foundry, files):
        candidates = re.findall(r"\d+\.\d+\.\d+", raw)
        for candidate in candidates:
            version = _version_tuple(candidate)
            if version and TRANSIENT_SOLC <= version <= TRANSIENT_SOLC_END:
                return True
    return False


def _scan_common(text: str, relative: str, findings: list[dict[str, Any]]) -> None:
    clean = _without_comments(text)
    patterns: list[tuple[str, str, str, str, str]] = [
        (
            r"\btx\.origin\s*==\s*msg\.sender|\bmsg\.sender\s*==\s*tx\.origin",
            "TX_ORIGIN_AUTH",
            "critical",
            "authorization",
            "tx.origin == msg.sender is not an authorization check and breaks under EIP-7702 delegation.",
            "Use msg.sender with an explicit role/allowlist; never authorize on tx.origin.",
        ),
        (
            r"\bextcodesize\s*\(\s*[^)]*\)\s*==\s*0",
            "EXTCODESIZE_EOA",
            "high",
            "eip-7702",
            "extcodesize == 0 is not a reliable EOA check under EIP-7702 (delegated EOA code starts with 0xef0100).",
            "Use ERC-4337/EIP-7702 aware account checks; do not infer EOA from code size.",
        ),
        (
            r"\bselfdestruct\s*\(|\bsuicide\s*\(",
            "SELFDESTRUCT_POST_DENCUN",
            "high",
            "evm",
            "SELFDESTRUCT after EIP-6780 only deletes code created in the same transaction; balance semantics changed.",
            "Avoid selfdestruct for state cleanup; use an explicit pause/withdraw path.",
        ),
        (
            r"address\s*\(\s*this\s*\)\s*\.balance\s*==|balance\s*==\s*internalBalance",
            "BALANCE_EQUALITY",
            "medium",
            "accounting",
            "Strict address(this).balance equality can be broken by forced ETH and donation.",
            "Track accounted balance separately and ignore unsolicited ETH.",
        ),
        (
            r"\bTSTORE\b|\btstore\s*\(",
            "TRANSIENT_STORAGE_USED",
            "info",
            "eip-1153",
            "Transient storage usage detected; verify every slot is cleared before the transaction returns.",
            "Write tstore(slot, 0) on all exits and test multicall/reentrancy paths.",
        ),
        (
            r"\bsdiv\s*\(\s*type\s*\(\s*int256\s*\)\s*\.min\s*,\s*-\s*1\s*\)",
            "SDIV_MIN_UNCHECKED",
            "critical",
            "assembly",
            "sdiv(type(int256).min, -1) overflows in unchecked/Yul arithmetic and can poison accounting.",
            "Guard the minimum value or use checked Solidity arithmetic.",
        ),
        (
            r"abi\.encodePacked\s*\(([^;]*)\)",
            "ABI_ENCODEPACKED_DYNAMIC",
            "high",
            "signature",
            "abi.encodePacked with multiple dynamic arguments can produce hash collisions.",
            "Use abi.encode or length-prefix every dynamic value before hashing.",
        ),
    ]
    for pattern, code, severity, category, message, recommendation in patterns:
        for match in re.finditer(pattern, clean, flags=re.IGNORECASE | re.DOTALL):
            if code == "ABI_ENCODEPACKED_DYNAMIC":
                args = match.group(1)
                parts = [part.strip() for part in args.split(",") if part.strip()]
                if len(parts) < 2:
                    continue
                dynamic = re.search(r"\b(string|bytes|address\[\]|uint\d*\[\]|bytes\d*\[\])\b", args)
                bare_variable = any(
                    re.fullmatch(r"[A-Za-z_]\w*", part)
                    and part not in {"address", "msg.sender", "this"}
                    for part in parts
                )
                if not dynamic and not bare_variable:
                    continue
                if not dynamic and _all_fixed_size(parts, clean):
                    continue
            _add(findings, code, severity, category, message, relative, _line_of(text, match.start()), recommendation, _snippet(text, match))

    for match in re.finditer(r"\.call\s*(\{[^}]*\})?\s*\(", clean):
        header = match.group(1) or ""
        if "gas" not in header.lower():
            _add(
                findings,
                "CALL_GAS_UNBOUNDED",
                "high",
                "evm",
                "Low-level .call without an explicit gas cap is exposed to the EIP-150 63/64 rule and griefing.",
                relative,
                _line_of(text, match.start()),
                "Set a bounded gas limit and check success; cap returndata separately.",
                _snippet(text, match),
            )
    if re.search(r"\breturndatacopy\s*\(", clean) and not re.search(r"\breturndatasize\s*\(", clean):
        match = re.search(r"\breturndatacopy\s*\(", clean)
        _add(
            findings,
            "RETURNDATA_UNBOUNDED",
            "high",
            "evm",
            "returndatacopy without a returndatasize bound enables returnbomb gas griefing.",
            relative,
            _line_of(text, match.start()) if match else 0,
            "Copy at most the expected return size or use a safe ERC-20 wrapper.",
        )
    memory_write = re.search(r"\bmstore\s*\(\s*(0x(?:40|60))\s*,\s*([^\n;]*)", clean)
    if memory_write and not (
        memory_write.group(1).lower() == "0x40"
        and re.match(r"\s*add\s*\(", memory_write.group(2))
    ):
        _add(
            findings,
            "YUL_MEMORY_OVERWRITE",
            "high",
            "assembly",
            "Assembly overwrites the Solidity free-memory pointer (0x40) or zero slot (0x60); this is the Yul spill-slot collision hazard.",
            relative,
            _line_of(text, memory_write.start()),
            "Use scratch memory 0x00-0x3f or preserve/restore 0x40 and 0x60.",
        )
    if re.search(r"\bdelete\s+\w*\[[^]]+\]", clean) and re.search(r"\bbytes\b", clean):
        match = re.search(r"\bdelete\s+\w*\[[^]]+\]", clean)
        _add(
            findings,
            "YUL_MEMORY_DELETE",
            "medium",
            "assembly",
            "Deleting a bytes memory element does not length-shift; assembly writes can leave stale bytes.",
            relative,
            _line_of(text, match.start()) if match else 0,
            "Use explicit length updates and copy/zero the intended range.",
        )
    if re.search(r"\bassembly\b", clean) and re.search(r"\b(?:uint8|uint16|uint32|bool|address)\s*\(", clean):
        match = re.search(r"\bassembly\b", clean)
        _add(
            findings,
            "ASSEMBLY_NARROW_TYPE",
            "medium",
            "assembly",
            "Assembly values written into uint8/bool/address variables may retain polluted high bits.",
            relative,
            _line_of(text, match.start()) if match else 0,
            "Mask/clean values with and(...) before assigning to narrow types.",
        )
    modifier = re.search(r"\bmodifier\s+\w+\s*(?:\([^)]*\))?\s*\{", clean)
    if modifier:
        start = modifier.end()
        depth = 1
        index = start
        while index < len(text) and depth:
            if text[index] == "{":
                depth += 1
            elif text[index] == "}":
                depth -= 1
            index += 1
        body = clean[start:index]
        if re.search(r"\breturn\b", body):
            match = re.search(r"\breturn\b", clean[start:index])
            _add(
                findings,
                "RETURN_IN_MODIFIER",
                "high",
                "solidity",
                "A return inside a modifier can skip the function body or the underscore placeholder.",
                relative,
                _line_of(text, start + (match.start() if match else 0)),
                "Avoid returning from modifiers; use require/revert or restructure the guard.",
            )
    if re.search(r"\bbalance\s*==|address\s*\(\s*this\s*\)\s*\.balance\s*==", text):
        # The balance equality is already reported above; keep this branch as a
        # named signal for scanners that only look for the comment.
        pass


def _scan_transient(text: str, relative: str, findings: list[dict[str, Any]]) -> None:
    clean = _without_comments(text)
    if not re.search(r"\btstore\s*\(", clean):
        return
    cleaned = re.search(r"\btstore\s*\([^,]+,\s*(?:0|false)\s*\)", clean)
    if not cleaned:
        match = re.search(r"\btstore\s*\(", clean)
        _add(
            findings,
            "TRANSIENT_NOT_CLEARED",
            "medium",
            "eip-1153",
            "TSTORE is written without an explicit zero/false cleanup; verify same-transaction multicall and reentrancy paths.",
            relative,
            _line_of(text, match.start()) if match else 0,
            "Clear every transient slot before returning, including revert/callback paths.",
        )


def _scan_l2(text: str, relative: str, findings: list[dict[str, Any]], is_l2: bool) -> None:
    if not is_l2:
        return
    clean = _without_comments(text)
    if "applyl1tol2alias" not in clean.lower() and re.search(r"\bonlyOwner|\bmsg\.sender\b", clean):
        match = re.search(r"\bonlyOwner|\bmsg\.sender\b", clean)
        _add(
            findings,
            "L2_ALIAS_MISSING",
            "medium",
            "l2",
            "L2 admin path does not account for the L1->L2 alias; an L1 contract cannot call it directly.",
            relative,
            _line_of(text, match.start()) if match else 0,
            "Use applyL1ToL2Alias for L1-originated admin calls or document the explicit exception.",
        )
    if "sequenceruptimefeed" not in text.lower() and re.search(r"latestRoundData|oracle", text, re.IGNORECASE):
        match = re.search(r"latestRoundData|oracle", text, re.IGNORECASE)
        _add(
            findings,
            "L2_SEQUENCER_UPTIME",
            "high",
            "l2",
            "L2 oracle path does not check sequencerUptimeFeed; stale/down sequencer prices can be consumed.",
            relative,
            _line_of(text, match.start()) if match else 0,
            "Read sequencerUptimeFeed and apply a grace period before using the oracle.",
        )
    if re.search(r"\bblock\.number\b", text) and re.search(r"deadline|expiry|maturity|lock", text, re.IGNORECASE):
        match = re.search(r"\bblock\.number\b", text)
        _add(
            findings,
            "L2_BLOCK_NUMBER_DEADLINE",
            "medium",
            "l2",
            "block.number-based deadlines are unsafe on 2-second L2s; use timestamps.",
            relative,
            _line_of(text, match.start()) if match else 0,
            "Use block.timestamp or a chain-aware block-rate conversion.",
        )


def _scan_account_abstraction(text: str, relative: str, findings: list[dict[str, Any]]) -> None:
    if "validateuserop" in text.lower() and "userophash" not in text.lower():
        match = re.search(r"validateUserOp", text, re.IGNORECASE)
        _add(
            findings,
            "AA_USEROP_HASH",
            "high",
            "erc4337",
            "validateUserOp does not bind userOpHash; replay/cross-chain confusion is possible.",
            relative,
            _line_of(text, match.start()) if match else 0,
            "Include userOpHash, chainId and entryPoint in the signed payload.",
        )
    if "validationdata" in text.lower() and not re.search(r"validationData\s*&|&\s*0x", text):
        match = re.search(r"validationData", text, re.IGNORECASE)
        _add(
            findings,
            "AA_VALIDATION_PACKING",
            "medium",
            "erc4337",
            "validationData is used without explicit bit-packing/masking for validUntil/validAfter/authorizer.",
            relative,
            _line_of(text, match.start()) if match else 0,
            "Mask validationData: address (160 bits), validUntil (48), validAfter (48).",
        )
    if "postop" in text.lower() and not re.search(r"postOp[^{;]*(gas|Gas)", text):
        match = re.search(r"postOp", text, re.IGNORECASE)
        _add(
            findings,
            "AA_POSTOP_GAS",
            "medium",
            "erc4337",
            "postOp has no explicit gas budget; an unbounded callback can OOG the bundler.",
            relative,
            _line_of(text, match.start()) if match else 0,
            "Cap postOp gas and test bundler griefing paths.",
        )


def scan_low_level_traps(
    src_dir: str | Path,
    foundry_toml: str | Path | None = None,
) -> dict[str, Any]:
    root = Path(src_dir)
    files = _iter_sources(root)
    foundry_path = Path(foundry_toml) if foundry_toml else _discover_foundry(root)
    foundry = _read_foundry(foundry_path)
    findings: list[dict[str, Any]] = []
    sources: list[tuple[Path, str]] = []
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        sources.append((path, text))
    l2 = any(
        re.search(
            r"\b(arbitrum|optimism|zksync|scroll|linea|blast|sequencer|applyl1tol2alias|crossdomain|l1tol2)\b",
            _without_comments(text),
            re.IGNORECASE,
        )
        for _, text in sources
    )
    for path, text in sources:
        relative = str(path if root.is_file() else path.relative_to(root)).replace("\\", "/")
        _scan_common(text, relative, findings)
        _scan_transient(text, relative, findings)
        _scan_l2(text, relative, findings, l2)
        _scan_account_abstraction(text, relative, findings)
        if path.suffix.lower() == ".vy":
            version = re.search(r"#\s*@version\s*([^\n]+)|pragma\s+version\s+([^\n;]+)", text)
            raw = (version.group(1) or version.group(2)) if version else ""
            if raw and re.search(r"0\.[0-3]\.", raw):
                _add(
                    findings,
                    "VYPER_OUTDATED",
                    "high",
                    "compiler",
                    f"Vyper version `{raw.strip()}` is below 0.4.0 and exposed to legacy compiler bugs.",
                    relative,
                    _line_of(text, version.start()) if version else 0,
                    "Upgrade to Vyper >= 0.4.0 and rebuild artifacts.",
                )

    transient_range = _is_transient_range(foundry, files)
    transient_used = any(
        re.search(r"\b(?:tstore|tload|transient)\b", path.read_text(encoding="utf-8", errors="replace"), re.IGNORECASE)
        for path in files
    )
    if transient_range and transient_used:
        _add(
            findings,
            "TSTORE_POISON",
            "critical",
            "compiler",
            "solc 0.8.28-0.8.33 + transient storage: delete transient_var can be lowered to SSTORE instead of TSTORE.",
            str(root),
            0,
            "Pin solc outside 0.8.28-0.8.33 or manually tstore(slot, 0); add a regression test.",
        )

    findings.sort(key=lambda item: (SEVERITY_ORDER.get(item["severity"], 9), item["file"], item["line"], item["code"]))
    counts = Counter(item["code"] for item in findings)
    return {
        "root": str(root),
        "files_scanned": len(files),
        "foundry": str(foundry_path or ""),
        "solc_versions": sorted(set(_solc_versions(foundry, files))),
        "findings": findings,
        "summary": {
            "total": len(findings),
            "critical": sum(1 for item in findings if item["severity"] == "critical"),
            "high": sum(1 for item in findings if item["severity"] == "high"),
            "medium": sum(1 for item in findings if item["severity"] == "medium"),
            "by_code": dict(sorted(counts.items())),
        },
    }


def _discover_foundry(root: Path) -> Path | None:
    start = root if root.is_dir() else root.parent
    for directory in (start, *start.parents):
        candidate = directory / "foundry.toml"
        if candidate.is_file():
            return candidate
    return None


def _pretty(report: dict[str, Any]) -> str:
    lines = [
        f"low-level scan: {report['files_scanned']} file(s), {report['summary']['total']} finding(s)",
        f"solc: {', '.join(report['solc_versions']) or 'unknown'}",
    ]
    for finding in report["findings"]:
        lines.append(
            f"  [{finding['severity'].upper()}] {finding['code']} {finding['file']}:{finding['line']} — {finding['message']}"
        )
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Centurion low-level EVM/compiler trap scanner")
    parser.add_argument("src_dir")
    parser.add_argument("--foundry-toml", default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    report = scan_low_level_traps(args.src_dir, args.foundry_toml)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(_pretty(report), end="")
    return 1 if report["summary"]["critical"] or report["summary"]["high"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
