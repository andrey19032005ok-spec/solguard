"""Stage 25: financial-gravity ranking and module sharding.

The handoff used to rank accounting state clusters only.  Large repositories
(15k-25k in-scope lines) still overload one agent context, so this module adds
two deterministic aids:

* every in-scope entry point receives a financial-gravity score (money motion,
  share/debt mutation, settlement, oracle updates) and the view/getter/admin
  tail is pushed to the footer of ``SLICES.md``;
* when the in-scope scope exceeds 7,000 lines (or sharding is forced), a
  ``MODULE_SHARDS.md`` plan splits contracts into 2-4 coherent audit modules by
  shared accounting state and call affinity.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Iterable

SHARD_LINE_THRESHOLD = 7_000

# ---------------------------------------------------------------------------
# Financial gravity
# ---------------------------------------------------------------------------

MONEY_TOKENS = (
    "transfer",
    "transferfrom",
    "safetransfer",
    "send",
    "payout",
    "pay",
    "remit",
    "sweep",
)
SHARE_DEBT_TOKENS = (
    "mint",
    "burn",
    "redeem",
    "withdraw",
    "deposit",
    "borrow",
    "repay",
    "repaydebt",
    "collateralize",
    "deleverage",
)
SETTLEMENT_TOKENS = (
    "liquidate",
    "reconcile",
    "settle",
    "settlement",
    "claim",
    "sync",
    "accrue",
    "waterfall",
    "distribute",
)
ORACLE_TOKENS = (
    "oracle",
    "price",
    "markprice",
    "mark",
    "feed",
    "nav",
    "quote",
    "updateprice",
    "setprice",
    "refreshprice",
)
GETTER_PREFIXES = (
    "get",
    "is",
    "has",
    "can",
    "preview",
    "convert",
    "quote",
    "total",
    "balanceof",
    "allowance",
    "decimals",
    "name",
    "symbol",
)
LOW_VALUE_TOKENS = (
    "view",
    "pure",
    "getter",
    "preview",
    "convertto",
    "totalsupply",
    "totalassets",
    "balanceof",
    "allowance",
    "decimals",
)
ADMIN_TOKENS = (
    "onlyowner",
    "onlyrole",
    "onlyadmin",
    "onlygov",
    "onlygovernance",
    "onlyoperator",
    "onlyguardian",
    "onlymanager",
    "requiresauth",
    "auth",
)
ADMIN_FUNCTION_TOKENS = (
    "set",
    "updateconfig",
    "updatefee",
    "setfee",
    "emergency",
    "pause",
    "unpause",
    "grantrole",
    "revoke",
)

ACCOUNTING_NAME_TOKENS = (
    "asset",
    "balance",
    "collateral",
    "debt",
    "deposit",
    "fee",
    "free",
    "liquid",
    "loan",
    "margin",
    "pool",
    "principal",
    "reserve",
    "share",
    "supply",
    "total",
    "yield",
)


def _report(surface: dict[str, Any] | None) -> dict[str, Any]:
    if not surface:
        return {}
    report = surface.get("report") if isinstance(surface.get("report"), dict) else surface
    return report if isinstance(report, dict) else {}


def _normalized(value: str) -> str:
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", str(value))
    return re.sub(r"[^a-z0-9]+", "", text.casefold())


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _strings(value: Any) -> tuple[str, ...]:
    return tuple(str(item) for item in _as_list(value) if str(item).strip())


def _has_token(normalized: str, tokens: Iterable[str]) -> bool:
    return any(token in normalized for token in tokens)


def _entry_gravity(entry: dict[str, Any], contract: dict[str, Any]) -> dict[str, Any]:
    """Score one entry point; positive means more financial gravity."""
    function = str(entry.get("function") or "")
    normalized = _normalized(function)
    mutability = str(entry.get("mutability") or "").lower()
    modifiers = [_normalized(str(item)) for item in _as_list(entry.get("modifiers"))]
    reasons = {_normalized(str(item)) for item in _as_list(entry.get("reasons"))}
    writes = _strings(entry.get("writes"))
    reads = _strings(entry.get("reads"))
    external = [item for item in _as_list(entry.get("external_calls")) if isinstance(item, dict)]

    score = 0
    tags: list[str] = []

    if _has_token(normalized, MONEY_TOKENS):
        score += 100
        tags.append("moves_funds")
    if any(bool(item.get("transfers_eth")) for item in external) or bool(entry.get("payable")):
        score += 35
        tags.append("value_transfer_surface")
    if _has_token(normalized, SHARE_DEBT_TOKENS):
        score += 85
        tags.append("share_or_debt_mutation")
    if _has_token(normalized, SETTLEMENT_TOKENS):
        score += 75
        tags.append("settlement_node")
    if _has_token(normalized, ORACLE_TOKENS):
        score += 65
        tags.append("price_or_oracle_update")
    if any(
        keyword in _normalized(str(variable.get("name") or ""))
        for variable in contract.get("state_variables", []) or []
        if isinstance(variable, dict)
        for keyword in ACCOUNTING_NAME_TOKENS
        if keyword in _normalized(str(variable.get("name") or ""))
        and str(variable.get("name") or "") in writes
    ):
        score += min(30, 10 * len(writes))
        tags.append("writes_accounting_state")
    if "tainted_sink" in reasons:
        score += 15
        tags.append("tainted_sink")
    if external:
        score += min(20, 5 * len(external))
        tags.append("external_calls")

    is_admin = any(any(token in modifier for token in ADMIN_TOKENS) for modifier in modifiers)
    if not is_admin and bool(entry.get("auth")):
        is_admin = True
    if not is_admin and any(token in normalized for token in ADMIN_FUNCTION_TOKENS):
        is_admin = True
    if is_admin:
        score -= 30
        tags.append("admin_or_privileged_setter")

    is_getter = normalized.startswith(GETTER_PREFIXES) or any(
        token in normalized for token in LOW_VALUE_TOKENS
    )
    if mutability in {"view", "pure"}:
        # A view/pure lens can never move funds; keep it in the footer even if
        # its name contains "redeem"/"withdraw" (preview*) or "price".
        score = min(score - 60, -5)
        tags.append(f"{mutability}_lens")
    elif is_getter:
        score -= 35
        tags.append("getter_or_quote")
    if normalized in {"constructor", "initialize", "init"}:
        score -= 60
        tags.append("initializer")
    if not writes and not external and mutability not in {"view", "pure"}:
        score -= 10
        tags.append("no_accounting_write")

    if score >= 80:
        category = "critical_money_flow"
    elif score >= 45:
        category = "high_accounting"
    elif score >= 15:
        category = "medium_boundary"
    else:
        category = "low_gravity"

    return {
        "contract": str(contract.get("name") or ""),
        "function": function,
        "signature": str(entry.get("signature") or ""),
        "file": str(entry.get("file") or contract.get("file") or ""),
        "line": int(entry.get("line") or 0),
        "mutability": mutability,
        "score": score,
        "category": category,
        "tags": tags,
        "auth": is_admin,
        "writes": list(writes),
        "reads": list(reads),
        "external_calls": len(external),
    }


def score_entry_points(surface: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Return every in-scope entry point ranked by financial gravity."""
    report = _report(surface)
    ranked: list[dict[str, Any]] = []
    for contract in report.get("contracts", []) or []:
        if not isinstance(contract, dict):
            continue
        for entry in contract.get("entry_points", []) or []:
            if not isinstance(entry, dict) or not str(entry.get("function") or ""):
                continue
            ranked.append(_entry_gravity(entry, contract))
    ranked.sort(
        key=lambda item: (
            -int(item["score"]),
            str(item["contract"]),
            str(item["function"]),
        )
    )
    for index, item in enumerate(ranked, start=1):
        item["rank"] = index
    return ranked


def render_gravity_section(
    ranked: list[dict[str, Any]], *, top: int = 15, tail: int = 15
) -> list[str]:
    """Render the SLICES.md financial-gravity table and low-value footer."""
    if not ranked:
        return []
    lines = [
        "## Financial gravity ranking (Stage 25)",
        "",
        "In-scope entry points are ranked by money motion, share/debt mutation, "
        "settlement/oracle updates and accounting-state writes. Start with the top "
        "rows; view/pure lenses, simple getters and admin setters are deliberately "
        "pushed to the footer so they do not consume audit slices.",
        "",
        "| rank | entry point | score | class | gravity signals |",
        "|---|---|---|---|---|",
    ]
    for item in ranked[: max(0, top)]:
        lines.append(
            "| {rank} | `{contract}.{function}` | {score} | `{category}` | {tags} |".format(
                rank=item["rank"],
                contract=item["contract"],
                function=item["function"],
                score=item["score"],
                category=item["category"],
                tags=", ".join(item["tags"]) or "-",
            )
        )
    lines.append("")
    low = [item for item in ranked if item["category"] == "low_gravity"]
    if low:
        lines.extend(
            [
                "## Low-gravity tail (do not spend slices first)",
                "",
                "These functions are in scope but are lenses, getters or admin setters; "
                "read them only after the money/settlement paths above.",
                "",
            ]
        )
        for item in low[: max(0, tail)]:
            lines.append(
                f"- `{item['contract']}.{item['function']}` "
                f"(score {item['score']}; {', '.join(item['tags'])})"
            )
        if len(low) > tail:
            lines.append(f"- ... and {len(low) - tail} more low-gravity entries")
        lines.append("")
    return lines


# ---------------------------------------------------------------------------
# Auto-sharding
# ---------------------------------------------------------------------------


def _file_lines(path: Path) -> int:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            return sum(1 for _ in handle)
    except OSError:
        return 0


def count_scope_lines(surface: dict[str, Any] | None, project_root: str | Path) -> dict[str, Any]:
    """Count unique in-scope source lines and remember per-file sizes."""
    report = _report(surface)
    root = Path(project_root)
    files: dict[str, int] = {}
    contracts: list[dict[str, Any]] = []
    file_contracts: dict[str, int] = {}
    for contract in report.get("contracts", []) or []:
        if not isinstance(contract, dict):
            continue
        file_name = str(contract.get("file") or "")
        if file_name:
            file_contracts[file_name] = file_contracts.get(file_name, 0) + 1
    for contract in report.get("contracts", []) or []:
        if not isinstance(contract, dict):
            continue
        file_name = str(contract.get("file") or "")
        path = Path(file_name)
        if not path.is_absolute():
            path = root / path
        if file_name not in files:
            files[file_name] = _file_lines(path) if file_name else 0
        full_lines = files.get(file_name, 0)
        if full_lines <= 0:
            fallback = max(
                [
                    int(entry.get("line") or 0)
                    for entry in contract.get("entry_points", []) or []
                    if isinstance(entry, dict)
                ]
                or [0]
            )
            full_lines = fallback
        share = file_contracts.get(file_name, 1) or 1
        contracts.append(
            {
                "name": str(contract.get("name") or ""),
                "file": file_name,
                "lines": max(1, full_lines // share) if full_lines else 1,
                "gravity": 0,
                "variables": [
                    _normalized(str(variable.get("name") or ""))
                    for variable in contract.get("state_variables", []) or []
                    if isinstance(variable, dict) and str(variable.get("name") or "")
                ],
                "external_targets": [
                    _normalized(str(call.get("target") or ""))
                    for entry in contract.get("entry_points", []) or []
                    if isinstance(entry, dict)
                    for call in entry.get("external_calls", []) or []
                    if isinstance(call, dict) and call.get("target")
                ],
            }
        )
    total = sum(files.values())
    if total <= 0:
        total = sum(item["lines"] for item in contracts)
    return {
        "total_lines": total,
        "files": files,
        "contracts": contracts,
    }


def _affinity(left: dict[str, Any], right: dict[str, Any]) -> int:
    shared_vars = set(left["variables"]) & set(right["variables"])
    weight = 3 * len(shared_vars)
    left_name = _normalized(left["name"])
    right_name = _normalized(right["name"])
    if left_name and left_name in right["external_targets"]:
        weight += 4
    if right_name and right_name in left["external_targets"]:
        weight += 4
    return weight


def _target_modules(total_lines: int) -> int:
    if total_lines > 21_000:
        return 4
    if total_lines > 14_000:
        return 3
    return 2


def build_module_shards(
    surface: dict[str, Any] | None,
    project_root: str | Path,
    *,
    ranked: list[dict[str, Any]] | None = None,
    min_lines: int = SHARD_LINE_THRESHOLD,
    force: bool = False,
) -> dict[str, Any] | None:
    """Return a 2-4 module audit plan, or ``None`` when sharding is not needed."""
    report = _report(surface)
    contracts = [item for item in report.get("contracts", []) if isinstance(item, dict)]
    if len(contracts) < 2:
        return None
    ranked = ranked if ranked is not None else score_entry_points(report)
    by_contract: dict[str, int] = {}
    for item in ranked:
        by_contract[str(item["contract"])] = by_contract.get(str(item["contract"]), 0) + max(
            0, int(item["score"])
        )
    scope = count_scope_lines(report, project_root)
    total_lines = int(scope["total_lines"])
    if not force and total_lines <= min_lines:
        return None
    nodes = scope["contracts"]
    if len(nodes) < 2:
        return None
    for node in nodes:
        node["gravity"] = by_contract.get(node["name"], 0)
    nodes.sort(
        key=lambda item: (-int(item["gravity"]), -int(item["lines"]), str(item["name"]))
    )
    target_count = min(max(2, _target_modules(total_lines)), len(nodes))
    target_per = max(1, total_lines // target_count)

    modules: list[list[dict[str, Any]]] = [[] for _ in range(target_count)]
    # Seed the first modules with the largest money-flow contracts so each
    # module owns a coherent core instead of an alphabetical fragment.
    for index in range(target_count):
        modules[index].append(nodes[index])
    for node in nodes[target_count:]:
        best_index = 0
        best_key: tuple[int, int] | None = None
        for index, module in enumerate(modules):
            load = sum(item["lines"] for item in module)
            affinity = sum(_affinity(node, member) for member in module)
            overflow = load + node["lines"] - target_per
            penalty = max(0, overflow) * 2
            key = (affinity - penalty, -load)
            if best_key is None or key > best_key:
                best_key = key
                best_index = index
        modules[best_index].append(node)

    # Rebalance empty modules (possible when contract count is tiny).
    while any(not module for module in modules) and len(nodes) >= target_count:
        empty = next(index for index, module in enumerate(modules) if not module)
        donor = max(
            (index for index, module in enumerate(modules) if len(module) > 1),
            key=lambda index: len(modules[index]),
            default=None,
        )
        if donor is None:
            break
        modules[empty].append(modules[donor].pop())

    module_payload: list[dict[str, Any]] = []
    for index, module in enumerate(modules, start=1):
        if not module:
            continue
        names = sorted(item["name"] for item in module)
        files = sorted({item["file"] for item in module if item["file"]})
        module_payload.append(
            {
                "id": f"M{index}",
                "contracts": names,
                "files": files,
                "lines": sum(item["lines"] for item in module),
                "gravity": sum(int(item["gravity"]) for item in module),
                "shared_vars": sorted(
                    {
                        variable
                        for item in module
                        for variable in item["variables"]
                        if any(variable in other["variables"] for other in module if other is not item)
                    }
                ),
            }
        )
    module_payload.sort(key=lambda item: (-int(item["gravity"]), str(item["id"])))
    for index, item in enumerate(module_payload, start=1):
        item["audit_order"] = index
        item["id"] = f"M{index}"

    module_by_contract = {
        contract: item["id"] for item in module_payload for contract in item["contracts"]
    }
    cross_module: dict[str, list[str]] = {}
    for contract in contracts:
        name = str(contract.get("name") or "")
        for variable in contract.get("state_variables", []) or []:
            if not isinstance(variable, dict):
                continue
            var_name = str(variable.get("name") or "")
            normalized = _normalized(var_name)
            owners = {
                module_by_contract.get(str(other.get("name") or ""))
                for other in contracts
                if isinstance(other, dict)
                and any(
                    _normalized(str(item.get("name") or "")) == normalized
                    for item in other.get("state_variables", []) or []
                    if isinstance(item, dict)
                )
            }
            if len({owner for owner in owners if owner}) >= 2:
                cross_module.setdefault(var_name, []).append(name)
    for key, value in cross_module.items():
        cross_module[key] = sorted(set(value))

    return {
        "threshold": min_lines,
        "total_lines": total_lines,
        "forced": bool(force),
        "module_count": len(module_payload),
        "modules": module_payload,
        "cross_module_vars": cross_module,
        "status": "sharded",
    }


def render_module_shards(plan: dict[str, Any], *, project: str = "") -> str:
    """Render the deterministic ``MODULE_SHARDS.md`` audit plan."""
    reason = (
        "explicit shard flag/env"
        if plan.get("forced")
        else f"in-scope source {plan['total_lines']} lines > {plan['threshold']}"
    )
    lines = [
        "# MODULE_SHARDS — staged audit plan (Stage 25)",
        "",
        "Large in-scope repositories are split into 2-4 coherent modules so the agent "
        "can read one module per context batch without losing cross-module state.",
        "",
        f"- project: `{project or 'unknown'}`",
        f"- in-scope lines: {plan['total_lines']}",
        f"- sharding trigger: {reason}",
        f"- modules: {plan['module_count']}",
        "- order: money-motion and settlement cores first, then accounting/reconciliation, "
        "then periphery and admin surfaces.",
        "",
        "## Recommended audit order",
        "",
        "| order | module | contracts | lines | gravity |",
        "|---|---|---|---|---|",
    ]
    for module in plan["modules"]:
        lines.append(
            "| {order} | `{id}` | {contracts} | {lines} | {gravity} |".format(
                order=module["audit_order"],
                id=module["id"],
                contracts=", ".join(f"`{name}`" for name in module["contracts"]),
                lines=module["lines"],
                gravity=module["gravity"],
            )
        )
    lines.append("")
    for module in plan["modules"]:
        lines.extend(
            [
                f"## {module['audit_order']}. {module['id']} — {', '.join(module['contracts'])}",
                "",
                f"- **Lines:** {module['lines']}",
                f"- **Files:** {', '.join(f'`{name}`' for name in module['files']) or '-'}",
                f"- **Shared state inside module:** "
                f"{', '.join(f'`{name}`' for name in module['shared_vars'][:20]) or '-'}",
                "",
                "**Audit focus:** read the money-motion/settlement entry points first, then "
                "reconcile the shared state above with every writer in the module.",
                "",
            ]
        )
    if plan.get("cross_module_vars"):
        lines.extend(
            [
                "## Cross-module state to re-check between modules",
                "",
                "These variables appear in two or more modules. Before closing a module, "
                "check the writer/reader pair in the next module; do not assume the local "
                "invariant holds globally.",
                "",
            ]
        )
        for variable, contracts in sorted(plan["cross_module_vars"].items())[:60]:
            lines.append(
                f"- `{variable}` — {', '.join(f'`{name}`' for name in contracts)}"
            )
        lines.append("")
    lines.extend(
        [
            "## Agent protocol",
            "",
            "1. Audit one module per context batch; never load the whole repository.",
            "2. Start from the `critical_money_flow` / `settlement_node` rows in `SLICES.md`.",
            "3. Before closing a module, verify every cross-module variable above in both "
            "writer and reader contracts.",
            "4. A finding that spans modules still needs one green `verify-poc`; module "
            "boundaries are context management, not evidence.",
            "",
        ]
    )
    return "\n".join(lines).rstrip() + "\n"
