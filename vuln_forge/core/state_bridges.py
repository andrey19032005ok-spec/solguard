"""Stage 25/26: cross-role ``STATE_BRIDGES.md`` generator.

The attack surface already records every state variable with its readers and
writers.  A cross-role bug usually hides where two contracts or two role flows
touch the same accounting point (for example ``Transmuter`` and
``AlchemistV3``, or ``CfdEngine`` and ``HousePool``).  This module turns the
surface into concrete ``Writer -> Reader`` pairs with ``file:line`` anchors.

Stage 26 adds a noise filter: same-name variables shared by homogenous clones
(``Pool``/``Pool``, ``HookReceiver``/``HookReceiver``, ``IRM``/``IRM``) are
counted but kept out of the main Top-25 list.  Cross-contract and cross-role
pairs with accounting/price state are ranked first.  The summary retains the
full counts, so suppressed noise is visible rather than silently discarded.
"""

from __future__ import annotations

import re
from typing import Any

TOP_BRIDGES = 25

BRIDGE_INDICATORS = (
    "nav",
    "totalassets",
    "freeassets",
    "totaldeposited",
    "principal",
    "debt",
    "collateral",
    "markprice",
    "pending",
    "unassigned",
    "reserve",
    "supply",
    "shares",
    "share",
    "assets",
    "balances",
    "liquidity",
    "margin",
    "equity",
    "claim",
    "accrued",
    "bucket",
    "watermark",
    "checkpoint",
)

# Variables whose cross-clone occurrence is usually real shared accounting or
# price state, not merely the same storage slot in two identical implementations.
HIGH_SIGNAL_VARIABLES = (
    "nav",
    "totalassets",
    "freeassets",
    "totaldeposited",
    "principal",
    "debt",
    "collateral",
    "markprice",
    "pending",
    "unassigned",
    "reserve",
    "supply",
    "shares",
    "liquidity",
    "watermark",
    "checkpoint",
)

# Contract-name families that are frequently deployed as sibling clones.  A
# same-name, non-accounting variable shared by two members of one family is the
# classic STATE_BRIDGES noise case (fee-share counters, hook bitmaps, config).
CLONE_FAMILIES = (
    "pool",
    "hook",
    "receiver",
    "irm",
    "adapter",
    "token",
    "vault",
    "evaluator",
    "engine",
)

CONFIG_EXACT = {
    "pool",
    "asset",
    "factory",
    "implementation",
    "version",
    "nonce",
    "domainseparator",
    "decimals",
    "owner",
    "admin",
}
CONFIG_TOKENS = (
    "lendingcore",
    "hookreceiver",
    "beforehookbitmap",
    "afterhookbitmap",
    "flashloansenabled",
    "operatorfeerecipient",
    "feeregistry",
    "caps",
    "whitelist",
)

SPECIAL_SEAMS = {
    ("Transmuter", "AlchemistV3"),
    ("CfdEngine", "HousePool"),
}

ROLE_TOKENS = (
    ("liquidator", ("liquidat", "auction", "seize")),
    ("borrower", ("borrow", "loan", "debt")),
    ("trader", ("trader", "trade", "position", "order", "perp")),
    ("transmuter", ("transmut",)),
    ("vault", ("vault", "erc4626", "tranche")),
    ("lp", ("lp", "liquidity", "pool", "provider")),
    ("keeper", ("keeper", "execute", "settle", "retry", "expire")),
    ("governance", ("owner", "admin", "governance", "guardian", "operator", "manager")),
)


def _report(surface: dict[str, Any] | None) -> dict[str, Any]:
    if not surface:
        return {}
    report = surface.get("report") if isinstance(surface.get("report"), dict) else surface
    return report if isinstance(report, dict) else {}


def _normalized(value: str) -> str:
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", str(value))
    return re.sub(r"[^a-z0-9]+", "", text.casefold())


def _indicator(name: str) -> bool:
    normalized = _normalized(name)
    return any(token in normalized for token in BRIDGE_INDICATORS)


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _role_for(ref: dict[str, Any], contract: str = "") -> str:
    modifiers = " ".join(_normalized(str(item)) for item in _as_list(ref.get("modifiers")))
    if ref.get("auth") or any(
        token in modifiers
        for token in ("onlyowner", "onlyrole", "onlyadmin", "onlygov", "onlyoperator", "onlymanager", "onlyguardian")
    ):
        return "governance/admin"
    blob = _normalized(
        " ".join(
            [
                str(ref.get("function") or ""),
                str(ref.get("contract") or contract),
                str(ref.get("signature") or ""),
            ]
        )
    )
    for role, tokens in ROLE_TOKENS:
        if any(token in blob for token in tokens):
            return role
    return f"contract:{contract or ref.get('contract') or 'unknown'}"


def _ref_line(ref: dict[str, Any]) -> int:
    try:
        return int(ref.get("line") or 0)
    except (TypeError, ValueError):
        return 0


def _family(name: str) -> str:
    normalized = _normalized(name)
    for family in CLONE_FAMILIES:
        if family in normalized:
            return family
    return ""


def _is_clone_noise(bridge: dict[str, Any]) -> tuple[bool, str]:
    """Suppress same-name state shared by homogenous clones when it is config."""
    if not bridge.get("cross_contract"):
        return False, ""
    writer_contract = str(bridge["writer"].get("contract") or "")
    reader_contract = str(bridge["reader"].get("contract") or "")
    writer_family = _family(writer_contract)
    reader_family = _family(reader_contract)
    if not writer_family or writer_family != reader_family:
        return False, ""
    variable = _normalized(str(bridge.get("variable") or ""))
    if variable in CONFIG_EXACT or any(token in variable for token in CONFIG_TOKENS):
        return (
            True,
            f"`{bridge.get('variable')}` is config/dependency state, not a "
            "cross-role accounting bridge",
        )
    if "fee" in variable:
        return (
            True,
            f"same {writer_family} clone family; `{bridge.get('variable')}` is "
            "fee/config state, not shared accounting",
        )
    if any(token in variable for token in HIGH_SIGNAL_VARIABLES):
        return False, ""
    return (
        True,
        f"same {writer_family} clone family; `{bridge.get('variable')}` is "
        "non-accounting/config state",
    )


def _bridge_score(bridge: dict[str, Any]) -> int:
    score = 0
    if bridge.get("cross_contract"):
        score += 40
    if bridge.get("cross_role"):
        score += 25
    variable = _normalized(str(bridge.get("variable") or ""))
    if any(token in variable for token in HIGH_SIGNAL_VARIABLES):
        score += 20
    writer = bridge.get("writer") or {}
    reader = bridge.get("reader") or {}
    if writer.get("auth") or str(reader.get("role") or "") == "governance/admin":
        score += 5
    if writer.get("contract") == reader.get("contract"):
        score -= 10
    if writer.get("function") == reader.get("function"):
        score -= 5
    pair = {str(writer.get("contract") or ""), str(reader.get("contract") or "")}
    if any(pair == set(item) for item in SPECIAL_SEAMS):
        score += 60
    return score


def _top_bridge_variables(variable_rows: list[dict[str, Any]], limit: int = TOP_BRIDGES) -> list[dict[str, Any]]:
    return variable_rows[: max(1, limit)]


def _select_top_bridges(
    bridges: list[dict[str, Any]],
    *,
    limit: int = TOP_BRIDGES,
) -> list[dict[str, Any]]:
    """Pick a diverse Top-25 instead of 25 rows for one noisy variable."""
    selected: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str, str]] = set()

    def key(item: dict[str, Any]) -> tuple[str, str, str, str, str]:
        writer = item.get("writer") or {}
        reader = item.get("reader") or {}
        return (
            str(item.get("variable") or ""),
            str(writer.get("contract") or ""),
            str(writer.get("function") or ""),
            str(reader.get("contract") or ""),
            str(reader.get("function") or ""),
        )

    for per_variable, per_contract_pair in ((3, 2), (6, 4), (None, None)):
        variable_counts: dict[str, int] = {}
        pair_counts: dict[tuple[str, str], int] = {}
        for item in bridges:
            item_key = key(item)
            if item_key in seen:
                continue
            variable = str(item.get("variable") or "")
            writer = item.get("writer") or {}
            reader = item.get("reader") or {}
            pair = (
                str(writer.get("contract") or ""),
                str(reader.get("contract") or ""),
            )
            if per_variable is not None and variable_counts.get(variable, 0) >= per_variable:
                continue
            if per_contract_pair is not None and pair_counts.get(pair, 0) >= per_contract_pair:
                continue
            selected.append(item)
            seen.add(item_key)
            variable_counts[variable] = variable_counts.get(variable, 0) + 1
            pair_counts[pair] = pair_counts.get(pair, 0) + 1
            if len(selected) >= limit:
                return selected[:limit]
    return selected[:limit]


def build_state_bridges(surface: dict[str, Any] | None) -> dict[str, Any]:
    """Collect cross-contract and cross-role accounting bridges from the surface."""
    report = _report(surface)
    variables: dict[str, dict[str, Any]] = {}
    role_streams: dict[str, list[dict[str, Any]]] = {}
    for contract in report.get("contracts", []) or []:
        if not isinstance(contract, dict):
            continue
        contract_name = str(contract.get("name") or "")
        file_name = str(contract.get("file") or "")
        for variable in contract.get("state_variables", []) or []:
            if not isinstance(variable, dict):
                continue
            name = str(variable.get("name") or "")
            if not name or not _indicator(name):
                continue
            key = _normalized(name)
            entry = variables.setdefault(
                key,
                {
                    "name": name,
                    "type": str(variable.get("type") or ""),
                    "contracts": set(),
                    "writers": [],
                    "readers": [],
                },
            )
            entry["contracts"].add(contract_name)
            for writer in variable.get("writers", []) or []:
                if not isinstance(writer, dict):
                    continue
                function = str(writer.get("function") or "")
                if not function:
                    continue
                role = _role_for(writer, contract_name)
                record = {
                    "contract": contract_name,
                    "function": function,
                    "signature": str(writer.get("signature") or ""),
                    "file": str(writer.get("file") or file_name),
                    "line": _ref_line(writer),
                    "role": role,
                    "auth": bool(writer.get("auth")),
                    "access": "write",
                }
                entry["writers"].append(record)
                role_streams.setdefault(role, []).append({**record, "variable": name})
            for reader in variable.get("readers", []) or []:
                if not isinstance(reader, dict):
                    continue
                function = str(reader.get("function") or "")
                if not function:
                    continue
                role = _role_for(reader, contract_name)
                record = {
                    "contract": contract_name,
                    "function": function,
                    "signature": str(reader.get("signature") or ""),
                    "file": str(reader.get("file") or file_name),
                    "line": _ref_line(reader),
                    "role": role,
                    "auth": False,
                    "access": "read",
                }
                entry["readers"].append(record)
                role_streams.setdefault(role, []).append({**record, "variable": name})

    bridges: list[dict[str, Any]] = []
    for key, entry in variables.items():
        writers = {
            (
                item["contract"],
                item["function"],
                item["file"],
                item["line"],
                item["role"],
            ): item
            for item in entry["writers"]
        }
        readers = {
            (
                item["contract"],
                item["function"],
                item["file"],
                item["line"],
                item["role"],
            ): item
            for item in entry["readers"]
        }
        contracts = sorted(entry["contracts"])
        roles = sorted(
            {item["role"] for item in [*entry["writers"], *entry["readers"]] if item.get("role")}
        )
        if len(contracts) < 2 and len(roles) < 2:
            continue
        for writer_key, writer in writers.items():
            for reader_key, reader in readers.items():
                same_flow = (
                    writer["contract"] == reader["contract"]
                    and writer["function"] == reader["function"]
                )
                if same_flow:
                    continue
                if writer["contract"] == reader["contract"] and writer["role"] == reader["role"]:
                    continue
                bridge = {
                    "variable": entry["name"],
                    "type": entry["type"],
                    "writer": writer,
                    "reader": reader,
                    "cross_contract": writer["contract"] != reader["contract"],
                    "cross_role": writer["role"] != reader["role"],
                    "contracts": contracts,
                    "roles": roles,
                }
                noise, reason = _is_clone_noise(bridge)
                bridge["trivial"] = noise
                bridge["noise_reason"] = reason
                bridge["score"] = _bridge_score(bridge)
                bridges.append(bridge)
    # Cross-contract and cross-role pairs with accounting/price state first;
    # same-name clone/config pairs are counted but kept out of the Top-25.
    bridges.sort(
        key=lambda item: (
            0 if not item["trivial"] else 1,
            -int(item.get("score", 0)),
            str(item["variable"]),
            str(item["writer"]["contract"]),
            str(item["writer"]["function"]),
            str(item["reader"]["contract"]),
            str(item["reader"]["function"]),
        )
    )
    seen: set[tuple[str, str, str, str]] = set()
    unique_bridges: list[dict[str, Any]] = []
    for bridge in bridges:
        key = (
            bridge["variable"],
            bridge["writer"]["contract"],
            bridge["writer"]["function"],
            bridge["reader"]["contract"] + "." + bridge["reader"]["function"],
        )
        if key in seen:
            continue
        seen.add(key)
        unique_bridges.append(bridge)

    relevant = [item for item in unique_bridges if not item["trivial"]]
    trivial = [item for item in unique_bridges if item["trivial"]]
    top_bridges = _select_top_bridges(relevant)
    suppressed_examples = [
        {
            "variable": item["variable"],
            "writer": f"{item['writer']['contract']}.{item['writer']['function']}",
            "reader": f"{item['reader']['contract']}.{item['reader']['function']}",
            "reason": item.get("noise_reason") or "clone/config noise",
        }
        for item in trivial[:8]
    ]

    variable_scores: dict[str, int] = {}
    for item in relevant:
        key = _normalized(str(item["variable"]))
        variable_scores[key] = max(
            variable_scores.get(key, 0), int(item.get("score", 0))
        )

    variable_rows = []
    all_variable_count = len(variables)
    for key, entry in sorted(
        variables.items(),
        key=lambda item: (
            -variable_scores.get(item[0], 0),
            -len(item[1]["contracts"]),
            -len(item[1]["writers"]),
            item[1]["name"],
        ),
    ):
        if key not in variable_scores:
            continue
        roles = sorted(
            {item["role"] for item in [*entry["writers"], *entry["readers"]] if item.get("role")}
        )
        if len(entry["contracts"]) < 2 and len(roles) < 2:
            continue
        variable_rows.append(
            {
                "name": entry["name"],
                "type": entry["type"],
                "contracts": sorted(entry["contracts"]),
                "roles": roles,
                "score": variable_scores.get(key, 0),
                "writers": [
                    f"{item['contract']}.{item['function']}"
                    for item in entry["writers"]
                ],
                "readers": [
                    f"{item['contract']}.{item['function']}"
                    for item in entry["readers"]
                ],
            }
        )

    special = []
    contract_names = {
        str(contract.get("name") or "")
        for contract in report.get("contracts", []) or []
        if isinstance(contract, dict)
    }
    for pair in SPECIAL_SEAMS:
        if set(pair) <= contract_names:
            special.append({"pair": pair, "detected": True})

    all_variable_rows = variable_rows
    top_variables = _top_bridge_variables(all_variable_rows)
    cross_contract_count = sum(1 for item in unique_bridges if item["cross_contract"])
    cross_role_count = sum(1 for item in unique_bridges if item["cross_role"])
    return {
        "variables": top_variables,
        "variable_count": len(all_variable_rows),
        "suppressed_variable_count": max(0, all_variable_count - len(all_variable_rows)),
        "bridges": top_bridges,
        "bridge_count": len(unique_bridges),
        "top_bridge_count": len(top_bridges),
        "relevant_bridge_count": len(relevant),
        "trivial_bridge_count": len(trivial),
        "filtered_bridge_count": len(trivial),
        "cross_contract_count": cross_contract_count,
        "cross_role_count": cross_role_count,
        "suppressed_examples": suppressed_examples,
        "role_streams": {
            role: {
                "functions": len({item["function"] for item in items}),
                "variables": sorted({item["variable"] for item in items}),
            }
            for role, items in sorted(role_streams.items())
        },
        "special_seams": special,
    }


def render_state_bridges(payload: dict[str, Any], *, project: str = "") -> str:
    """Render ``STATE_BRIDGES.md`` with a noise-filtered Top-25 bridge list."""
    lines = [
        "# STATE_BRIDGES — cross-role accounting seams (Stage 26)",
        "",
        "Shared accounting, price and external-state points read or written by two or "
        "more contracts or role flows. Each row is a review seam, not a confirmed bug.",
        "",
        f"- project: `{project or 'unknown'}`",
        f"- bridge variables: {payload.get('variable_count', len(payload.get('variables') or []))} "
        f"(Top-{TOP_BRIDGES} table: {len(payload.get('variables') or [])}; "
        f"suppressed clone/config: {payload.get('suppressed_variable_count', 0)})",
        f"- writer → reader pairs: {payload.get('bridge_count', 0)} "
        f"(cross-contract: {payload.get('cross_contract_count', 0)}; "
        f"cross-role: {payload.get('cross_role_count', 0)})",
        f"- Top-{TOP_BRIDGES} shown: {payload.get('top_bridge_count', len(payload.get('bridges') or []))}; "
        f"suppressed clone/config noise: {payload.get('trivial_bridge_count', 0)}",
        "",
    ]
    if payload.get("special_seams"):
        lines.extend(["## Named seams detected", ""])
        for item in payload["special_seams"]:
            lines.append(
                f"- **{' ↔ '.join(item['pair'])}** — inspect this pair before closing either role."
            )
        lines.append("")
    lines.extend(
        [
            "## Bridge variables",
            "",
            "The table is capped to the most relevant accounting/price variables. "
            "The counts above still include every pair found.",
            "",
            "| variable | contracts | roles | writers | readers |",
            "|---|---|---|---|---|",
        ]
    )
    for row in payload.get("variables") or []:
        lines.append(
            "| `{name}` | {contracts} | {roles} | {writers} | {readers} |".format(
                name=row["name"],
                contracts=", ".join(f"`{item}`" for item in row["contracts"]),
                roles=", ".join(row["roles"]) or "-",
                writers=", ".join(f"`{item}`" for item in row["writers"][:8]) or "-",
                readers=", ".join(f"`{item}`" for item in row["readers"][:8]) or "-",
            )
        )
    if not payload.get("variables"):
        lines.append("| — | — | — | — | — |")
    lines.extend(["", f"## Top-{TOP_BRIDGES} Writer → Reader pairs", ""])
    for bridge in (payload.get("bridges") or [])[:TOP_BRIDGES]:
        writer = bridge["writer"]
        reader = bridge["reader"]
        flags = []
        if bridge["cross_contract"]:
            flags.append("cross-contract")
        if bridge["cross_role"]:
            flags.append("cross-role")
        if bridge.get("score"):
            flags.append(f"score {bridge['score']}")
        lines.append(
            "- `{variable}`: **{wc}.{wf}** (`{wfile}:{wline}`, {wrole}) → "
            "**{rc}.{rf}** (`{rfile}:{rline}`, {rrole}) [{flags}]".format(
                variable=bridge["variable"],
                wc=writer["contract"],
                wf=writer["function"],
                wfile=writer["file"] or "?",
                wline=writer["line"],
                wrole=writer["role"],
                rc=reader["contract"],
                rf=reader["function"],
                rfile=reader["file"] or "?",
                rline=reader["line"],
                rrole=reader["role"],
                flags=", ".join(flags) or "shared-flow",
            )
        )
    if not payload.get("bridges"):
        lines.append(
            "No cross-contract or cross-role writer/reader pair passed the indicator filter."
        )
    lines.extend(
        [
            "",
            "## Noise filter (Stage 26)",
            "",
            "The full count is retained below; only the main list is capped. Same-name "
            "state shared by homogenous clones is suppressed when it is config/admin "
            "state rather than accounting or price state.",
            "",
            f"- unique writer → reader pairs: {payload.get('bridge_count', 0)}",
            f"- cross-contract pairs: {payload.get('cross_contract_count', 0)}",
            f"- cross-role pairs: {payload.get('cross_role_count', 0)}",
            f"- relevant pairs before Top-{TOP_BRIDGES}: {payload.get('relevant_bridge_count', 0)}",
            f"- suppressed clone/config pairs: {payload.get('trivial_bridge_count', 0)}",
            f"- shown in main list: {payload.get('top_bridge_count', len(payload.get('bridges') or []))}",
            "",
        ]
    )
    examples = payload.get("suppressed_examples") or []
    if examples:
        lines.extend(["### Suppressed examples (not lost, just ranked out)", ""])
        for item in examples:
            lines.append(
                f"- `{item['variable']}`: `{item['writer']}` → `{item['reader']}` "
                f"— {item['reason']}"
            )
        lines.append("")
    lines.extend(["", "## Role streams", ""])
    for role, item in (payload.get("role_streams") or {}).items():
        lines.append(
            f"- **{role}** — {item['functions']} function(s); variables: "
            f"{', '.join(f'`{name}`' for name in item['variables'][:20]) or '-'}"
        )
    lines.extend(
        [
            "",
            "## Mandatory checks",
            "",
            "1. For every pair above, replay the writer and the reader in one Foundry test: "
            "the reader must see a coherent post-write value, not a stale or clamped one.",
            "2. Compare the role that pays (LP/vault/transmuter) with the role that moves the "
            "value (trader/borrower/liquidator); a one-sided update is a cross-role leak.",
            "3. Check price/oracle bridges for watermarks, publish timestamps and checkpoints "
            "on every rotation or vault replacement.",
            "4. A shared variable with only one writer and many readers is a single point of "
            "failure; a shared variable with many writers and no single reconcile step is a "
            "chain candidate.",
            "5. Cite the exact `file:line` pair in the PoC/report; do not report a bridge "
            "without a measurable impact.",
            "",
        ]
    )
    return "\n".join(lines).rstrip() + "\n"
