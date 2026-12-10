"""Stage 25: cross-role ``STATE_BRIDGES.md`` generator.

The attack surface already records every state variable with its readers and
writers.  A cross-role bug usually hides where two contracts or two role flows
touch the same accounting point (for example ``Transmuter`` and
``AlchemistV3``, or ``CfdEngine`` and ``HousePool``).  This module turns the
surface into concrete ``Writer -> Reader`` pairs with ``file:line`` anchors.
"""

from __future__ import annotations

import re
from typing import Any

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
                bridges.append(
                    {
                        "variable": entry["name"],
                        "type": entry["type"],
                        "writer": writer,
                        "reader": reader,
                        "cross_contract": writer["contract"] != reader["contract"],
                        "cross_role": writer["role"] != reader["role"],
                        "contracts": contracts,
                        "roles": roles,
                    }
                )
    # Keep the report bounded and stable: cross-contract first, then line order.
    bridges.sort(
        key=lambda item: (
            0 if item["cross_contract"] else 1,
            0 if item["cross_role"] else 1,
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

    variable_rows = []
    for key, entry in sorted(
        variables.items(),
        key=lambda item: (
            -len(item[1]["contracts"]),
            -len(item[1]["writers"]),
            item[1]["name"],
        ),
    ):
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
    for pair in (
        ("Transmuter", "AlchemistV3"),
        ("CfdEngine", "HousePool"),
    ):
        if set(pair) <= contract_names:
            special.append({"pair": pair, "detected": True})

    return {
        "variables": variable_rows,
        "bridges": unique_bridges[:400],
        "role_streams": {
            role: {
                "functions": len({item["function"] for item in items}),
                "variables": sorted({item["variable"] for item in items}),
            }
            for role, items in sorted(role_streams.items())
        },
        "special_seams": special,
        "bridge_count": len(unique_bridges),
    }


def render_state_bridges(payload: dict[str, Any], *, project: str = "") -> str:
    """Render ``STATE_BRIDGES.md`` with concrete cross-role writer/reader pairs."""
    lines = [
        "# STATE_BRIDGES — cross-role accounting seams (Stage 25)",
        "",
        "Shared accounting, price and external-state points read or written by two or "
        "more contracts or role flows. Each row is a review seam, not a confirmed bug.",
        "",
        f"- project: `{project or 'unknown'}`",
        f"- bridge variables: {len(payload.get('variables') or [])}",
        f"- writer -> reader pairs: {payload.get('bridge_count', 0)}",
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
    lines.extend(["", "## Writer → Reader pairs", ""])
    for bridge in (payload.get("bridges") or [])[:120]:
        writer = bridge["writer"]
        reader = bridge["reader"]
        flags = []
        if bridge["cross_contract"]:
            flags.append("cross-contract")
        if bridge["cross_role"]:
            flags.append("cross-role")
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
