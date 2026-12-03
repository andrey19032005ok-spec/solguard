#!/usr/bin/env python3
"""Render the Centurion 2016-2026 knowledge base cards.

The seed lives in ``scripts/kb_seed_2026.py`` so the taxonomy can be reviewed
and extended without hand-editing 100+ Markdown files. Running this script is
deterministic: it rewrites ``vuln_db/raw/kb_2026/*.md``, ``cards.jsonl`` and
``manifest.json``.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "vuln_db" / "raw" / "kb_2026"


def load_seed(path: Path) -> Any:
    spec = importlib.util.spec_from_file_location("kb_seed_2026", path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load seed module: {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def slugify(value: str) -> str:
    value = value.lower()
    value = re.sub(r"[^a-z0-9]+", "-", value)
    return value.strip("-")[:72] or "card"


def yaml_quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ") + '"'


def render_card(card: dict[str, Any], identifier: str, mapping: tuple[str, str, str]) -> str:
    immunefi, c4, sherlock = mapping
    tags = ", ".join(yaml_quote(tag) for tag in card["tags"])
    return f"""---
id: {yaml_quote(identifier)}
title: {yaml_quote(card["title"])}
category: {yaml_quote(card["category"])}
vertical: {yaml_quote(card["vertical"])}
severity: {yaml_quote(card["severity"])}
tags: [{tags}]
immunefi: {yaml_quote(immunefi)}
c4: {yaml_quote(c4)}
sherlock: {yaml_quote(sherlock)}
---

# {card["title"]}

## Суть

{card["summary"]}

## Корневая причина

{card["root_cause"]}

## Антипаттерн

{card["antipattern"]}

## Метод детекции

{card["detection"]}

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** {immunefi}
- **Code4rena:** {c4}
- **Sherlock:** {sherlock}
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate Centurion KB cards")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--seed", type=Path, default=ROOT / "scripts" / "kb_seed_2026.py")
    parser.add_argument("--check", action="store_true", help="validate without writing")
    args = parser.parse_args()

    seed = load_seed(args.seed)
    mapping_table = seed.MAP
    cards = seed.CARDS
    out: Path = args.out
    if not args.check:
        out.mkdir(parents=True, exist_ok=True)
        for stale in out.glob("kb2026-*.md"):
            stale.unlink()

    records: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    seen: set[str] = set()
    for index, card in enumerate(cards, start=1):
        if card["key"] in seen:
            raise SystemExit(f"duplicate seed key: {card['key']}")
        seen.add(card["key"])
        if card["mapping"] not in mapping_table:
            raise SystemExit(f"unknown mapping key {card['mapping']} for {card['key']}")
        mapping = mapping_table[card["mapping"]]
        identifier = f"KB26-{index:04d}"
        for field in ("summary", "root_cause", "antipattern", "detection"):
            if not str(card.get(field, "")).strip():
                raise SystemExit(f"{identifier} ({card['key']}) is missing {field}")
        record = {
            "id": identifier,
            "key": card["key"],
            "title": card["title"],
            "category": card["category"],
            "vertical": card["vertical"],
            "severity": card["severity"],
            "tags": card["tags"],
            "summary": card["summary"],
            "root_cause": card["root_cause"],
            "antipattern": card["antipattern"],
            "detection": card["detection"],
            "immunefi": mapping[0],
            "c4": mapping[1],
            "sherlock": mapping[2],
            "file": f"kb2026-{index:04d}-{slugify(card['key'])}.md",
        }
        records.append(record)
        counts[card["category"]] += 1
        if not args.check:
            (out / record["file"]).write_text(
                render_card(card, identifier, mapping), encoding="utf-8"
            )

    if args.check:
        print(f"ok: {len(records)} cards, {len(counts)} categories")
        return 0

    (out / "cards.jsonl").write_text(
        "".join(json.dumps(record, ensure_ascii=False) + "\n" for record in records),
        encoding="utf-8",
    )
    manifest = {
        "schema": "centurion-kb-2026/v1",
        "cards": len(records),
        "categories": dict(sorted(counts.items())),
        "attributes": [
            "summary",
            "root_cause",
            "antipattern",
            "detection",
            "immunefi_c4_sherlock",
        ],
        "seed": str(args.seed.relative_to(ROOT)).replace("\\", "/"),
    }
    (out / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (out / "README.md").write_text(
        "# Centurion KB 2026\n\n"
        f"Generated corpus: **{len(records)} cards** in {len(counts)} categories.\n\n"
        "Every card has the five mandatory sections: summary, root cause, antipattern,\n"
        "detection method and Immunefi/C4/Sherlock mapping. `cards.jsonl` is the\n"
        "machine-readable source used by `scripts/rank_vectors.py`; the per-card\n"
        "Markdown files are for human review and RAG citations.\n\n"
        "Regenerate with:\n\n"
        "```powershell\npython scripts/generate_kb.py\n```\n",
        encoding="utf-8",
    )
    print(f"wrote {len(records)} cards and cards.jsonl to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
