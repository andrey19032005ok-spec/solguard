"""Lightweight bridge between SolGuard MCP and the Centurion Python modules."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

from vuln_forge.core.triage_calibrator import calibrate_triage

ROOT = Path(__file__).resolve().parents[2]
VERTICAL_CATEGORY = {
    "uniswap_v4_hook": "Spot DEX",
    "intent_erc7683": "Intent",
    "erc4626_lending_stablecoin": "Lending",
    "rwa": "RWA",
    "perp_dex": "Perp DEX",
    "lrt_staking_dao": "Staking",
    "bridge": "Bridge",
    "weird": "Weird ERC-20",
    "edge": "ERC-20 Edge",
    "hybrid": "Hybrid",
}


def _load_rank_vectors():
    path = ROOT / "scripts" / "rank_vectors.py"
    spec = importlib.util.spec_from_file_location("centurion_rank_vectors", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _cards() -> list[dict[str, Any]]:
    path = ROOT / "vuln_db/raw/kb_2026/cards.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _matches_vertical(card: dict[str, Any], vertical: str | None) -> bool:
    if not vertical:
        return True
    prefix = VERTICAL_CATEGORY.get(vertical)
    if prefix:
        return str(card.get("category", "")).startswith(prefix)
    needle = vertical.lower().replace("_", " ")
    haystack = f"{card.get('category', '')} {card.get('vertical', '')} {card.get('tags', '')}".lower()
    return needle in haystack


def _lexical_hits(records: list[dict[str, Any]], query: str) -> list[dict[str, Any]]:
    terms = [term.lower() for term in query.split() if term]
    hits = []
    for record in records:
        text = " ".join(
            str(record.get(key, ""))
            for key in ("title", "summary", "root_cause", "detection", "category", "tags")
        ).lower()
        score = sum(text.count(term) for term in terms)
        if score:
            hits.append({"id": record["id"], "score": float(score)})
    hits.sort(key=lambda item: item["score"], reverse=True)
    return hits


def query_kb(payload: dict[str, Any]) -> dict[str, Any]:
    query = str(payload.get("query", "") or "").strip()
    vertical = payload.get("vertical") or payload.get("archetype")
    top_k = max(1, min(int(payload.get("top_k", 5)), 50))
    semantic = bool(payload.get("semantic", False))
    records = _cards()
    by_id = {record["id"]: record for record in records}
    if query:
        if semantic:
            try:
                rank_vectors = _load_rank_vectors()
                hits = rank_vectors.query_index(query, top_k=max(top_k * 10, 50))
            except Exception:
                hits = _lexical_hits(records, query)
        else:
            hits = _lexical_hits(records, query)
    else:
        hits = [{"id": record["id"], "score": 1.0} for record in records]

    selected: list[dict[str, Any]] = []
    for hit in hits:
        record = by_id.get(hit["id"])
        if not record or not _matches_vertical(record, vertical):
            continue
        selected.append(
            {
                "id": record["id"],
                "title": record["title"],
                "category": record["category"],
                "vertical": record["vertical"],
                "severity": record["severity"],
                "summary": record["summary"],
                "root_cause": record["root_cause"],
                "antipattern": record["antipattern"],
                "detection": record["detection"],
                "mapping": {
                    "immunefi": record["immunefi"],
                    "c4": record["c4"],
                    "sherlock": record["sherlock"],
                },
                "score": hit.get("score", 0.0),
                "path": f"vuln_db/raw/kb_2026/{record['file']}",
            }
        )
        if len(selected) >= top_k:
            break

    result: dict[str, Any] = {
        "query": query,
        "vertical": vertical,
        "semantic": semantic,
        "count": len(selected),
        "cards": selected,
    }
    triage = payload.get("triage")
    if triage:
        data = dict(triage)
        data.setdefault("platform", "immunefi")
        data.setdefault("target_chain", "Mainnet")
        result["triage"] = calibrate_triage(**data)
    return result


def main(argv: list[str] | None = None) -> int:
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--stdin" in argv or not argv:
        try:
            payload = json.loads(sys.stdin.read() or "{}")
        except Exception as error:
            print(json.dumps({"error": f"invalid JSON: {error}"}))
            return 2
    else:
        payload = json.loads(argv[0])
    try:
        print(json.dumps(query_kb(payload), ensure_ascii=False))
        return 0
    except Exception as error:
        print(json.dumps({"error": str(error)}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
