#!/usr/bin/env python3
"""BGE-M3 + Symbol Grounding index for the Centurion knowledge base.

Default action builds the lightweight symbol index (no model required):

    python scripts/rank_vectors.py --symbols-only

Full vector index (downloads BAAI/bge-m3 on first use):

    python scripts/rank_vectors.py --build
    python scripts/rank_vectors.py --query "read-only reentrancy oracle" --top-k 5

The grounded records and symbol index are deterministic; embeddings are written
under ``vuln_db/index`` and are intentionally git-ignored.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[1]
KB_DIR = ROOT / "vuln_db" / "raw" / "kb_2026"
INDEX_DIR = ROOT / "vuln_db" / "index"
DEFAULT_MODEL = "BAAI/bge-m3"

STOPWORDS = {
    "the", "and", "for", "with", "that", "this", "from", "into", "when", "where",
    "which", "have", "has", "are", "was", "were", "not", "but", "all", "any",
    "can", "could", "should", "must", "may", "might", "will", "would", "their",
    "there", "than", "then", "also", "using", "used", "use", "via", "per",
    "return", "returns", "function", "contract", "external", "public", "internal",
    "private", "address", "uint256", "bytes32", "bool", "solidity", "pragma",
}

# Symbol Grounding aliases: query words and code symbols map to the vocabulary
# used by auditors and by the knowledge-base cards.
ALIASES: dict[str, tuple[str, ...]] = {
    "tstore": ("transient storage", "EIP-1153", "reentrancy", "tstore"),
    "tload": ("transient storage", "EIP-1153", "tload"),
    "erc4626": ("tokenized vault", "shares", "assets", "inflation", "vault"),
    "erc-4626": ("tokenized vault", "shares", "assets", "inflation", "vault"),
    "erc7683": ("intent", "cross-chain order", "solver", "filler", "order"),
    "erc-7683": ("intent", "cross-chain order", "solver", "filler", "order"),
    "erc2771": ("trusted forwarder", "meta transaction", "_msgSender", "OpenGSN"),
    "erc-2771": ("trusted forwarder", "meta transaction", "_msgSender", "OpenGSN"),
    "erc4337": ("account abstraction", "useroperation", "entrypoint", "paymaster"),
    "erc-4337": ("account abstraction", "useroperation", "entrypoint", "paymaster"),
    "eip7702": ("delegated eoa", "0xef0100", "pectra", "extcodesize"),
    "eip-7702": ("delegated eoa", "0xef0100", "pectra", "extcodesize"),
    "eip1153": ("transient storage", "tstore", "tload"),
    "eip-1153": ("transient storage", "tstore", "tload"),
    "eip6780": ("selfdestruct", "dencun", "deployment only"),
    "eip-6780": ("selfdestruct", "dencun", "deployment only"),
    "permit2": ("signature", "witness", "allowance", "nonce", "deadline"),
    "uups": ("proxy", "upgrade", "initializer", "_disableInitializers"),
    "cpimp": ("proxy", "initializer", "front-run", "implementation"),
    "twap": ("oracle", "time weighted average price", "manipulation"),
    "vwap": ("oracle", "volume weighted average price", "illiquid"),
    "adl": ("auto deleveraging", "perp", "bad debt", "insurance fund"),
    "jit": ("just in time liquidity", "uniswap v4", "hook", "anti-sandwich"),
    "read-only": ("view reentrancy", "oracle", "lock", "callback"),
    "returndata": ("returnbomb", "returndatacopy", "gas griefing"),
    "abi.encodePacked": ("hash collision", "dynamic arguments", "signature"),
    "ecrecover": ("signature", "malleability", "zero address", "low-s"),
    "mulDiv": ("rounding", "precision", "full precision", "balancer"),
    "mulUp": ("rounding", "exact output", "required input"),
    "mulDown": ("rounding", "payout", "truncation"),
    "share": ("erc4626", "vault", "inflation", "rounding", "monotonicity"),
    "hook": ("uniswap v4", "poolmanager", "beforeSwap", "afterSwap", "delta"),
    "solver": ("intent", "filler", "order", "exclusiveFiller", "settlement"),
    "rwa": ("kyc", "nav", "proof of reserve", "issuer", "custodian", "clawback"),
    "bridge": ("cross-chain", "trusted remote", "srcChainId", "replay", "mint"),
    "sequencer": ("l2", "uptime feed", "oracle", "grace period"),
    "block.number": ("l2", "timestamp", "deadline", "arbitrum", "optimism"),
    "selfdestruct": ("eip-6780", "dencun", "force send"),
    "extcodesize": ("eip-7702", "delegated eoa", "account abstraction"),
}

SYMBOL_RE = re.compile(r"\b(?:[A-Za-z_][A-Za-z0-9_]{2,}|0x[a-fA-F0-9]{4,}|[A-Z]{2,}-?\d{2,4})\b")
TOKEN_RE = re.compile(r"[A-Za-z0-9_./-]{2,}")


def load_cards(kb_dir: Path = KB_DIR) -> list[dict[str, Any]]:
    jsonl = kb_dir / "cards.jsonl"
    if jsonl.is_file():
        return [json.loads(line) for line in jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
    cards: list[dict[str, Any]] = []
    for path in sorted(kb_dir.glob("kb2026-*.md")):
        cards.append(parse_markdown_card(path))
    return cards


def parse_markdown_card(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    meta: dict[str, Any] = {"file": path.name}
    body = text
    if text.startswith("---\n"):
        _, front, body = text.split("---\n", 2)
        for line in front.splitlines():
            if ":" not in line:
                continue
            key, raw = line.split(":", 1)
            raw = raw.strip().strip('"')
            if raw.startswith("[") and raw.endswith("]"):
                meta[key.strip()] = [item.strip().strip('"') for item in raw[1:-1].split(",") if item.strip()]
            else:
                meta[key.strip()] = raw
    sections = re.split(r"^##\s+", body, flags=re.MULTILINE)
    for section in sections[1:]:
        title, _, content = section.partition("\n")
        normalized = title.strip().lower()
        if normalized.startswith("суть"):
            meta["summary"] = content.strip()
        elif "корневая" in normalized:
            meta["root_cause"] = content.strip()
        elif "антипаттерн" in normalized:
            meta["antipattern"] = content.strip()
        elif "метод" in normalized:
            meta["detection"] = content.strip()
    return meta


def extract_symbols(text: str) -> list[str]:
    symbols: list[str] = []
    seen: set[str] = set()
    for match in SYMBOL_RE.finditer(text):
        symbol = match.group(0)
        lower = symbol.lower()
        if lower in STOPWORDS or len(lower) < 3:
            continue
        if lower not in seen:
            seen.add(lower)
            symbols.append(symbol)
    return symbols[:80]


def expand_symbols(symbols: Iterable[str]) -> list[str]:
    expanded: list[str] = []
    seen: set[str] = set()
    for symbol in symbols:
        lower = symbol.lower()
        for candidate in (symbol, *ALIASES.get(lower, ())):
            key = candidate.lower()
            if key not in seen:
                seen.add(key)
                expanded.append(candidate)
    return expanded


def ground_card(card: dict[str, Any]) -> dict[str, Any]:
    text = "\n".join(
        str(card.get(field, ""))
        for field in ("title", "category", "summary", "root_cause", "antipattern", "detection")
    )
    symbols = expand_symbols(extract_symbols(text) + list(card.get("tags", [])))
    grounded = (
        f"{card.get('title', '')}\n"
        f"{card.get('category', '')} / {card.get('vertical', '')}\n"
        f"{card.get('summary', '')}\n{card.get('root_cause', '')}\n"
        f"{card.get('detection', '')}\n"
        f"Symbols: {' '.join(symbols)}"
    )
    result = dict(card)
    result["symbols"] = symbols
    result["grounded_text"] = grounded
    return result


def build_symbol_index(cards: list[dict[str, Any]], index_dir: Path = INDEX_DIR) -> dict[str, Any]:
    index_dir.mkdir(parents=True, exist_ok=True)
    symbol_map: dict[str, list[str]] = {}
    grounded: list[dict[str, Any]] = []
    for card in cards:
        item = ground_card(card)
        grounded.append(item)
        for symbol in item["symbols"]:
            symbol_map.setdefault(symbol.lower(), [])
            if item["id"] not in symbol_map[symbol.lower()]:
                symbol_map[symbol.lower()].append(item["id"])
    payload = {
        "schema": "centurion-symbol-grounding/v1",
        "cards": len(grounded),
        "symbols": dict(sorted(symbol_map.items())),
        "records": grounded,
    }
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    (index_dir / "symbol_index.json").write_text(text, encoding="utf-8")
    (index_dir / "manifest.json").write_text(
        json.dumps(
            {
                "schema": "centurion-index/v1",
                "model": DEFAULT_MODEL,
                "cards": len(grounded),
                "symbols": len(symbol_map),
                "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                "embeddings": None,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return payload


def _load_model(model_name: str, device: str | None) -> Any:
    try:
        from FlagEmbedding import BGEM3FlagModel  # type: ignore

        kwargs: dict[str, Any] = {"use_fp16": True}
        if device:
            kwargs["device"] = device
        return ("flagembedding", BGEM3FlagModel(model_name, **kwargs))
    except Exception:
        try:
            from sentence_transformers import SentenceTransformer  # type: ignore

            return ("sentence-transformers", SentenceTransformer(model_name, device=device))
        except Exception as error:  # pragma: no cover - dependency-dependent
            raise SystemExit(
                "BGE-M3 backend is unavailable. Install `FlagEmbedding` or "
                "`sentence-transformers`, or use `--symbols-only` / `--query` "
                f"for lexical Symbol Grounding. Original error: {error}"
            )


def _embed(model: Any, texts: list[str]) -> list[list[float]]:
    kind, instance = model
    if kind == "flagembedding":
        result = instance.encode(texts, batch_size=8, max_length=8192)
        vectors = result["dense_vecs"] if isinstance(result, dict) else result
    else:
        vectors = instance.encode(texts, batch_size=8, normalize_embeddings=True)
    return [[float(value) for value in vector] for vector in vectors]


def build_embeddings(
    cards: list[dict[str, Any]],
    model_name: str = DEFAULT_MODEL,
    device: str | None = None,
    index_dir: Path = INDEX_DIR,
) -> dict[str, Any]:
    payload = build_symbol_index(cards, index_dir)
    texts = [item["grounded_text"] for item in payload["records"]]
    model = _load_model(model_name, device)
    vectors = _embed(model, texts)
    manifest_path = index_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    try:
        import numpy as np  # type: ignore

        np.savez_compressed(
            index_dir / "vectors.npz",
            vectors=np.asarray(vectors, dtype="float32"),
            ids=np.asarray([item["id"] for item in payload["records"]]),
        )
        manifest["embeddings"] = "vectors.npz"
    except Exception:
        (index_dir / "vectors.json").write_text(
            json.dumps(
                {
                    "ids": [item["id"] for item in payload["records"]],
                    "vectors": vectors,
                }
            ),
            encoding="utf-8",
        )
        manifest["embeddings"] = "vectors.json"
    manifest["model"] = model_name
    manifest["dimension"] = len(vectors[0]) if vectors else 0
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def lexical_score(query: str, record: dict[str, Any]) -> float:
    query_terms = [token.lower() for token in TOKEN_RE.findall(query) if token.lower() not in STOPWORDS]
    if not query_terms:
        return 0.0
    grounded = record["grounded_text"].lower()
    score = 0.0
    for term in query_terms:
        score += grounded.count(term)
        if term in {symbol.lower() for symbol in record.get("symbols", [])}:
            score += 3.0
    return score / math.sqrt(max(1, len(grounded)))


def query_index(
    query: str,
    top_k: int = 5,
    index_dir: Path = INDEX_DIR,
    model_name: str = DEFAULT_MODEL,
    device: str | None = None,
) -> list[dict[str, Any]]:
    symbol_path = index_dir / "symbol_index.json"
    if not symbol_path.is_file():
        cards = load_cards()
        build_symbol_index(cards, index_dir)
    payload = json.loads(symbol_path.read_text(encoding="utf-8"))
    records = payload["records"]
    manifest_path = index_dir / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else {}
    embeddings = manifest.get("embeddings")
    if embeddings:
        model = _load_model(model_name, device)
        query_vector = _embed(model, [query])[0]
        if embeddings == "vectors.npz":
            import numpy as np  # type: ignore

            arrays = np.load(index_dir / "vectors.npz")
            vectors = arrays["vectors"].tolist()
        else:
            vectors = json.loads((index_dir / "vectors.json").read_text(encoding="utf-8"))["vectors"]
        scores = []
        for record, vector in zip(records, vectors):
            dot = sum(left * right for left, right in zip(query_vector, vector))
            norm = math.sqrt(sum(value * value for value in vector)) or 1.0
            query_norm = math.sqrt(sum(value * value for value in query_vector)) or 1.0
            scores.append(dot / (norm * query_norm))
        ranked = sorted(zip(records, scores), key=lambda item: item[1], reverse=True)
        return [
            {
                "id": record["id"],
                "title": record["title"],
                "category": record["category"],
                "score": round(float(score), 6),
                "path": f"vuln_db/raw/kb_2026/{record.get('file', '')}",
                "symbols": record.get("symbols", [])[:12],
            }
            for record, score in ranked[:top_k]
        ]
    ranked = sorted(
        ((record, lexical_score(query, record)) for record in records),
        key=lambda item: item[1],
        reverse=True,
    )
    return [
        {
            "id": record["id"],
            "title": record["title"],
            "category": record["category"],
            "score": round(float(score), 6),
            "path": f"vuln_db/raw/kb_2026/{record.get('file', '')}",
            "symbols": record.get("symbols", [])[:12],
        }
        for record, score in ranked[:top_k]
    ]


def self_test() -> int:
    cards = load_cards()
    if len(cards) < 140:
        raise SystemExit(f"expected at least 140 cards, got {len(cards)}")
    for card in cards:
        for field in ("summary", "root_cause", "antipattern", "detection", "immunefi", "c4", "sherlock"):
            if not str(card.get(field, "")).strip():
                raise SystemExit(f"{card.get('id')} missing {field}")
        if not extract_symbols(card.get("title", "") + " " + card.get("detection", "")):
            raise SystemExit(f"{card.get('id')} produced no symbols")
    print(f"ok: {len(cards)} cards, five attributes present, symbols extracted")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Centurion BGE-M3 + Symbol Grounding index")
    parser.add_argument("--build", action="store_true", help="build BGE-M3 embeddings")
    parser.add_argument("--symbols-only", action="store_true", help="build symbol grounding only")
    parser.add_argument("--query", help="search the KB")
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--device", default=None)
    parser.add_argument("--index-dir", type=Path, default=INDEX_DIR)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return self_test()
    if args.query:
        print(json.dumps(query_index(args.query, args.top_k, args.index_dir, args.model, args.device), ensure_ascii=False, indent=2))
        return 0
    cards = load_cards()
    if args.build:
        manifest = build_embeddings(cards, args.model, args.device, args.index_dir)
        print(json.dumps(manifest, indent=2))
        return 0
    if args.symbols_only or not any((args.build, args.query, args.self_test)):
        payload = build_symbol_index(cards, args.index_dir)
        print(f"symbol grounding: {payload['cards']} cards, {len(payload['symbols'])} symbols")
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
