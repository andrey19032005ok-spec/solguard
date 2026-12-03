# Centurion vulnerability knowledge base (2016–2026)

`vuln_db/raw/kb_2026/` is the curated, structured memory used by the Centurion
classifier, scanner and future RAG tools.

## Layout

```text
vuln_db/
├── raw/kb_2026/
│   ├── cards.jsonl          # machine-readable source (one card per line)
│   ├── manifest.json        # counts and schema version
│   ├── README.md
│   └── kb2026-*.md          # one reviewable card per entry
└── index/
    ├── symbol_index.json    # Symbol Grounding: symbol -> card ids
    └── manifest.json        # model, checksum and embedding artifact name
```

Every card has the five mandatory attributes:

1. **Суть** — what the bug is and which asset/flow is affected.
2. **Корневая причина** — the violated invariant or missing check.
3. **Антипаттерн** — a concrete source pattern.
4. **Метод детекции** — semantic/regex/invariant test to find it.
5. **Маппинг Immunefi / C4 / Sherlock** — bug-class mapping for triage and
   submission.

The corpus currently contains 147 cards covering OWASP SC01/03/04/05/06/07/08/09/10,
signatures/EIP-712, all six DeFi verticals, all 40 Guardian perp checks, the
24 weird-ERC-20 vectors, six edge cases and five hybrid vectors.

## Regenerate

```powershell
python scripts/generate_kb.py
python scripts/rank_vectors.py --symbols-only
python scripts/rank_vectors.py --self-test
```

The seed taxonomy is `scripts/kb_seed_2026.py`; the generator is deterministic.

## BGE-M3 + Symbol Grounding index

```powershell
python scripts/rank_vectors.py --build          # downloads BAAI/bge-m3 on first use
python scripts/rank_vectors.py --query "read-only reentrancy oracle" --top-k 5
```

Symbol Grounding extracts Solidity identifiers, addresses, selectors, ERC/EIP
names and aliases (`TSTORE -> EIP-1153`, `ERC4626 -> vault/shares/inflation`,
`ERC7683 -> intent/solver/filler`, ...). Without the optional
`FlagEmbedding`/`sentence-transformers` dependencies, `--symbols-only` and
`--query` still perform lexical Symbol-Grounded retrieval.
