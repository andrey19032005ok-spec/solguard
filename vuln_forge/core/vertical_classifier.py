"""Centurion protocol archetype classifier.

The classifier is deliberately model-free: it scores semantic signals from
Solidity/Vyper source (contract/function names, state variables, imports and
security-sensitive terms) against the ten archetypes used by the Centurion
knowledge base. It also returns the invariant package that the harness
generator should attach to the target.

Public API:
    classify_vertical(contracts_ast, extra_text="") -> dict
    scan_repository(src_dir, foundry_toml=None) -> list[dict]
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any, Iterable

ARCHETYPES: dict[str, dict[str, Any]] = {
    "uniswap_v4_hook": {
        "name": "Uniswap v4 Hook",
        "keywords": {
            "poolmanager": 9, "ihooks": 8, "beforeswap": 8, "afterswap": 8,
            "beforeaddliquidity": 6, "afteraddliquidity": 6, "beforeremove": 5,
            "afterremove": 5, "hookpermissions": 7, "baseswapflag": 7,
            "afterswapflag": 6, "poolkey": 6, "balancedelta": 7,
            "beforeswapdelta": 7, "nonzerodeltacount": 6, "unlockcallback": 6,
            "modifyliquidity": 4, "sqrtprice": 4, "poolid": 4, "tick": 2,
            "currency": 2, "native": 1, "hook": 5,
        },
        "name_hints": ("hook", "poolmanager", "v4"),
    },
    "intent_erc7683": {
        "name": "Intent / ERC-7683 Settlement",
        "keywords": {
            "erc7683": 12, "crosschainorder": 9, "resolvedcrosschainorder": 9,
            "solver": 6, "filler": 6, "exclusivefiller": 7, "opendeadline": 6,
            "filldeadline": 5, "witness": 6, "permit2": 5, "orderstatus": 5,
            "filledamount": 6, "settler": 6, "intent": 6, "fill": 3,
            "nonce": 2, "decay": 3, "exclusivity": 4,
        },
        "name_hints": ("intent", "solver", "filler", "order", "7683"),
    },
    "erc4626_lending_stablecoin": {
        "name": "ERC-4626 / Lending / Stablecoin",
        "keywords": {
            "erc4626": 10, "totalassets": 7, "totalsupply": 5,
            "converttoshares": 7, "converttoassets": 6, "deposit": 2,
            "redeem": 4, "borrow": 6, "repay": 6, "collateral": 6,
            "liquidation": 5, "healthfactor": 7, "accrueinterest": 7,
            "debt": 4, "ctoken": 6, "shareprice": 5, "stablecoin": 5,
            "interest": 3, "market": 3, "vault": 4, "oracle": 2,
        },
        "name_hints": ("vault", "lending", "market", "erc4626", "stable"),
    },
    "rwa": {
        "name": "RWA / Tokenized Assets",
        "keywords": {
            "kyc": 9, "whitelist": 6, "blacklist": 6, "nav": 7,
            "attestation": 6, "custodian": 7, "issuer": 6, "compliance": 7,
            "proofofreserve": 8, "redemption": 5, "transferagent": 7,
            "clawback": 6, "assetbacked": 6, "treasury": 3, "offchain": 4,
        },
        "name_hints": ("rwa", "asset", "treasury", "kyc", "nav"),
    },
    "perp_dex": {
        "name": "Perpetual DEX / Derivatives",
        "keywords": {
            "perp": 10, "perpetual": 10, "markprice": 8, "indexprice": 7,
            "funding": 8, "openinterest": 7, "leverage": 6, "adl": 8,
            "insurancefund": 7, "liquidation": 5, "position": 4, "taker": 5,
            "maker": 3, "clearinghouse": 7, "keeper": 5, "pnl": 5,
            "baddebt": 6, "margin": 5, "order": 2, "impact": 4,
        },
        "name_hints": ("perp", "perpetual", "derivative", "clearing", "margin"),
    },
    "lrt_staking_dao": {
        "name": "LRT / Restaking / DAO",
        "keywords": {
            "restake": 9, "eigenlayer": 10, "symbiotic": 10, "operator": 5,
            "avs": 6, "slash": 7, "validator": 7, "delegation": 5,
            "reward": 3, "dao": 4, "proposal": 5, "quorum": 5, "votes": 4,
            "checkpoint": 4, "pod": 4, "stake": 5, "unstake": 5,
        },
        "name_hints": ("stake", "restake", "lrt", "dao", "governance", "validator"),
    },
    "bridge": {
        "name": "Cross-chain Bridge",
        "keywords": {
            "bridge": 9, "crosschain": 6, "srcchainid": 8, "trustedremote": 8,
            "lzreceive": 7, "endpoint": 5, "destgaslimit": 6, "messageid": 5,
            "relayer": 5, "nonce": 2, "mint": 2, "burn": 2, "message": 2,
            "layerzero": 6, "wormhole": 5, "axelar": 5,
        },
        "name_hints": ("bridge", "gateway", "relayer", "messenger"),
    },
    "l2": {
        "name": "L2 / Rollup",
        "keywords": {
            "sequencer": 9, "uptimefeed": 10, "l1blocknumber": 8,
            "applyl1tol2alias": 9, "arbitrum": 6, "optimism": 6,
            "zksync": 6, "block.number": 5, "gasprice": 4, "l1": 4,
            "l2": 4, "rollup": 6, "base": 3,
        },
        "name_hints": ("l2", "rollup", "optimism", "arbitrum", "zksync", "sequencer"),
    },
    "erc4337_eip7702": {
        "name": "ERC-4337 / EIP-7702 Account Abstraction",
        "keywords": {
            "useroperation": 10, "entrypoint": 8, "userophash": 8,
            "validationdata": 7, "paymaster": 7, "validateuserop": 7,
            "postop": 7, "eip7702": 10, "0xef0100": 9, "delegated": 5,
            "accountabstraction": 8, "bundler": 5, "smartaccount": 6,
        },
        "name_hints": ("account", "paymaster", "entrypoint", "4337", "7702"),
    },
    "zk_verifier": {
        "name": "ZK Verifier",
        "keywords": {
            "groth16": 10, "plonk": 10, "pairing": 9, "nullifier": 8,
            "publicinputs": 7, "snark": 8, "verifyproof": 8, "verifier": 7,
            "proof": 4, "vk": 3, "zksnark": 9, "circuit": 6, "commitment": 5,
        },
        "name_hints": ("verifier", "zk", "snark", "plonk", "proof"),
    },
}

GENERIC_INVARIANTS = [
    {"class": "solvency", "name": "protocol_solvency",
     "statement": "underlyingBalance() >= totalUserLiabilities"},
    {"class": "conservation", "name": "deposit_withdraw_conservation",
     "statement": "currentBalance == ghost_depositSum - ghost_withdrawSum + ghost_yieldSum"},
    {"class": "roundtrip", "name": "roundtrip_never_profitable",
     "statement": "redeem(deposit(x)) <= x for x in {1,2,8,9,max-1}"},
    {"class": "monotonicity", "name": "share_price_monotonic",
     "statement": "pricePerShare_after >= pricePerShare_before unless loss is explicit"},
    {"class": "state_consistency", "name": "sum_user_balances",
     "statement": "sum(userBalances) == totalSupply and paired state variables stay in sync"},
    {"class": "callback_safety", "name": "callback_read_only_safety",
     "statement": "the accounting invariant holds inside receive/onERC721Received/uniswapV3SwapCallback before state finalization"},
]

ARCHETYPE_INVARIANTS: dict[str, list[dict[str, str]]] = {
    "uniswap_v4_hook": [
        {"class": "state_consistency", "name": "hook_permission_bits",
         "statement": "hookPermissions(address(hook)) matches every implemented before/after callback"},
        {"class": "state_consistency", "name": "pool_manager_only",
         "statement": "beforeSwap/afterSwap revert unless msg.sender == address(poolManager)"},
        {"class": "conservation", "name": "nonzero_delta_count_zero",
         "statement": "NonzeroDeltaCount == 0 after unlock"},
        {"class": "state_consistency", "name": "pool_state_isolation",
         "statement": "per-PoolId state never leaks across async hooks"},
    ],
    "intent_erc7683": [
        {"class": "conservation", "name": "filled_amount_accumulates",
         "statement": "filledAmount(order) <= totalAmount and partial fills only increase it"},
        {"class": "state_consistency", "name": "witness_binding",
         "statement": "Permit2 witness hash binds orderId/nonce/openDeadline/fillDeadline"},
        {"class": "state_consistency", "name": "exclusive_window",
         "statement": "exclusiveFiller != address(0) only inside the signed exclusivity window"},
        {"class": "conservation", "name": "cross_chain_settlement",
         "statement": "each order settles at most once across source/destination chains"},
    ],
    "erc4626_lending_stablecoin": [
        {"class": "solvency", "name": "erc4626_virtual_offset",
         "statement": "totalAssets > 0 and convertToAssets(totalSupply) cannot be inflated by donation"},
        {"class": "solvency", "name": "collateral_health",
         "statement": "every account with debt has healthFactor >= 1 after every mutating path"},
        {"class": "monotonicity", "name": "share_price_after_accrual",
         "statement": "share price never decreases from interest accrual or reentrancy"},
        {"class": "state_consistency", "name": "borrow_limit_order_independent",
         "statement": "borrowLimit(A,B) == borrowLimit(B,A)"},
    ],
    "rwa": [
        {"class": "state_consistency", "name": "kyc_cross_chain",
         "statement": "KYC/blacklist status is identical on source and destination chains"},
        {"class": "solvency", "name": "nav_freshness",
         "statement": "NAV/PoR timestamp <= block.timestamp + heartbeat and NAV > 0"},
        {"class": "state_consistency", "name": "clawback_liquidation_safe",
         "statement": "forced clawback cannot make an otherwise healthy account liquidatable"},
    ],
    "perp_dex": [
        {"class": "conservation", "name": "funding_distributed_le_collected",
         "statement": "fundingDistributed <= fundingCollected"},
        {"class": "solvency", "name": "insurance_bad_debt",
         "statement": "badDebt <= insuranceFund + LP loss budget"},
        {"class": "state_consistency", "name": "mark_settlement_consistency",
         "statement": "mark price and settlement price stay within the configured deviation"},
        {"class": "conservation", "name": "adl_whole_position",
         "statement": "ADL reduces the entire cross-margin position, not one pool"},
    ],
    "lrt_staking_dao": [
        {"class": "conservation", "name": "slash_propagation",
         "statement": "operatorShares decrease exactly when totalDeposited is slashed"},
        {"class": "state_consistency", "name": "queued_withdrawals_after_slash",
         "statement": "queued withdrawals are reduced pro-rata after a slash"},
        {"class": "state_consistency", "name": "vote_snapshot",
         "statement": "votes use a checkpoint before proposal creation"},
    ],
    "bridge": [
        {"class": "state_consistency", "name": "message_authentication",
         "statement": "only trusted remote + srcChainId can deliver a message"},
        {"class": "conservation", "name": "no_double_mint",
         "statement": "each messageId/order settles exactly once"},
        {"class": "solvency", "name": "dest_gas_bound",
         "statement": "destGasLimit <= configured cap and refund path is bounded"},
    ],
    "l2": [
        {"class": "state_consistency", "name": "sequencer_uptime",
         "statement": "oracle reads revert or pause while sequencerUptimeFeed reports down"},
        {"class": "state_consistency", "name": "l1_l2_alias",
         "statement": "only aliased L1 sender can call L2 admin paths"},
        {"class": "state_consistency", "name": "l2_deadline_units",
         "statement": "deadlines use timestamps, not 2-second L2 block numbers"},
    ],
    "erc4337_eip7702": [
        {"class": "state_consistency", "name": "userop_hash_binding",
         "statement": "userOpHash binds chainId, entryPoint, nonce, sender and callData"},
        {"class": "state_consistency", "name": "validation_data_packing",
         "statement": "validationData validUntil/validAfter/authorizer fields are masked correctly"},
        {"class": "conservation", "name": "postop_gas",
         "statement": "postOp has a bounded gas budget and cannot grief the bundler"},
    ],
    "zk_verifier": [
        {"class": "state_consistency", "name": "public_inputs_binding",
         "statement": "every public input is bound to the proof and domain"},
        {"class": "conservation", "name": "nullifier_once",
         "statement": "a nullifier can be consumed at most once"},
        {"class": "solvency", "name": "verifier_key_immutable",
         "statement": "verification key cannot be swapped without a timelock"},
    ],
}

CONTRACT_RE = re.compile(r"\b(?:contract|interface|library|abstract\s+contract)\s+([A-Za-z_]\w*)")
FUNCTION_RE = re.compile(r"\b(?:function\s+([A-Za-z_]\w*)|\b([A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?:external|public))")
IMPORT_RE = re.compile(r"\bimport\s+(?:[^\"']*[\"']([^\"']+)[\"']|\{[^}]*\}\s*from\s*[\"']([^\"']+)[\"'])")
WORD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _split_words(value: str) -> list[str]:
    parts = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", value)
    return [part.lower() for part in re.split(r"[^A-Za-z0-9]+", parts) if part]


def _read_input(
    contracts_ast: Any, scope: Any | None = None
) -> tuple[str, list[str], list[str]]:
    """Return combined source, contract names and filenames."""
    sources: list[str] = []
    contracts: list[str] = []
    files: list[str] = []
    if isinstance(contracts_ast, (str, Path)):
        path = Path(contracts_ast)
        if path.is_dir():
            records = scan_repository(path, scope=scope)
            for record in records:
                sources.append(record["source"])
                contracts.extend(record.get("contracts", []))
                files.append(record["file"])
        elif path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
            sources.append(text)
            files.append(str(path))
            contracts.extend(CONTRACT_RE.findall(text))
        else:
            sources.append(str(contracts_ast))
    elif isinstance(contracts_ast, dict):
        text = str(contracts_ast.get("source") or contracts_ast.get("text") or contracts_ast.get("code") or "")
        sources.append(text)
        contracts.extend(contracts_ast.get("contracts", []) or CONTRACT_RE.findall(text))
        if contracts_ast.get("file"):
            files.append(str(contracts_ast["file"]))
    else:
        for item in contracts_ast:
            if isinstance(item, dict):
                text = str(item.get("source") or item.get("text") or item.get("code") or "")
                contracts.extend(item.get("contracts", []) or CONTRACT_RE.findall(text))
                if item.get("file"):
                    files.append(str(item["file"]))
            else:
                text = str(item)
                contracts.extend(CONTRACT_RE.findall(text))
            sources.append(text)
    return "\n".join(sources), contracts, files


def scan_repository(
    src_dir: str | Path,
    foundry_toml: str | Path | None = None,
    scope: Any | None = None,
) -> list[dict[str, Any]]:
    root = Path(src_dir)
    if root.is_file():
        if scope is not None and not scope.contains(root):
            return []
        return [_read_solidity(root)]
    if not root.is_dir():
        raise SystemExit(f"source directory not found: {root}")
    records: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*")):
        if path.suffix.lower() not in {".sol", ".vy"} or not path.is_file():
            continue
        relative = str(path.relative_to(root)).replace("\\", "/")
        if any(part in {".git", "target", "node_modules", "lib", "out", "cache"} for part in path.parts):
            continue
        if foundry_toml and path == Path(foundry_toml):
            continue
        if scope is not None and not scope.contains(path):
            continue
        records.append(_read_solidity(path))
    return records


def _read_solidity(path: Path) -> dict[str, Any]:
    source = path.read_text(encoding="utf-8", errors="replace")
    contracts = CONTRACT_RE.findall(source)
    functions = []
    for match in FUNCTION_RE.finditer(source):
        name = match.group(1) or match.group(2)
        if name and name not in functions:
            functions.append(name)
    imports = []
    for match in IMPORT_RE.finditer(source):
        imports.append(match.group(1) or match.group(2))
    return {
        "file": str(path),
        "source": source,
        "contracts": contracts,
        "functions": functions,
        "imports": imports,
    }


def classify_vertical(
    contracts_ast: Any,
    extra_text: str = "",
    *,
    include_invariants: bool = True,
    scope: Any | None = None,
) -> dict[str, Any]:
    source, contracts, files = _read_input(contracts_ast, scope=scope)
    combined = (source + "\n" + extra_text).lower()
    combined_words = [word.lower() for word in WORD_RE.findall(source + " " + extra_text)]
    contract_words = [word for name in contracts for word in _split_words(name)]
    file_words = [word for name in files for word in _split_words(Path(name).stem)]

    scores: dict[str, dict[str, Any]] = {}
    for code, spec in ARCHETYPES.items():
        raw = 0.0
        matches: list[str] = []
        for keyword, weight in spec["keywords"].items():
            count = combined.count(keyword.lower())
            if count:
                raw += weight * min(count, 4)
                matches.append(f"{keyword} x{count}")
            token = keyword.replace("_", " ")
            token_count = sum(1 for word in combined_words if word == token)
            if token_count and token != keyword:
                raw += weight * 0.5 * min(token_count, 3)
        for word in contract_words:
            if any(hint in word for hint in spec["name_hints"]):
                raw += 8
                matches.append(f"contract:{word}")
                break
        for word in file_words:
            if any(hint in word for hint in spec["name_hints"]):
                raw += 4
                matches.append(f"file:{word}")
                break
        scores[code] = {"raw": raw, "matches": matches[:10]}

    maximum = max((item["raw"] for item in scores.values()), default=0.0)
    normalized = {
        code: round(item["raw"] / maximum, 4) if maximum > 0 else 0.0
        for code, item in scores.items()
    }
    ranked = sorted(scores.items(), key=lambda item: item[1]["raw"], reverse=True)
    primary_code, primary = ranked[0] if ranked else ("unknown", {"raw": 0, "matches": []})
    if primary["raw"] < 2:
        primary_code = "unknown"
    primary_confidence = round(min(0.99, primary["raw"] / (primary["raw"] + 6.0)), 4) if primary["raw"] else 0.0

    payload = {
        "primary": primary_code,
        "primary_name": ARCHETYPES.get(primary_code, {}).get("name", "Unknown"),
        "confidence": primary_confidence,
        "scores": {
            code: {
                "name": spec["name"],
                "raw": round(item["raw"], 3),
                "normalized": normalized[code],
                "matches": item["matches"],
            }
            for code, spec in ARCHETYPES.items()
            for item in [scores[code]]
        },
        "secondary": [
            {"archetype": code, "name": ARCHETYPES[code]["name"], "score": round(item["raw"], 3)}
            for code, item in ranked[1:4]
            if item["raw"] > 0
        ],
        "contracts": contracts,
        "files": files,
        "tokens": len(combined_words),
    }
    if include_invariants:
        package = list(GENERIC_INVARIANTS)
        package.extend(ARCHETYPE_INVARIANTS.get(primary_code, []))
        payload["invariants"] = package
    return payload


def _pretty(result: dict[str, Any]) -> str:
    lines = [
        f"archetype: {result['primary_name']} ({result['primary']})",
        f"confidence: {result['confidence']:.2%}",
        f"contracts: {', '.join(result['contracts']) or 'none'}",
        "scores:",
    ]
    for code, item in sorted(result["scores"].items(), key=lambda pair: pair[1]["raw"], reverse=True):
        if item["raw"] > 0:
            lines.append(f"  {code:28} {item['raw']:7.2f}  {', '.join(item['matches'][:4])}")
    if result.get("invariants"):
        lines.append("invariants:")
        for invariant in result["invariants"]:
            lines.append(f"  - [{invariant['class']}] {invariant['statement']}")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Classify a Solidity repository into a Centurion archetype")
    parser.add_argument("path")
    parser.add_argument("--extra-text", default="")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--no-invariants", action="store_true")
    args = parser.parse_args()
    result = classify_vertical(args.path, args.extra_text, include_invariants=not args.no_invariants)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(_pretty(result), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
