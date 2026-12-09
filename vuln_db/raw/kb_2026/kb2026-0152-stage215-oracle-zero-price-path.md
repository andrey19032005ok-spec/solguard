---
id: "KB26-0152"
title: "Oracle zero-price path and debt-preservation invariant"
category: "OWASP SC03 Price Oracle Manipulation"
vertical: "lending"
severity: "High"
tags: ["zero-price", "VaultSharePriceNode", "ERC-4626", "Chainlink"]
immunefi: "Smart Contract - Price Manipulation"
c4: "oracle-manipulation"
sherlock: "Oracle Manipulation"
---

# Oracle zero-price path and debt-preservation invariant

## Суть

A zero price from a realistic on-chain source must not silently erase debt or bypass collateral requirements; distinguish this from an external feed returning zero alone.

## Корневая причина

Share-price nodes, empty ERC-4626 vaults, or non-positive aggregator answers coerced to zero are treated as impossible and skip downstream accounting checks.

## Антипаттерн

```solidity
// Preserve debt and collateral checks when a price source can produce zero.
```

## Метод детекции

Inspect on-chain zero-price reachability, empty-vault conversion and answer <= 0 handling; verify debt, health and collateral invariants remain enforced.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Price Manipulation
- **Code4rena:** oracle-manipulation
- **Sherlock:** Oracle Manipulation
