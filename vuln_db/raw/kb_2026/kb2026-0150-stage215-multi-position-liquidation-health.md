---
id: "KB26-0150"
title: "Multi-position partial liquidation health and write-off accounting"
category: "Lending / ERC-4626 / Stablecoin"
vertical: "lending"
severity: "High"
tags: ["collateralFactor", "borrowFactor", "maxBonus", "writeOffDebt"]
immunefi: "Smart Contract - Lending"
c4: "lending"
sherlock: "Lending"
---

# Multi-position partial liquidation health and write-off accounting

## Суть

Portfolio health should not deteriorate after a valid partial liquidation when positions combine different collateral factors or borrow factors.

## Корневая причина

Liquidation health is evaluated asset-by-asset while maxBonus, multi-step execution, or writeOffDebt changes portfolio-level accounting.

## Антипаттерн

```solidity
// Assert healthAfter >= healthBefore for a valid partial liquidation.
```

## Метод детекции

Review multi-collateral and multi-debt portfolios, healthFactor before/after partial liquidation, maxBonus bounds and writeOffDebt against the specification.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Lending
- **Code4rena:** lending
- **Sherlock:** Lending
