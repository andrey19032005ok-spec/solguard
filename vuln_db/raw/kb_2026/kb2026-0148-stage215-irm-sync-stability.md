---
id: "KB26-0148"
title: "State / IRM ping-pong and fixed-time debt stability"
category: "Lending / ERC-4626 / Stablecoin"
vertical: "lending"
severity: "High"
tags: ["IRM", "syncAccount", "totalDebt", "idleLiquidity"]
immunefi: "Smart Contract - Lending"
c4: "lending"
sherlock: "Lending"
---

# State / IRM ping-pong and fixed-time debt stability

## Суть

Synchronization and rate-mode transitions should be idempotent at a fixed timestamp; total debt and unrelated LP idle liquidity must remain consistent.

## Корневая причина

Repeated state synchronization can apply the same accounting delta more than once or mutate another LP's liquidity snapshot.

## Антипаттерн

```solidity
// Fixed-time state transition must preserve debt and LP liquidity invariants.
```

## Метод детекции

Review syncAccount, rate-mode transitions, accrueInterest and updateState against totalDebt and per-LP idleLiquidity at an unchanged timestamp.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Lending
- **Code4rena:** lending
- **Sherlock:** Lending
