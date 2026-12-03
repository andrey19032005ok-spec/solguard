---
id: "KB26-0051"
title: "Missing accrueInterest before state mutation"
category: "Lending / ERC-4626 / Stablecoin"
vertical: "lending"
severity: "Critical"
tags: ["Hundred", "accrueInterest", "donation"]
immunefi: "Smart Contract - Lending"
c4: "lending"
sherlock: "Lending"
---

# Missing accrueInterest before state mutation

## Суть

Донат/операция меняет резервы до accrueInterest; проценты и индексы считаются от устаревшего состояния (Hundred).

## Корневая причина

Нет accrueInterest в начале mutating entrypoint.

## Антипаттерн

```solidity
function deposit() external { totalAssets += amount; accrueInterest(); }
```

## Метод детекции

Искать deposit/borrow/liquidate без accrue; проверять порядок.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Lending
- **Code4rena:** lending
- **Sherlock:** Lending
