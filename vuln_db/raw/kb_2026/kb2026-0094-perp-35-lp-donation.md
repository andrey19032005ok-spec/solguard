---
id: "KB26-0094"
title: "First-deposit donation in LP pool"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# First-deposit donation in LP pool

## Суть

Первый депозит LP можно раздуть донатом.

## Корневая причина

Нет virtual offset/dead shares.

## Антипаттерн

```solidity
shares = amount * totalSupply / totalAssets;
```

## Метод детекции

Фаззить donate после первого депозита.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
