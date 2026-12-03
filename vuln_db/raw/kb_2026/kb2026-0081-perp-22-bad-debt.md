---
id: "KB26-0081"
title: "Uninsured losses omitted from bad debt"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Uninsured losses omitted from bad debt

## Суть

Незастрахованные убытки не попадают в bad debt базу.

## Корневая причина

Нет полного waterfall.

## Антипаттерн

```solidity
badDebt += insuredLoss;
```

## Метод детекции

Сверять сумму убытков с insurance+LP.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
