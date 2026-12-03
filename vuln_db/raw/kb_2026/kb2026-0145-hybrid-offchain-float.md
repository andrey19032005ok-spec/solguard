---
id: "KB26-0145"
title: "Off-chain float in keepers"
category: "Hybrid Vector"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Hybrid"
c4: "hybrid"
sherlock: "Hybrid"
---

# Off-chain float in keepers

## Суть

Киперы используют float и накапливают ошибки.

## Корневая причина

Нет integer/fixed-point.

## Антипаттерн

```solidity
p = float(x)/1e18;
```

## Метод детекции

Искать float в bot/keeper.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Hybrid
- **Code4rena:** hybrid
- **Sherlock:** Hybrid
