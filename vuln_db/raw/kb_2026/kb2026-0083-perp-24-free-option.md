---
id: "KB26-0083"
title: "Reverted order executed later at old price"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Reverted order executed later at old price

## Суть

Ревертящийся ордер исполняется позже по createdAtPrice — бесплатный опцион.

## Корневая причина

Нет expiry/reprice.

## Антипаттерн

```solidity
execute(order, order.createdAtPrice);
```

## Метод детекции

Фаззить revert/replay; проверять deadline и price.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
