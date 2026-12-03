---
id: "KB26-0072"
title: "Initial margin only on open"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Initial margin only on open

## Суть

При увеличении позиции initialMargin не пересчитывается.

## Корневая причина

Проверка только в open.

## Антипаттерн

```solidity
if (isOpen) checkInitialMargin();
```

## Метод детекции

Фаззить increase; проверять margin после каждого изменения.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
