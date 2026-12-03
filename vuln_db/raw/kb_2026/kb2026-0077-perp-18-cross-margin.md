---
id: "KB26-0077"
title: "Cross-margin liquidation by parts"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Cross-margin liquidation by parts

## Суть

Кросс-маржинальная позиция ликвидируется по частям и оставляет риск.

## Корневая причина

Нет полного пересчёта портфеля.

## Антипаттерн

```solidity
liquidateOneMarket(market);
```

## Метод детекции

Требовать portfolio-level liquidation/health.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
