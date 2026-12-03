---
id: "KB26-0079"
title: "Global PnL cap instead of position threshold"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Global PnL cap instead of position threshold

## Суть

Читается общий PnL-кап вместо собственного порога позиции.

## Корневая причина

Нет per-account threshold.

## Антипаттерн

```solidity
if (globalPnl > cap) ...
```

## Метод детекции

Сравнивать global/position caps; фаззить одного пользователя.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
