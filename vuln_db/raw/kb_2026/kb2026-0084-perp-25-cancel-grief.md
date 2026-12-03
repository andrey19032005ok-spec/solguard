---
id: "KB26-0084"
title: "Order cancellation griefed by callback"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Order cancellation griefed by callback

## Суть

Коллбэк/реверт блокирует отмену до движения цены.

## Корневая причина

Нет pull-based cancel/escape hatch.

## Антипаттерн

```solidity
cancel(order); // external callback reverts
```

## Метод детекции

Моделировать callback revert; проверять cancel liveness.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
