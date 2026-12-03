---
id: "KB26-0086"
title: "Take-profit report not bound to position"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Take-profit report not bound to position

## Суть

Отчёт TP не привязан к оценённой позиции.

## Корневая причина

Нет position id/hash.

## Антипаттерн

```solidity
report.tp = price; // no position id
```

## Метод детекции

Сверять position id и timestamp.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
