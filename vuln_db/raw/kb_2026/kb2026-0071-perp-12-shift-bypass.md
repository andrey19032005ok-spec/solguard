---
id: "KB26-0071"
title: "Fee bypass through shift path"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Fee bypass through shift path

## Суть

Альтернативный shift-путь не берёт комиссию.

## Корневая причина

Дублирование логики без общего fee helper.

## Антипаттерн

```solidity
shift(...); // no fee
```

## Метод детекции

Сравнивать все пути изменения позиции.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
