---
id: "KB26-0069"
title: "Partial take-profit skips fee"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Partial take-profit skips fee

## Суть

Частичный TP не платит комиссию.

## Корневая причина

Ветка частичного закрытия обходит fee.

## Антипаттерн

```solidity
if (partial) { close(); return; } // no fee
```

## Метод детекции

Фаззить partial close; проверять fee во всех ветках.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
