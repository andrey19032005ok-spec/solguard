---
id: "KB26-0080"
title: "ADL update stalls pending orders"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# ADL update stalls pending orders

## Суть

Обновление ADL блокирует ожидающие ордера.

## Корневая причина

Нет разделения очередей ADL/orders.

## Антипаттерн

```solidity
adl(); // cancels/awaiting orders
```

## Метод детекции

Фаззить ADL с pending orders; проверять liveness.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
