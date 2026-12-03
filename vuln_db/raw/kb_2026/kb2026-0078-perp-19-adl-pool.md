---
id: "KB26-0078"
title: "ADL only over one pool"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# ADL only over one pool

## Суть

ADL применяется к одному пулу вместо всей позиции.

## Корневая причина

Нет агрегации по всем рынкам.

## Антипаттерн

```solidity
adl(poolId);
```

## Метод детекции

Проверять ADL по всем ногам/пулам.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
