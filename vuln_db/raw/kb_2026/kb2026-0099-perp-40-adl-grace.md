---
id: "KB26-0099"
title: "ADL parameter change without grace"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# ADL parameter change without grace

## Суть

Смена параметров ADL без grace period.

## Корневая причина

Нет timelock.

## Антипаттерн

```solidity
setAdlParams(...);
```

## Метод детекции

Проверять timelock/событие.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
