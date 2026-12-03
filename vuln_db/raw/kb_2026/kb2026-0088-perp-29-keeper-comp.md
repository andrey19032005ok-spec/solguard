---
id: "KB26-0088"
title: "No keeper compensation on cancel/error"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# No keeper compensation on cancel/error

## Суть

Кипер не получает компенсацию при отмене/ошибке.

## Корневая причина

Нет fee/refund path.

## Антипаттерн

```solidity
cancel(); // no keeper fee
```

## Метод детекции

Проверять оплату во всех ветках.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
