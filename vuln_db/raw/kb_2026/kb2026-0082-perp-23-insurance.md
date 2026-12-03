---
id: "KB26-0082"
title: "Insurance payout without solvency check"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Insurance payout without solvency check

## Суть

Выплата страхового фонда без проверки платёжеспособности.

## Корневая причина

Нет баланса фонда/лимита.

## Антипаттерн

```solidity
insurance.pay(amount);
```

## Метод детекции

Проверять balance >= payout и очередь.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
