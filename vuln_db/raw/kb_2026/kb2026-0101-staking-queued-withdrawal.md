---
id: "KB26-0101"
title: "Withdrawal queued before slashing"
category: "Staking / Restaking / DAO / Bridge"
vertical: "staking"
severity: "High"
tags: []
immunefi: "Smart Contract - Staking"
c4: "staking"
sherlock: "Staking"
---

# Withdrawal queued before slashing

## Суть

Сумма фиксируется в очереди до слэшинга; пользователь избегает потерь.

## Корневая причина

Нет пересчёта очереди.

## Антипаттерн

```solidity
queue.push(amount); // slash later
```

## Метод детекции

Моделировать slash после queue; проверять pro-rata.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Staking
- **Code4rena:** staking
- **Sherlock:** Staking
