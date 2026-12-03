---
id: "KB26-0106"
title: "Infinite lockMultiplier"
category: "Staking / Restaking / DAO / Bridge"
vertical: "staking"
severity: "High"
tags: []
immunefi: "Smart Contract - Staking"
c4: "staking"
sherlock: "Staking"
---

# Infinite lockMultiplier

## Суть

lockMultiplier растёт бесконечно и запирает средства.

## Корневая причина

Нет cap/overflow.

## Антипаттерн

```solidity
multiplier = multiplier * bonus / 1e18;
```

## Метод детекции

Фаззить длительность; проверять cap.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Staking
- **Code4rena:** staking
- **Sherlock:** Staking
