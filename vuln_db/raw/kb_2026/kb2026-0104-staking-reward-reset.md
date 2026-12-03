---
id: "KB26-0104"
title: "rewardClaimed reset by micro-deposit"
category: "Staking / Restaking / DAO / Bridge"
vertical: "staking"
severity: "High"
tags: []
immunefi: "Smart Contract - Staking"
c4: "staking"
sherlock: "Staking"
---

# rewardClaimed reset by micro-deposit

## Суть

Микро-депозит сбрасывает rewardClaimed и позволяет повторно забрать награды (Dream Health Chain).

## Корневая причина

Нет per-user checkpoint/accumulator.

## Антипаттерн

```solidity
rewardClaimed[user] = 0; // on deposit
```

## Метод детекции

Фаззить deposit 1 wei между claim.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Staking
- **Code4rena:** staking
- **Sherlock:** Staking
