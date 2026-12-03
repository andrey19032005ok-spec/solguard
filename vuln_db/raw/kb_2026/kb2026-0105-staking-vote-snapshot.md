---
id: "KB26-0105"
title: "Voting without snapshot"
category: "Staking / Restaking / DAO / Bridge"
vertical: "staking"
severity: "High"
tags: []
immunefi: "Smart Contract - Staking"
c4: "staking"
sherlock: "Staking"
---

# Voting without snapshot

## Суть

Голос считается по текущему балансу, а не снапшоту; flash loan/перенос захватывает кворум.

## Корневая причина

Нет snapshot/checkpoint.

## Антипаттерн

```solidity
votes = token.balanceOf(msg.sender);
```

## Метод детекции

Искать balanceOf в vote; требовать snapshot.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Staking
- **Code4rena:** staking
- **Sherlock:** Staking
