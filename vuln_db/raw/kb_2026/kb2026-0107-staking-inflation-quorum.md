---
id: "KB26-0107"
title: "Inflationary mint to capture quorum"
category: "Staking / Restaking / DAO / Bridge"
vertical: "staking"
severity: "High"
tags: []
immunefi: "Smart Contract - Staking"
c4: "staking"
sherlock: "Staking"
---

# Inflationary mint to capture quorum

## Суть

Минт перед голосованием захватывает кворум (Internet Token).

## Корневая причина

Нет snapshot/timelock.

## Антипаттерн

```solidity
mint(attacker, huge); propose();
```

## Метод детекции

Проверять snapshot и mint cap.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Staking
- **Code4rena:** staking
- **Sherlock:** Staking
