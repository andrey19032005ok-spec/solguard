---
id: "KB26-0103"
title: "Validator ID gaps after burn"
category: "Staking / Restaking / DAO / Bridge"
vertical: "staking"
severity: "High"
tags: []
immunefi: "Smart Contract - Staking"
c4: "staking"
sherlock: "Staking"
---

# Validator ID gaps after burn

## Суть

for (i=1; i<=totalSupply; i++) ломается после burn в середине списка.

## Корневая причина

ID как индекс массива.

## Антипаттерн

```solidity
for (uint i=1; i<=totalSupply; i++) { ... }
```

## Метод детекции

Фаззить burn; проверять enumerable set.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Staking
- **Code4rena:** staking
- **Sherlock:** Staking
