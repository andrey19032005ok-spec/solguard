---
id: "KB26-0100"
title: "Slashing not propagated to LRT accounting"
category: "Staking / Restaking / DAO / Bridge"
vertical: "staking"
severity: "High"
tags: []
immunefi: "Smart Contract - Staking"
c4: "staking"
sherlock: "Staking"
---

# Slashing not propagated to LRT accounting

## Суть

totalDeposited кэшируется и не синхронизируется с operatorShares после слэшинга (EigenLayer/Symbiotic).

## Корневая причина

Нет checkpoint/update при slash.

## Антипаттерн

```solidity
totalDeposited += deposit; // slash not applied
```

## Метод детекции

Сверять operatorShares/totalDeposited после slash.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Staking
- **Code4rena:** staking
- **Sherlock:** Staking
