---
id: "KB26-0058"
title: "Cross-chain KYC state mismatch"
category: "RWA"
vertical: "bridge"
severity: "High"
tags: ["cross-chain", "KYC", "bridge"]
immunefi: "Smart Contract - RWA"
c4: "rwa"
sherlock: "RWA"
---

# Cross-chain KYC state mismatch

## Суть

bridgeOut прошёл KYC, bridgeIn — нет (или наоборот); статус расходится между цепями.

## Корневая причина

Нет единого источника истины и синхронизации статусов.

## Антипаттерн

```solidity
// chain A whitelisted, chain B mapping empty
```

## Метод детекции

Сравнивать KYC mappings на обеих цепях; проверять bridge message.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - RWA
- **Code4rena:** rwa
- **Sherlock:** RWA
