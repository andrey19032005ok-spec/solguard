---
id: "KB26-0007"
title: "Cross-contract reentrancy"
category: "OWASP SC08 Reentrancy"
vertical: "cross-cutting"
severity: "Critical"
tags: ["cross-contract", "callback"]
immunefi: "Smart Contract - Reentrancy"
c4: "reentrancy"
sherlock: "Reentrancy"
---

# Cross-contract reentrancy

## Суть

Контракт A читает состояние B во время callback из B, когда B ещё не завершил обновление.

## Корневая причина

Нет синхронизации между контрактами; read-only view считается безопасным без проверки lock.

## Антипаттерн

```solidity
// Vault reads strategy.price() inside token callback
price = strategy.price();
```

## Метод детекции

Искать межконтрактные чтения в callback-путях и отсутствие lock/checkpoint в callee.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Reentrancy
- **Code4rena:** reentrancy
- **Sherlock:** Reentrancy
