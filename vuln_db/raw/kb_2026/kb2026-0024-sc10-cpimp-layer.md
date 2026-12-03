---
id: "KB26-0024"
title: "Hidden CPIMP proxy layer"
category: "OWASP SC10 Proxy & Upgradeability"
vertical: "proxy"
severity: "High"
tags: ["CPIMP", "middleware", "delegatecall"]
immunefi: "Smart Contract - Upgradeability"
c4: "proxy"
sherlock: "Upgradeability"
---

# Hidden CPIMP proxy layer

## Суть

Между proxy и implementation спрятан дополнительный слой, который не входит в проверку storage layout.

## Корневая причина

Аудит сравнивает только конечную implementation, но delegatecall идёт через промежуточный контракт.

## Антипаттерн

```solidity
Proxy -> HiddenMiddleware -> Implementation
// middleware has its own storage
```

## Метод детекции

Строить полный delegatecall graph; проверять каждый слой на layout/initializer.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Upgradeability
- **Code4rena:** proxy
- **Sherlock:** Upgradeability
