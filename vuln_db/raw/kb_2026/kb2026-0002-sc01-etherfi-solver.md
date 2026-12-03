---
id: "KB26-0002"
title: "Solver substitution in liquid atomic queue callback"
category: "OWASP SC01 Access Control"
vertical: "intent"
severity: "Critical"
tags: ["ether.fi", "atomic-queue", "solver"]
immunefi: "Smart Contract - Access Control"
c4: "access-control"
sherlock: "Access Control"
---

# Solver substitution in liquid atomic queue callback

## Суть

Коллбэк queue принимает произвольного solver и позволяет подменить исполнителя/получателя без привязки к исходному ордеру.

## Корневая причина

Callback не проверяет, что solver и order hash соответствуют зафиксированному intent.

## Антипаттерн

```solidity
function solve(bytes32 orderId, address solver) external {
    orders[orderId].solver = solver; // no auth/binding
}
```

## Метод детекции

Сопоставлять callback-параметры с order hash, solver allowlist и msg.sender; искать запись solver без require.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Access Control
- **Code4rena:** access-control
- **Sherlock:** Access Control
