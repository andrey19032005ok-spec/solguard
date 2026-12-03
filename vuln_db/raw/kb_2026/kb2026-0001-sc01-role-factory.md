---
id: "KB26-0001"
title: "Missing role and factory authorization"
category: "OWASP SC01 Access Control"
vertical: "cross-cutting"
severity: "Critical"
tags: ["access-control", "factory", "solver"]
immunefi: "Smart Contract - Access Control"
c4: "access-control"
sherlock: "Access Control"
---

# Missing role and factory authorization

## Суть

Отсутствуют проверки ролей, фабрик или владельца в административных путях; атакующий подменяет solver, implementation или owner.

## Корневая причина

Код доверяет имени функции/контракту, но не проверяет msg.sender и происхождение адреса.

## Антипаттерн

```solidity
function setSolver(address solver) external {
    // no onlyOwner
    this.solver = solver;
}
```

## Метод детекции

Искать external/public setters без auth, factory callbacks без msg.sender, delegatecall/upgrade через произвольный target.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Access Control
- **Code4rena:** access-control
- **Sherlock:** Access Control
