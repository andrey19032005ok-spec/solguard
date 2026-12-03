---
id: "KB26-0005"
title: "Classic reentrancy"
category: "OWASP SC08 Reentrancy"
vertical: "cross-cutting"
severity: "Critical"
tags: ["GMX", "CEI", "nonReentrant"]
immunefi: "Smart Contract - Reentrancy"
c4: "reentrancy"
sherlock: "Reentrancy"
---

# Classic reentrancy

## Суть

Внешний вызов происходит до обновления баланса/учётных переменных; повторный вход использует старое состояние.

## Корневая причина

Нарушен checks-effects-interactions; нет nonReentrant.

## Антипаттерн

```solidity
function withdraw(uint256 amount) external {
    require(balances[msg.sender] >= amount);
    msg.sender.call{value: amount}("");
    balances[msg.sender] -= amount;
}
```

## Метод детекции

Искать state write после external call в одном теле и в call graph; проверять CEI и lock.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Reentrancy
- **Code4rena:** reentrancy
- **Sherlock:** Reentrancy
