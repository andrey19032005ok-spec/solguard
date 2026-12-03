---
id: "KB26-0004"
title: "Unrelated owner in transferFrom"
category: "OWASP SC01 Access Control"
vertical: "cross-cutting"
severity: "High"
tags: ["transferFrom", "allowance"]
immunefi: "Smart Contract - Access Control"
c4: "access-control"
sherlock: "Access Control"
---

# Unrelated owner in transferFrom

## Суть

Функция списывает токены с from, но проверяет не тот адрес владельца/allowance и позволяет распоряжаться чужим балансом.

## Корневая причина

Смешаны msg.sender, owner и from; allowance проверяется для неправильной пары.

## Антипаттерн

```solidity
function pull(address from, uint256 amount) external {
    token.transferFrom(from, address(this), amount); // no allowance/owner check
}
```

## Метод детекции

Сопоставлять from, msg.sender и allowance; искать transferFrom без проверки allowance или с owner вместо from.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Access Control
- **Code4rena:** access-control
- **Sherlock:** Access Control
