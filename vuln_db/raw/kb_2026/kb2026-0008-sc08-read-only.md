---
id: "KB26-0008"
title: "Read-only reentrancy through a view price"
category: "OWASP SC08 Reentrancy"
vertical: "lending"
severity: "Critical"
tags: ["GMX", "Penpie", "read-only"]
immunefi: "Smart Contract - Reentrancy"
c4: "reentrancy"
sherlock: "Reentrancy"
---

# Read-only reentrancy through a view price

## Суть

View-функция (цена LP, share price, get_virtual_price) читается во время мутации состояния и возвращает временно искажённое значение.

## Корневая причина

View не проверяет reentrancy lock и не является атомарной с записью; внешний протокол использует её как оракул.

## Антипаттерн

```solidity
function price() external view returns (uint256) {
    return totalAssets * 1e18 / totalSupply; // totalSupply is mid-update
}
```

## Метод детекции

Искать view-оракулы, читающие totalSupply/балансы, и вызовы таких view из collateral/liquidation путей.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Reentrancy
- **Code4rena:** reentrancy
- **Sherlock:** Reentrancy
