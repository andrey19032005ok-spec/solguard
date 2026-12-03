---
id: "KB26-0026"
title: "4-byte selector collision"
category: "OWASP SC10 Proxy & Upgradeability"
vertical: "proxy"
severity: "Medium"
tags: ["selector", "collision", "fallback"]
immunefi: "Smart Contract - Upgradeability"
c4: "proxy"
sherlock: "Upgradeability"
---

# 4-byte selector collision

## Суть

Разные функции с одинаковым selector приводят к вызову не той логики через proxy/fallback.

## Корневая причина

Нет проверки selector collision при генерации интерфейсов/апгрейде.

## Антипаттерн

```solidity
bytes4(keccak256("transfer(address,uint256)")) == bytes4(...)
```

## Метод детекции

Сравнивать selector'ы всех external функций; искать fallback dispatch по selector.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Upgradeability
- **Code4rena:** proxy
- **Sherlock:** Upgradeability
