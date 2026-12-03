---
id: "KB26-0022"
title: "Storage collision after inheritance/gap shift"
category: "OWASP SC10 Proxy & Upgradeability"
vertical: "proxy"
severity: "Critical"
tags: ["storage-collision", "ERC-7201", "__gap"]
immunefi: "Smart Contract - Upgradeability"
c4: "proxy"
sherlock: "Upgradeability"
---

# Storage collision after inheritance/gap shift

## Суть

Новое поле или base contract сдвигает слоты; proxy/implementation читают чужие значения.

## Корневая причина

Нет ERC-1967/ERC-7201 namespaced storage или __gap не уменьшен при добавлении полей.

## Антипаттерн

```solidity
contract V2 is V1 { uint256 newField; } // shifts all inherited slots
```

## Метод детекции

Сравнивать C3 layout двух версий; искать __gap mismatch, slot type change, удаление.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Upgradeability
- **Code4rena:** proxy
- **Sherlock:** Upgradeability
