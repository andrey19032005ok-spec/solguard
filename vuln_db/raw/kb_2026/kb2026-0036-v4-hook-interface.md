---
id: "KB26-0036"
title: "Hook address/interface and UUPS remine mismatch"
category: "Spot DEX / Uniswap v4 Hooks"
vertical: "uniswap_v4_hook"
severity: "High"
tags: ["hooks", "UUPS", "interface"]
immunefi: "Smart Contract - DEX"
c4: "dex"
sherlock: "DEX"
---

# Hook address/interface and UUPS remine mismatch

## Суть

Хук реализует не те callbacks, что закодированы в адресе; апгрейд UUPS ломает permission bits.

## Корневая причина

Нет проверки supportsInterface/селекторов и перемайнинга после апгрейда.

## Антипаттерн

```solidity
// new implementation adds afterSwap but address bits unchanged
```

## Метод детекции

Сверять selector'ы и permission bits; запрещать UUPS-хуки без remine.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - DEX
- **Code4rena:** dex
- **Sherlock:** DEX
