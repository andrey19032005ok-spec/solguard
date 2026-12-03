---
id: "KB26-0041"
title: "Native currency double-counted as ERC-20"
category: "Spot DEX / Uniswap v4 Hooks"
vertical: "uniswap_v4_hook"
severity: "Critical"
tags: ["Celo", "POL", "zkSync", "native"]
immunefi: "Smart Contract - DEX"
c4: "dex"
sherlock: "DEX"
---

# Native currency double-counted as ERC-20

## Суть

На Celo/POL/zkSync нативная валюта имеет ERC-20 адрес (0x...1010/0x...800A); протокол учитывает её дважды.

## Корневая причина

Нет единого представления native/ERC20 и проверки sentinel-адресов.

## Антипаттерн

```solidity
if (currency.isAddressZero()) native += amount; else token.safeTransferFrom(...);
```

## Метод детекции

Искать address(0)/0x...1010/0x...800A в currency путях; проверять double accounting.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - DEX
- **Code4rena:** dex
- **Sherlock:** DEX
