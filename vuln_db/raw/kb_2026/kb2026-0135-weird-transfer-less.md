---
id: "KB26-0135"
title: "Transfer less than amount at uint256.max (cUSDCv3)"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# Transfer less than amount at uint256.max (cUSDCv3)

## Суть

При max-сумме переводится меньше; accounting завышен.

## Корневая причина

Нет balance delta.

## Антипаттерн

```solidity
token.transferFrom(user, this, type(uint256).max);
```

## Метод детекции

Фаззить max; сверять delta.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
