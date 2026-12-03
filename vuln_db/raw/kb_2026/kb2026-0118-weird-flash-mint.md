---
id: "KB26-0118"
title: "Flash-mintable uint256.max"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# Flash-mintable uint256.max

## Суть

Flash mint раздувает баланс в одной транзакции.

## Корневая причина

Нет snapshot/TWAP.

## Антипаттерн

```solidity
token.flashMint(...); // balance max
```

## Метод детекции

Фаззить flashMint; проверять snapshot.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
