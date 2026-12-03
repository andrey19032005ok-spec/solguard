---
id: "KB26-0138"
title: "Extra payable value"
category: "ERC-20 Edge Case"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - ERC-20 Edge Case"
c4: "erc20-edge-case"
sherlock: "ERC-20 Edge Case"
---

# Extra payable value

## Суть

Функция принимает msg.value без учёта/возврата; ETH застревает.

## Корневая причина

Нет payable check/refund.

## Антипаттерн

```solidity
function deposit() external payable { ... } // msg.value unaccounted
```

## Метод детекции

Искать payable без msg.value.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - ERC-20 Edge Case
- **Code4rena:** erc20-edge-case
- **Sherlock:** ERC-20 Edge Case
