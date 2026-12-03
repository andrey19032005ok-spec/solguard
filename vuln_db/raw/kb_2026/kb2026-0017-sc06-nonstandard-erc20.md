---
id: "KB26-0017"
title: "Non-standard ERC-20 return values"
category: "OWASP SC06 Unchecked External Calls"
vertical: "cross-cutting"
severity: "High"
tags: ["ZRX", "EURS", "SafeERC20"]
immunefi: "Smart Contract - Unchecked External Call"
c4: "unchecked-call"
sherlock: "Unchecked External Call"
---

# Non-standard ERC-20 return values

## Суть

Токены без bool или возвращающие false (ZRX, EURS) ломают transfer/transferFrom без SafeERC20.

## Корневая причина

Код предполагает стандартный bool-return и не проверяет returndata/код.

## Антипаттерн

```solidity
require(token.transfer(to, amount)); // reverts on no-return tokens
```

## Метод детекции

Искать IERC20.transfer/transferFrom без SafeERC20; проверять поддержку no-return/false.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Unchecked External Call
- **Code4rena:** unchecked-call
- **Sherlock:** Unchecked External Call
