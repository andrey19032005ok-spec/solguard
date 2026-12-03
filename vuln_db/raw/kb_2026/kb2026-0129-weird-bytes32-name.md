---
id: "KB26-0129"
title: "bytes32 name/symbol (MKR)"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# bytes32 name/symbol (MKR)

## Суть

name/symbol возвращают bytes32, а не string; декодирование ревертит.

## Корневая причина

Нет try/catch/ABI check.

## Антипаттерн

```solidity
string(token.name());
```

## Метод детекции

Искать name/symbol; использовать bytes32 fallback.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
