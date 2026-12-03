---
id: "KB26-0134"
title: "Unusual permit/view trap (stETH)"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# Unusual permit/view trap (stETH)

## Суть

permit/view ведёт себя нестандартно; staticcall/read ревертит.

## Корневая причина

Нет try/catch.

## Антипаттерн

```solidity
token.permit(...); token.balanceOf(...);
```

## Метод детекции

Фаззить view/permit; оборачивать в try.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
