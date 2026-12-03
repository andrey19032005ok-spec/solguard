---
id: "KB26-0013"
title: "Flash-loanable balanceOf pricing"
category: "OWASP SC04 Flash Loan Attacks"
vertical: "lending"
severity: "Critical"
tags: ["flash-loan", "balanceOf", "snapshot"]
immunefi: "Smart Contract - Flash Loan"
c4: "flash-loan"
sherlock: "Flash Loan"
---

# Flash-loanable balanceOf pricing

## Суть

Цена доли, голос или collateral считается от мгновенного token.balanceOf(address(this)) без снапшота.

## Корневая причина

Баланс можно увеличить flash loan/донатом в одной транзакции; нет TWAP/checkpoint.

## Антипаттерн

```solidity
uint256 price = token.balanceOf(address(this)) * 1e18 / totalSupply;
```

## Метод детекции

Искать balanceOf(address(this)) в pricing/voting; проверять snapshot, TWAP, minimum holding period.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Flash Loan
- **Code4rena:** flash-loan
- **Sherlock:** Flash Loan
