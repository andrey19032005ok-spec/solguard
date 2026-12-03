---
id: "KB26-0054"
title: "Hardcoded $1 for yield-bearing stablecoins"
category: "Lending / ERC-4626 / Stablecoin"
vertical: "lending"
severity: "Critical"
tags: ["stablecoin", "depeg", "USD0++"]
immunefi: "Smart Contract - Lending"
c4: "lending"
sherlock: "Lending"
---

# Hardcoded $1 for yield-bearing stablecoins

## Суть

Доходный/депегнутый стейблкоин оценивается ровно в $1 (Stream, Elixir deUSD, Usual USD0++).

## Корневая причина

Нет рыночного оракула, depeg-проверки и дисконта.

## Антипаттерн

```solidity
price = 1e18; // for USD0++/deUSD
```

## Метод детекции

Искать hardcoded 1e18 для stablecoin; проверять oracle/peg/deviation.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Lending
- **Code4rena:** lending
- **Sherlock:** Lending
