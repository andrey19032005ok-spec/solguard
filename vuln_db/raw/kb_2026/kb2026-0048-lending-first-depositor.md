---
id: "KB26-0048"
title: "First-depositor ERC-4626 inflation"
category: "Lending / ERC-4626 / Stablecoin"
vertical: "lending"
severity: "Critical"
tags: ["ERC-4626", "inflation", "donation"]
immunefi: "Smart Contract - Lending"
c4: "lending"
sherlock: "Lending"
---

# First-depositor ERC-4626 inflation

## Суть

Первый вкладчик получает shares за 1 wei, донат раздувает pricePerShare и следующий депозит теряет средства.

## Корневая причина

Нет virtual offset/dead shares/minSharesOut.

## Антипаттерн

```solidity
shares = assets * totalSupply / totalAssets; // totalSupply == 0 path
```

## Метод детекции

Фаззить deposit(1) + donate; проверять virtual shares/assets, dead shares.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Lending
- **Code4rena:** lending
- **Sherlock:** Lending
