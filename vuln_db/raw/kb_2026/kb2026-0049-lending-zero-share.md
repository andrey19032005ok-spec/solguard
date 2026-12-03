---
id: "KB26-0049"
title: "Zero-share free withdrawal"
category: "Lending / ERC-4626 / Stablecoin"
vertical: "lending"
severity: "Critical"
tags: ["zero-share", "withdraw", "rounding"]
immunefi: "Smart Contract - Lending"
c4: "lending"
sherlock: "Lending"
---

# Zero-share free withdrawal

## Суть

withdraw(1) сжигает 0 shares при totalAssets > totalShares и выводит стоимость бесплатно.

## Корневая причина

Округление shares вниз без require(shares > 0) и minSharesOut.

## Антипаттерн

```solidity
uint256 shares = assets * totalSupply / totalAssets; // can be 0
```

## Метод детекции

Искать withdraw/redeem с shares==0; проверять roundUp для burn.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Lending
- **Code4rena:** lending
- **Sherlock:** Lending
