---
id: "KB26-0050"
title: "ERC-4626 collateral without CAPO/kill-switch"
category: "Lending / ERC-4626 / Stablecoin"
vertical: "lending"
severity: "High"
tags: ["Venus", "wUSDM", "CAPO"]
immunefi: "Smart Contract - Lending"
c4: "lending"
sherlock: "Lending"
---

# ERC-4626 collateral without CAPO/kill-switch

## Суть

Доходный ERC-4626 принимается как залог по convertToAssets без CAPO и аварийного выключения (Venus wUSDM).

## Корневая причина

Нет ограничения роста цены, oracle circuit breaker и проверки ликвидности.

## Антипаттерн

```solidity
collateralValue = shares * vault.convertToAssets(1e18);
```

## Метод детекции

Искать ERC-4626 как collateral; требовать CAPO, лимиты и kill-switch.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Lending
- **Code4rena:** lending
- **Sherlock:** Lending
