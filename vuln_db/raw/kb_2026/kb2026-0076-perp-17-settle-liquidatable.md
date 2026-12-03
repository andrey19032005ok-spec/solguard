---
id: "KB26-0076"
title: "Settlement leaves account immediately liquidatable"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Settlement leaves account immediately liquidatable

## Суть

Сеттл ордера оставляет аккаунт с health ниже порога.

## Корневая причина

Нет post-settle health check.

## Антипаттерн

```solidity
settle(order); // no checkHealth()
```

## Метод детекции

Проверять health после settle; моделировать гэп.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
