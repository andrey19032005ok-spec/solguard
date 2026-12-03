---
id: "KB26-0063"
title: "Mark vs settlement price gap in health"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Mark vs settlement price gap in health

## Суть

Health check использует mark, а расчёт — settlement price; разрыв создаёт bad debt.

## Корневая причина

Нет единой цены для всех путей.

## Антипаттерн

```solidity
health(markPrice); settle(settlementPrice);
```

## Метод детекции

Сравнивать цены в open/liquidate/settle; моделировать гэп.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
