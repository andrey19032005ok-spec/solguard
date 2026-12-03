---
id: "KB26-0085"
title: "Stop-loss fails at price == trigger"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Stop-loss fails at price == trigger

## Суть

При гэпе stop-loss не срабатывает на равенстве.

## Корневая причина

Строгое неравенство вместо >=/<=.

## Антипаттерн

```solidity
if (price < trigger) execute();
```

## Метод детекции

Фаззить equality/1 wei; проверять границы.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
