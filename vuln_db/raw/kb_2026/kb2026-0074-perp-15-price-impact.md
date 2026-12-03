---
id: "KB26-0074"
title: "Deferred price impact not reserved"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Deferred price impact not reserved

## Суть

Отложенный price impact не учитывается в марже/лимитах.

## Корневая причина

Нет pending impact reserve.

## Антипаттерн

```solidity
open(); // impact applied later
```

## Метод детекции

Моделировать очередь impact; проверять margin.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
