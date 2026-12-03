---
id: "KB26-0068"
title: "Fee collection resets funding checkpoint"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Fee collection resets funding checkpoint

## Суть

Списание комиссии сбрасывает чекпоинт фандинга, теряя накопленное.

## Корневая причина

Общий checkpoint для fee/funding.

## Антипаттерн

```solidity
lastFundingTime = now; // on fee collect
```

## Метод детекции

Искать общий timestamp; проверять раздельные checkpoint.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
