---
id: "KB26-0060"
title: "Unsigned oracle exponent/fields"
category: "Perp DEX / Derivatives"
vertical: "perp"
severity: "High"
tags: []
immunefi: "Smart Contract - Perpetuals"
c4: "perpetuals"
sherlock: "Perpetuals"
---

# Unsigned oracle exponent/fields

## Суть

Пакет оракула не подписывает exponent/поля, атакующий меняет масштаб цены.

## Корневая причина

Подпись покрывает только цену, но не метаданные.

## Антипаттерн

```solidity
verify(payload.price); use(payload.exponent);
```

## Метод детекции

Сверять подписанные поля с используемыми; EIP-712 struct.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Perpetuals
- **Code4rena:** perpetuals
- **Sherlock:** Perpetuals
