---
id: "KB26-0053"
title: "Borrow limit overwritten during portfolio iteration"
category: "Lending / ERC-4626 / Stablecoin"
vertical: "lending"
severity: "High"
tags: ["borrow limit", "iteration", "portfolio"]
immunefi: "Smart Contract - Lending"
c4: "lending"
sherlock: "Lending"
---

# Borrow limit overwritten during portfolio iteration

## Суть

Лимит займа перезаписывается на каждой итерации портфеля, а не аккумулируется/минимизируется.

## Корневая причина

Нет sum/min и проверки порядка активов.

## Антипаттерн

```solidity
for (asset in assets) limit = compute(asset); // overwrite
```

## Метод детекции

Искать присваивание limit в цикле; проверять order independence.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Lending
- **Code4rena:** lending
- **Sherlock:** Lending
