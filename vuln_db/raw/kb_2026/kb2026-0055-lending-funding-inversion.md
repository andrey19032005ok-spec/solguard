---
id: "KB26-0055"
title: "Funding inversion and recursive tick lock"
category: "Lending / ERC-4626 / Stablecoin"
vertical: "lending"
severity: "High"
tags: ["f(x)", "liquidation", "funding"]
immunefi: "Smart Contract - Lending"
c4: "lending"
sherlock: "Lending"
---

# Funding inversion and recursive tick lock

## Суть

Частичная ликвидация на 1–2 wei блокирует тики рекурсивно; знак фандинга инвертирован.

## Корневая причина

Нет минимального размера ликвидации и защиты от рекурсии/пыли.

## Антипаттерн

```solidity
liquidate(position, 1 wei); // re-enters tick loop
```

## Метод детекции

Фаззить 1–2 wei, проверять minLiquidation и глубину рекурсии.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Lending
- **Code4rena:** lending
- **Sherlock:** Lending
