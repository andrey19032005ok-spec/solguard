---
id: "KB26-0052"
title: "Collateral seizure without final health check"
category: "Lending / ERC-4626 / Stablecoin"
vertical: "lending"
severity: "Critical"
tags: ["Euler", "health", "bad debt"]
immunefi: "Smart Contract - Lending"
c4: "lending"
sherlock: "Lending"
---

# Collateral seizure without final health check

## Суть

Euler donateToReserves/ликвидация списывает залог без финального checkHealth, оставляя bad debt.

## Корневая причина

Нет пересчёта health после каждого изменения и проверки solvency.

## Антипаттерн

```solidity
collateral -= amount; // no checkHealth()
```

## Метод детекции

Искать изменения collateral/debt без health check; моделировать каскад.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Lending
- **Code4rena:** lending
- **Sherlock:** Lending
