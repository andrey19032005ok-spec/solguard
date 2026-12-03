---
id: "KB26-0056"
title: "Compromised off-chain issuer/signer"
category: "RWA"
vertical: "rwa"
severity: "Critical"
tags: ["StablR", "Zoth", "Ostium", "Curio"]
immunefi: "Smart Contract - RWA"
c4: "rwa"
sherlock: "RWA"
---

# Compromised off-chain issuer/signer

## Суть

Скомпрометированный ключ эмитента/подписанта минтит/переоценивает RWA без суточных капов и priceTimestamp.

## Корневая причина

Нет rate limit, multi-sig threshold и timestamp bound.

## Антипаттерн

```solidity
function mint(address to, uint256 amount) external onlyIssuer { ... }
```

## Метод детекции

Искать minter/pricer без cap/timelock/multi-sig; проверять priceTimestamp.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - RWA
- **Code4rena:** rwa
- **Sherlock:** RWA
