---
id: "KB26-0102"
title: "Duplicate BLS validator keys"
category: "Staking / Restaking / DAO / Bridge"
vertical: "staking"
severity: "High"
tags: []
immunefi: "Smart Contract - Staking"
c4: "staking"
sherlock: "Staking"
---

# Duplicate BLS validator keys

## Суть

Дубликаты BLS-ключей позволяют двойной учёт/подпись.

## Корневая причина

Нет set/unique проверки.

## Антипаттерн

```solidity
validators.push(key);
```

## Метод детекции

Проверять уникальность pubkey; фаззить duplicates.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Staking
- **Code4rena:** staking
- **Sherlock:** Staking
