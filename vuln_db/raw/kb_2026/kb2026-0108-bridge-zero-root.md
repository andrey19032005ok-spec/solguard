---
id: "KB26-0108"
title: "Zero/empty merkle root"
category: "Bridge"
vertical: "bridge"
severity: "High"
tags: []
immunefi: "Smart Contract - Bridge"
c4: "bridge"
sherlock: "Bridge"
---

# Zero/empty merkle root

## Суть

Нулевой корень принимает любой proof.

## Корневая причина

Нет проверки root != 0.

## Антипаттерн

```solidity
require(proof.verify(root, leaf)); // root == 0
```

## Метод детекции

Искать root==0; фаззить empty proof.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Bridge
- **Code4rena:** bridge
- **Sherlock:** Bridge
