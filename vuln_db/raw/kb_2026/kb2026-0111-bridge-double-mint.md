---
id: "KB26-0111"
title: "Double mint/replay on bridge"
category: "Bridge"
vertical: "bridge"
severity: "High"
tags: []
immunefi: "Smart Contract - Bridge"
c4: "bridge"
sherlock: "Bridge"
---

# Double mint/replay on bridge

## Суть

Повторное сообщение минтит второй раз; нет nonce/processed id.

## Корневая причина

Нет replay protection.

## Антипаттерн

```solidity
mint(to, amount); // no processed[msgId]
```

## Метод детекции

Искать processed mapping/nonce; фаззить replay.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Bridge
- **Code4rena:** bridge
- **Sherlock:** Bridge
