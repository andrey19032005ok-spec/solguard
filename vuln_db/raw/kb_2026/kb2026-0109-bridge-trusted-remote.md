---
id: "KB26-0109"
title: "Missing srcChainId/trustedRemote"
category: "Bridge"
vertical: "bridge"
severity: "High"
tags: []
immunefi: "Smart Contract - Bridge"
c4: "bridge"
sherlock: "Bridge"
---

# Missing srcChainId/trustedRemote

## Суть

Сообщение с другой цепи/контракта принимается.

## Корневая причина

Нет проверки srcChainId/trustedRemote.

## Антипаттерн

```solidity
lzReceive(..., srcChainId, ...); // no trusted remote
```

## Метод детекции

Проверять endpoint/remote/chainId.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Bridge
- **Code4rena:** bridge
- **Sherlock:** Bridge
