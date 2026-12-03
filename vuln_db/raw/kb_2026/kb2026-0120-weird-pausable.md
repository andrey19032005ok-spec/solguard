---
id: "KB26-0120"
title: "Pausable token"
category: "Weird ERC-20"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - Weird ERC-20"
c4: "weird-erc20"
sherlock: "Weird ERC-20"
---

# Pausable token

## Суть

Пауза блокирует вывод/ликвидацию.

## Корневая причина

Нет pause-aware emergency path.

## Антипаттерн

```solidity
token.transfer(...); // paused
```

## Метод детекции

Фаззить pause; проверять queue.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Weird ERC-20
- **Code4rena:** weird-erc20
- **Sherlock:** Weird ERC-20
