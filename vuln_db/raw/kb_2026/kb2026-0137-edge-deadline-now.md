---
id: "KB26-0137"
title: "Deadline == block.timestamp"
category: "ERC-20 Edge Case"
vertical: "cross-cutting"
severity: "High"
tags: []
immunefi: "Smart Contract - ERC-20 Edge Case"
c4: "erc20-edge-case"
sherlock: "ERC-20 Edge Case"
---

# Deadline == block.timestamp

## Суть

Подпись/ордер с deadline == block.timestamp исполняется только в том же блоке или уже просрочен.

## Корневая причина

Нет margin.

## Антипаттерн

```solidity
deadline = block.timestamp;
```

## Метод детекции

Проверять границы deadline; фаззить now/now+1.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - ERC-20 Edge Case
- **Code4rena:** erc20-edge-case
- **Sherlock:** ERC-20 Edge Case
