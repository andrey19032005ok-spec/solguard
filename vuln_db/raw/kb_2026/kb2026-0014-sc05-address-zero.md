---
id: "KB26-0014"
title: "Missing address(0)/token pair validation"
category: "OWASP SC05 Input Validation"
vertical: "cross-cutting"
severity: "Medium"
tags: ["MonoX", "address(0)", "duplicate"]
immunefi: "Smart Contract - Input Validation"
c4: "input-validation"
sherlock: "Input Validation"
---

# Missing address(0)/token pair validation

## Суть

Нулевой адрес, одинаковые tokenIn/tokenOut или дубликаты в массиве ломают accounting и позволяют обойти проверку.

## Корневая причина

Функция не валидирует границы домена; ошибки всплывают позже в khôngожидаемом месте.

## Антипаттерн

```solidity
function swap(address tokenIn, address tokenOut, uint256 amount) external {
    // no tokenIn != tokenOut, no address(0)
}
```

## Метод детекции

Искать внешние параметры без require; проверять массивы на дубликаты, суммы и лимиты.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Input Validation
- **Code4rena:** input-validation
- **Sherlock:** Input Validation
