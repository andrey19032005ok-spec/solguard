---
id: "KB26-0025"
title: "Lost or unreachable upgrade function"
category: "OWASP SC10 Proxy & Upgradeability"
vertical: "proxy"
severity: "High"
tags: ["upgrade", "selector", "lost function"]
immunefi: "Smart Contract - Upgradeability"
c4: "proxy"
sherlock: "Upgradeability"
---

# Lost or unreachable upgrade function

## Суть

Функция апгрейда удалена/перекрыта selector'ом или спрятана за неверным modifier; протокол нельзя обновить или upgrade доступен не тому.

## Корневая причина

Наследование/селектор перекрывает upgradeTo, а auth-проверка привязана к неверному адресу.

## Антипаттерн

```solidity
function upgradeTo(address impl) external { /* no onlyOwner */ }
// or function upgradeTo(...) is shadowed
```

## Метод детекции

Проверять наличие auth на upgradeTo/upgradeToAndCall, selector collision и linearization override; тестировать upgrade-путь.

## Маппинг Immunefi / C4 / Sherlock

- **Immunefi:** Smart Contract - Upgradeability
- **Code4rena:** proxy
- **Sherlock:** Upgradeability
