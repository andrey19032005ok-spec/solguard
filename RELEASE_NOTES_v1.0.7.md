# SolGuard v1.0.7

**Дата:** 7 декабря 2026
**Тема:** Stage 15.1 — семантическая карта поверхности атаки.

---

## Что нового

### CLI `solguard surface`

```bash
solguard surface <path> --format json
solguard surface <path> --contract Vault --format markdown
```

Карта строится поверх уже существующей семантической модели workspace, без
повторного парсинга и без зависимости от findings 28 детекторов:

- **State mutation matrix** — для каждой mutable state-переменной readers,
  writers, visibility, модификаторы, прямые записи и записи через
  internal-цепочку;
- **аномалия `unprotected_writer`** — переменную пишет auth-функция, но есть
  хотя бы одна external/public функция-писатель без проверки доступа;
- **Value flow & external boundaries** — payable-функции, low-level calls,
  delegatecall/staticcall, transfer/transferFrom/mint/burn, user-controlled
  targets и taint-сводки;
- **Access control matrix** — привилегированные функции по ролям/модификаторам,
  inline `msg.sender` проверки и сеттеры без видимых sanity checks;
- **Markdown-режим** — читаемая сводка для аудитора.

### MCP `solguard_attack_surface`

Девятый инструмент MCP принимает `path` и опциональный `contract`, возвращает
тот же компактный JSON. Работает на протоколах, где базовые детекторы дают
`0 findings`, и готовит вход для Stage 16 (гипотезы и инварианты).

---

## Проверки

| Проверка | Результат |
| --- | --- |
| Rust unit/integration | все suites зелёные |
| `cargo fmt --check` | clean |
| `cargo clippy --all-targets -- -D warnings` | clean |
| Python pytest | **54 passed** |
| Exploit corpus | **6/6 static**, **6/6 confirmed**, **0 safe FP** |
| Surface fixtures | наследование, internal-via, auth-аномалия, interfaces |

---

## Ограничения

- `setters_missing_sanity_checks` — явно помеченная эвристика, не доказательство
  уязвимости.
- `unprotected_writer` срабатывает только если у переменной уже есть хотя бы
  один auth-писатель; иначе это не аномалия.
- Top-level карта включает concrete-контракты; abstract/interface исключены,
  но их state и функции учитываются через наследование.
- Stage 15.2 (Foundry Test-Harvester) в этот релиз **не входит**.

---

## Установка

Linux:

```bash
curl -L -o solguard.tgz \
  https://github.com/andrey19032005ok-spec/solguard/releases/download/v1.0.7/solguard-1.0.7-x86_64-unknown-linux-musl.tar.gz
tar -xzf solguard.tgz
chmod +x solguard
./solguard --version   # solguard 1.0.7
```

Проверка surface:

```bash
solguard surface . --format json
solguard surface . --contract Vault --format markdown
```
