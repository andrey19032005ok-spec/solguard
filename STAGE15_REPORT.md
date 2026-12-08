# Stage 15 — Attack Surface + Foundry Test-Harvester

**Дата:** 8 декабря 2026
**Релиз:** `v1.0.8`
**Предмет:** Stage 15.1 и Stage 15.2 проекта SolGuard / Centurion.

---

## 1. Stage 15.1 — `solguard_attack_surface`

### CLI и MCP

```bash
solguard surface <path> --format json
solguard surface <path> --contract Vault --format markdown
```

MCP: `solguard_attack_surface` с аргументами `path` и опциональным `contract`.

### Что строит

- **State mutation matrix** — для каждой mutable state-переменной:
  readers, writers, visibility, модификаторы, прямые записи и записи через
  internal-цепочку (`via`);
- **`unprotected_writer`** — переменную пишет auth-функция, но есть прямой
  exposed-писатель без auth/initializer-guard;
- **Value flow & external boundaries** — payable, low-level calls,
  delegatecall/staticcall, transfer/transferFrom/mint/burn,
  user-controlled targets, taint-сводки;
- **Access control matrix** — роли/модификаторы, inline `msg.sender` проверки,
  сеттеры без видимых sanity checks (heuristic);
- **Markdown** — читаемая сводка для аудитора.

Модель строится поверх существующих `Workspace`, `AnalysisContext`,
`FunctionInfo` и `taint_summary`; парсинг не дублируется.

### Тесты

- unit: наследование, internal-via, auth-аномалия, initializer-guard,
  interfaces/abstract exclusion, markdown;
- integration: JSON CLI, file path, unknown contract, MCP `tools/list`.

---

## 2. Stage 15.2 — Foundry Test-Harvester

### Новый модуль

`vuln_forge/core/test_harvester.py`:

- сканирует `test/**/*.t.sol`, `script/**/*.s.sol`;
- находит контракты с `setUp()`, наследующие `Test`/`DSTest`/`BaseTest`/
  `Script`/`*Test`/`*Base`;
- извлекает pragma, импорты, state-переменные и присваивания в `setUp()`;
- различает virtual/non-virtual `setUp`, abstract/concrete fixtures;
- сопоставляет target-контракт по типу переменной, `new Target(...)`,
  import path, имени файла и PoC-фикстуре;
- штрафует `_...Impl`-переменные;
- при нескольких фикстурах выбирает лучшую детерминированно, а не падает
  в fallback.

### Генерация адаптера

`vuln_forge/core/adapters.py`:

- `build_adapter(..., fixture=FixtureMatch)` генерирует
  `contract CenturionAttack is <Fixture>`;
- импортирует файл фикстуры, сохраняет pragma;
- если `setUp()` virtual — генерирует `override` с `super.setUp()`;
- если non-virtual — не переопределяет, Foundry сам вызывает унаследованный
  `setUp()`;
- использует уже задеплоенную переменную (`vault`, `pool`, ...) вместо
  конструктора;
- переименовывает плейсхолдеры в уникальные
  `CENTURION_ATTACKER`/`centurionProfit`/`centurionStolenShares`;
- при отсутствии фикстуры — прежний standalone Stage 14.1.

### Orchestrator

Step 1 теперь сохраняет:

- `attack_surface` (`solguard surface --format json`);
- `test_fixtures` (количество фикстур);
- `fixture_error` при сбое discovery.

`_hypotheses` получает fixtures один раз и передаёт match в `build_adapter`.

### Surface bridge

`vuln_forge/core/surface_bridge.py` вызывает бинарник, парсит JSON и никогда
не роняет весь аудит: `complete|failed|skipped`.

---

## 3. Полевой прогон

Реальный lending-протокол (BUSL snapshot, 48 production-контрактов, 102 файла).

### Harvester

```text
fixtures found: 130
matches: 8/8 production contracts
preferred fixture: full-app PoC base for LendingCore/pools/evaluator/liquidation/fees
unit/invariant fixtures for NodeOracle/MultiHookReceiver
```

### Detectors

До precision-фиксов:

```text
SOL-107: 12
SOL-128:  1
SOL-129:  1
total:   14
```

После:

```text
total: 0
```

Причины ложных срабатываний и фиксы:

| Причина | Фикс |
| --- | --- |
| `src/lib/` принимался за Foundry `lib/`, remappings не читались | приоритет `foundry.toml`/`remappings.txt` в `find_project_root` |
| `ECDSA.recover`, `Math.min`, `SafeCast`, `CircularBuffer.last` считались external | library/using-for detection + uppercase bare-receiver heuristic |
| `_debtToken.mint/burn` и collateral token считались attacker-controlled | SOL-107 trusted state target: target нельзя заменить unauth-сеттером |
| `ERC20Upgradeable._transfer` считался external | `_`-prefixed methods — internal helpers |
| `FeedYieldAdapter._apr` возвращает `updatedAt` | SOL-128 пропускает адаптеры, отдающие freshness потребителю |
| `flashLoan` тянет repayment с callback receiver | SOL-129 ERC-3156 exception |
| `claimFeeShares`/`initialize` давали surface-аномалии | direct-only writer + initializer guard; fee-share записи оставлены как review hints |

### Surface

```text
contracts: 48
files: 102
entry points: 85
anomalies: 4 (review hints: permissionless fee-share claim accounting)
```

Аномалии не являются findings; это карта для ручного/Stage 16 анализа.
`initialize`-аномалия снята initializer-guard-фильтром; четыре записи
`_stored*FeeShares` из `claimFeeShares` оставлены как review hints, потому что
функция действительно публичная и действительно пишет эти переменные.

---

## 4. Проверки

| Проверка | Результат |
| --- | --- |
| Rust unit/integration | **250 passed** |
| Python pytest | **65 passed** |
| `cargo fmt --check` | clean |
| `cargo clippy --all-targets -- -D warnings` | clean |
| Exploit corpus | **6/6 static**, **6/6 confirmed**, **0 safe FP** |
| Test-Harvester | 11 pytest-тестов |
| Real protocol | 0 static findings после precision-фиксов |

---

## 5. Ограничения и следующий шаг

- Test-Harvester — regex/brace-парсер, не полноценный Solidity frontend;
  нестандартные фикстуры могут требовать AI-fallback.
- Сигнатуры с массивами/структурами всё ещё `supported=False`; это честный
  отказ, а не ложный PASS.
- 0 findings на реальном протоколе — precision-результат, не доказательство
  безопасности.
- Stage 16 backlog: генерация гипотез/инвариантов из `attack_surface` без
  опоры только на 28 детекторов; protocol-specific adapters для complex ABI;
  сравнение с Sherlock scope/known issues.
