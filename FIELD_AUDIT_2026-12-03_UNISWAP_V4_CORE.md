# Полевой аудит: Uniswap v4-core

**Дата:** 3 декабря 2026
**Инструмент:** SolGuard `1.0.0` + Centurion
**Цель:** первый живой чужой протокол для проверки связки OpenCode/Antigravity + SolGuard + Centurion.
**Репозиторий:** <https://github.com/Uniswap/v4-core>
**Коммит:** `bea7f6d` (2026-10-23)
**Production-файлов:** 46 (каталог `src`, без `lib`, `test`, `script`)

> Это не заявление об отсутствии уязвимостей. Uniswap v4-core многократно
> аудирован; цель прогона — измерить точность и удобство инструмента на
> реальном коде, а не найти критический баг в известном протоколе.

---

## 1. Как запускалось

```powershell
# 1. Клонирование и сборка
git clone --depth 1 --recurse-submodules --shallow-submodules https://github.com/Uniswap/v4-core
cd v4-core
forge build

# 2. Инициализация агентских конфигов
solguard init opencode
solguard init antigravity

# 3. Статический анализ
solguard scan . --profile ci --format json
solguard scan . --profile default --format json
solguard scan . --profile audit --format json

# 4. Классификация и KB
python -m vuln_forge classify .
python -m vuln_forge scan-low-level .

# 5. Centurion на live fork
python -m vuln_forge audit . `
  --target 0x000000000004444c5dc75cB358380D2e3dE08A90 `
  --rpc-url https://ethereum-rpc.publicnode.com `
  --iterations 1 --json
```

`solguard init` создал `opencode.json`, `AGENTS.md`, `.opencode/commands/audit.md`,
`.opencode/commands/poc.md`, `.agent/mcp_config.json`, `.agents/mcp_config.json`,
`.agent/rules/solguard-security.md` и `.agent/workflows/solidity-audit.md`.

---

## 2. Первый прогон: 3 находки

| Правило | Severity | Место | Вердикт |
| --- | --- | --- | --- |
| `SOL-139` | critical | `src/PoolManager.sol:101` | **ложная**: обычный `initialize(PoolKey,uint160)` без `initializer`; контракт не upgradeable |
| `SOL-121` | medium | `src/libraries/TickMath.sol:41` | **ложная**: намеренное округление вниз `(MAX_TICK / tickSpacing) * tickSpacing` |
| `SOL-121` | medium | `src/libraries/TickMath.sol:48` | **ложная**: то же для `MIN_TICK` |

### SOL-139

`PoolManager` наследует `IPoolManager, ProtocolFees, NoDelegateCall, ERC6909Claims,
Extsload, Exttload`; ни один базовый контракт не является upgradeable, а
`initialize` — обычная функция инициализации пула, не proxy-initializer.
Детектор ошибочно считал любую функцию `initialize` признаком upgradeable.

**Исправление:** `src/detectors/delegate_storage.rs` теперь требует
upgradeable-base (`uups`/`initializable`/`erc1967`/`upgradeable`) **или**
модификатор `initializer`/`reinitializer`. Добавлен regression-тест
`ignores_plain_initialize_function_on_non_upgradeable_contract`.

### SOL-121

`TickMath.maxUsableTick`/`minUsableTick` намеренно округляют тик вниз до
кратного `tickSpacing`. Это каноническая идиома `(a / b) * b`, а не потеря
точности в accounting.

**Исправление:** `src/detectors/divide_before_multiply.rs` игнорирует
`(a / b) * b`, когда множитель синтаксически совпадает с делителем. Добавлен
regression-тест `ignores_rounding_down_to_a_multiple`.

После пересборки:

```text
ci      total=0 critical=0 high=0 medium=0
default total=0 critical=0 high=0 medium=0
audit   total=0 critical=0 high=0 medium=0
```

---

## 3. Классификация и KB

```text
primary=uniswap_v4_hook
confidence=0.9876
invariants=10
knowledge_cards=10
```

Релевантные карточки: `KB26-0032` (hook permission bits), `KB26-0033`
(PoolManager sender check), `KB26-0034` (BeforeSwapDelta sign/rounding),
`KB26-0035` и далее.

Инварианты включают `hook_permission_bits`, `pool_manager_only`,
`nonzero_delta_count_zero`, `pool_state_isolation`, `callback_read_only_safety`.

---

## 4. Low-level сканер: 62 → 15

Первый прогон дал 62 находки, 15 high. Половина приходилась на `test/`, ещё
часть — на комментарии и слишком широкие эвристики.

| Код | До | После | Что сделано |
| --- | ---: | ---: | --- |
| `L2_ALIAS_MISSING` | 30 | 0 | L2-правила требуют сильных индикаторов; слово `base` в комментарии больше не включает весь проект |
| `ABI_ENCODEPACKED_DYNAMIC` | 10 | 0 | комментарии вырезаются; `abi.encodePacked(bytes32,bytes32)` проверяется по fixed-size объявлениям |
| `TRANSIENT_NOT_CLEARED` | 3 high | 2 medium | `tstore(slot,false)` считается очисткой; остаток понижен до review-уровня |
| `YUL_MEMORY_OVERWRITE` | 1 | 0 | `mstore(0x40, add(...))` — легитимное выделение памяти |
| `CALL_GAS_UNBOUNDED` | 1 | 0 | остался только в `test/`, production-файлы исключены |
| `ASSEMBLY_NARROW_TYPE` | 7 | 5 | остаются review-кандидаты |
| `TRANSIENT_STORAGE_USED` | 10 info | 8 info | информационный сигнал |

Итог:

```text
до:    62 findings, high 15, medium 37, info 10
после: 15 findings, high 0,  medium 7,  info 8
```

Оставшиеся 7 medium — это `ASSEMBLY_NARROW_TYPE` (5) и
`TRANSIENT_NOT_CLEARED` (2). Они требуют ручного triage, а не автоматического
подтверждения.

---

## 5. Centurion на live fork

**Цель:** deployed Uniswap v4 `PoolManager` на Ethereum mainnet:
`0x000000000004444c5dc75cB358380D2e3dE08A90`.

Проверено через `cast`:

```text
code_len=48020
owner() -> 0x1a9C8182C09F50C8318d769245beA52c32BE35BC
protocolFeeController() -> 0x89A5D5bF00a27D55c02951E49078a5C5771051dB
```

Результат Centurion:

```text
status=inconclusive
step1 SolGuard: 0 findings
step2 archetype: uniswap_v4_hook, confidence 0.9876, 10 invariants, 10 KB cards
step3: tested=10, confirmed=0, discarded=10
  skipped=7  (adapter required)
  noise=3    (micro-ops, multicall, recursive-tick)
step4 Halmos: skipped (not installed)
step5 calibration: blocked (no confirmed hypothesis)
```

Ложный PoC не экспортирован. Это ожидаемый результат для защищённого
контракта: generic stress-паттерны не подтверждаются без протокол-адаптера.

### Что было исправлено после этого прогона

1. **Stress-скелет мог подтвердить эксплойт на адресе без кода.**
   Добавлены `target.code.length == 0 → vm.skip(true)` и опциональный
   `vm.createSelectFork(rpc, block)`.
2. **Profit-паттерны не проверяли прибыль.**
   Добавлен `assertGt(ATTACKER.balance, initialBalance, "centurion: no attacker profit")`.
3. **Паттерны-заглушки (`donation`, `returnbomb`, `slash`) подтверждались
   через `assertTrue(true)`.** Теперь они помечены `adapter required` и
   выполняют `vm.skip(true)` до подтверждения.
4. **Static/invariant гипотезы подтверждались случайным падением теста.**
   Добавлен флаг `runnable=false`; такие гипотезы не запускаются без
   исполняемого адаптера.
5. **Forge exit code 1 при полностью пропущенном тесте считался `failed`.**
   `[SKIP]` теперь распознаётся до проверки return code.

---

## 6. Чего не хватает на практике

| Пробел | Следующий шаг |
| --- | --- |
| Generic stress-паттерны не знают ABI протокола | генератор адаптеров из `solguard_inspect_function`/ABI или ручной adapter-файл на протокол |
| Нет автоматического выбора live target по chain+address | добавить `--chain` и resolver из деплой-артефактов/explorer |
| Halmos/Medusa не установлены | опциональный bootstrap или явный `skipped` в отчёте (уже есть) |
| Нет API-ключей Gemini/DeepSeek | offline mock + явный маркер; live-проверка после добавления ключей |
| `ASSEMBLY_NARROW_TYPE` даёт 5 review-кандидатов | нужен AST-анализ сужения, а не regex по файлу |
| Нет автоматической проверки «этот контракт вообще upgradeable» | ужесточить SOL-139 до C3/proxy-признаков, а не только имён баз |

---

## 7. Вывод

Полевой прогон дал именно то, ради чего он проводился:

- два ложных critical/medium в Rust-детекторах;
- 47 ложных low-level находок из 62;
- ложное подтверждение PoC в Centurion;
- отсутствие протокол-адаптеров для live-эксплойтов.

После исправлений SolGuard `1.0.0` на v4-core даёт **0 находок** в
`ci`/`default`/`audit`, low-level — **0 high**, а Centurion честно завершает
live-прогон как `inconclusive` вместо ложного PoC.
