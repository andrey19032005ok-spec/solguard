# SolGuard / Centurion — отчёт по Stage 14

**Дата:** 7 декабря 2026
**Предмет:** Rust-анализатор Solidity SolGuard и Stage 14.1–14.4
**Релиз:** `v1.0.6`
**Текущий main:** см. `git log -1`

---

## 1. Кратко

SolGuard — локальный семантический анализатор Solidity на Rust. Он не требует
`solc`, Node.js или внешних сервисов: исходники парсятся `solang-parser`, затем
строится семантическая модель, граф вызовов, taint-сводки и запускаются 28
детекторов.

Centurion — Python-слой поверх SolGuard: KB/RAG, классификатор вертикалей,
протокол-адаптеры, Foundry/Halmos-проверки и судейская калибровка.

Stage 14 закрыл переход от «статический анализатор + ручной PoC» к цепочке:

```text
SolGuard finding
  -> solguard_inspect_function
  -> real-ABI Foundry adapter
  -> AI/детерминированное тело
  -> forge test / repair
  -> CenturionAttack.t.sol
```

---

## 2. Состояние Rust-анализатора

### Ядро

- Язык: Rust, edition 2021, MSRV 1.80.
- Парсинг: `solang-parser`, без `solc`.
- Семантика: контракты, функции, модификаторы, состояние, наследование,
  workspace/remappings/imports, граф внутренних, кросс-контрактных и внешних
  вызовов.
- Taint-анализ: source/sanitizer/sink-маски, сводки по функциям.
- 28 детекторов, включая:
  - `SOL-104` unchecked call;
  - `SOL-107` reentrancy;
  - `SOL-115` tx.origin auth;
  - `SOL-121` divide-before-multiply;
  - `SOL-122` unchecked ERC20;
  - `SOL-126` unprotected initializer;
  - `SOL-129` arbitrary transferFrom;
  - `SOL-132` ERC4626 inflation/rounding;
  - `SOL-133` unprotected hook/callback;
  - `SOL-139` delegate storage/uninitialized implementation;
  - `SOL-141` wrong rounding direction;
  - `SOL-142` scaling/truncation;
  - `SOL-143` zero truncation.
- Профили `ci`, `default`, `audit`; confidence `High/Medium/Low`.
- Форматы: pretty, JSON, SARIF 2.1.0, Markdown.
- LSP + VS Code extension + VSIX без Node/npm.
- MCP stdio JSON-RPC: 8 инструментов, включая `solguard_inspect_function`,
  `solguard_diff_upgrade`, `solguard_query_kb`, fuzz harness и PoC sandbox.
- GitHub Action с SARIF upload, checksum-загрузкой release и `fail_on`.

### Точность после полевого прогона

Полевой прогон Uniswap v4-core выявил два ложных срабатывания:

- `SOL-139` считал обычный `initialize` proxy-initializer’ом;
- `SOL-121` ругался на намеренное округление
  `(MAX_TICK / tickSpacing) * tickSpacing`.

Исправлено:

- `SOL-139` требует upgradeable-base или `initializer`/`reinitializer`;
- `SOL-121` игнорирует идиому `(a / b) * b`;
- low-level scanner перестал читать комментарии/`test/`, учитывает fixed-size
  `abi.encodePacked`, не считает `mstore(0x40, add(...))` ошибкой.

Результат на v4-core:

```text
ci/default/audit: 0 findings
low-level: 62 -> 15 findings, high 15 -> 0
```

---

## 3. Stage 14.1 — авто-генератор протокол-адаптеров

### Что сделано

- Step 1 orchestrator теперь сохраняет не только summary, но и
  `solguard.findings`.
- Для Critical/High findings поддерживаемых правил вызывается
  `solguard_inspect_function`:
  - контракт;
  - функция;
  - сигнатура;
  - параметры;
  - state writes;
  - external/internal calls;
  - modifiers;
  - taint summary.
- Новый `vuln_forge/core/adapters.py` строит Foundry-тест под реальный ABI:
  - импорт настоящего контракта;
  - deploy в `setUp` или live target через fork RPC;
  - вызов с реальными типами;
  - rule-specific assertion;
  - один маркер для AI-тела.
- Поддержаны правила:
  - `SOL-133` unprotected callback/hook;
  - `SOL-132` ERC-4626 inflation/rounding;
  - `SOL-129` arbitrary `transferFrom`;
  - `SOL-107` reentrancy;
  - `SOL-126` unprotected initializer;
  - `SOL-141` wrong rounding.
- `_run_adapters`:
  - deterministic body имеет приоритет;
  - AI заполняет только отсутствующее тело;
  - compiler/runtime error → `repair_with_ai()` до 3 попыток.
- `runnable=False` больше не ставится адаптерам, где SolGuard знает
  контракт/функцию. Он остался только для неинтерактивных low-level
  static/invariant гипотез.
- При PASS пишутся:
  - `centurion_output/CenturionAttack.t.sol`;
  - `centurion_output/EXPORTED_REPORT.md`.

### Проверка

На проекте с `VulnerableVault.initialize`:

```text
status=confirmed
adapter-SOL-126-VulnerableVault-initialize confirmed
ai={"provider":"ollama","model":"centurion-deep:latest","filled":true}
CenturionAttack.t.sol generated
```

Дополнительно исправлена наследуемость pragma: адаптер для legacy-контракта
берёт `pragma solidity` из источника, а не всегда `^0.8.20` (коммит
`c343131`).

---

## 4. Stage 14.2 — корпус эксплойтов и метрики

### Корпус

`benchmarks/exploits/` — 6 пар `vuln.sol` / `safe.sol`:

| Case | Уязвимость | Правило |
| --- | --- | --- |
| `01_hook_sender_check` | hook без PoolManager auth | `SOL-133` |
| `02_transfer_from` | arbitrary transferFrom | `SOL-129` |
| `03_reentrancy` | classic state-after-call | `SOL-107` |
| `04_erc4626_donation` | donation/share inflation | `SOL-132` |
| `05_rounding` | withdrawal rounding | `SOL-132` |
| `06_initializer` | unprotected initializer | `SOL-126` |

### Скрипт

```powershell
python scripts/benchmark_centurion.py
python scripts/benchmark_centurion.py --no-ai
```

Скрипт для каждого case:

1. копирует контракт во временный Foundry-проект;
2. запускает полный `run_closed_loop_audit` для vuln и safe;
3. считает static recall, static FPR, exploit confirmation, safe confirmation;
4. пишет `benchmarks/exploits/results.json`.

### Результат

```text
cases:                        6
static recall:                100.0%
static false positive rate:   0.0%
exploit confirmation rate:    100.0%
safe exploit confirmation:    0.0%
AI-filled PoCs:               0
```

`ai_filled=0` потому что deterministic adapters прошли все 6 кейсов первыми.
Ollama-путь остаётся доступен для случаев без deterministic body.

---

## 5. Stage 14.3 — реальный property fuzzing

Заглушка `assertTrue(true)` в Step 4 заменена реальными свойствами.

Добавлен `vuln_forge/core/math_props.py`:

- `convertToShares`/`convertToAssets`:
  - `convertToAssets(convertToShares(x)) <= x`;
  - монотонность `convertToShares(x1) <= convertToShares(x2)` при `x1 <= x2`.
- `mulDiv(a,b,c)`:
  - `result >= floor(a*b/c)`;
  - `result <= floor(a*b/c) + 1` — нет утечки больше одного wei.

Один harness содержит:

- `check_*` для Halmos;
- `testFuzz_*` для Foundry.

Если Halmos не установлен, Step 4 автоматически запускает `forge test` с
fuzzing.

Проверка:

```text
step4 status=passed runner=forge-fuzz
[PASS] testFuzz_monotonic_Vault_convertToShares(uint256,uint256) (runs: 256)
[PASS] testFuzz_roundtrip_Vault_convertToShares(uint256) (runs: 256)
```

Неподдерживаемые сигнатуры, конструкторы с аргументами и internal-функции
контрактов пропускаются, а не маскируются фиктивной проверкой.

---

## 6. Stage 14.4 — one-command on-chain audit

### Команда

```powershell
python -m vuln_forge audit `
  --address 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2 `
  --chain mainnet `
  --rpc-url https://ethereum-rpc.publicnode.com `
  --ai-provider auto
```

### Цепочка

1. Rust `solguard scan-address` вытягивает verified source.
2. Sourcify v2:
   `GET /server/v2/contract/{chainId}/{address}?fields=all`.
3. Etherscan V2 — fallback при `ETHERSCAN_API_KEY`.
4. Source tree материализуется в стабильный workspace:
   `%TEMP%\solguard-onchain-cache\<chainId>\<address>`.
5. `scan-address --format json` теперь содержит поле `workspace`.
6. Python добавляет `foundry.toml` и минимальный `forge-std` shim.
7. Orchestrator получает live address как `target` + `rpc_url`; Step 3
   запускает fork-проверки против deployed code.

### Проверка на WETH

```text
address: 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2
source:  Sourcify v2 (full match)
files:   1
status:  inconclusive
compiler errors: 0
```

`inconclusive` корректен: у WETH нет Critical/High findings, а fork
stress-тесты не подтвердили эксплойт. Это проверка инфраструктуры, не
доказательство отсутствия уязвимостей.

---

## 7. Проверки

| Проверка | Результат |
| --- | --- |
| Rust unit/integration | **234 passed**, 0 failed |
| Python pytest | **54 passed** |
| `cargo fmt --check` | clean |
| `cargo clippy --all-targets -- -D warnings` | clean |
| Foundry | 1.10.1 |
| Exploit corpus | 6/6 static + 6/6 confirmed, 0 safe FP |
| Step 4 Forge fuzz | 2 tests × 256 runs passed |
| On-chain WETH | Sourcify v2 full match, 0 compiler errors |
| Release | `v1.0.6` |

---

## 8. Ограничения

- 6/6 на корпусе — это 6 синтетических пар, не гарантия 100% на реальном
  протоколе.
- WETH on-chain — smoke-проверка; для подтверждённого PoC нужен verified
  контракт с реальной уязвимостью.
- Адаптеры поддерживают ограниченный набор сигнатур; конструкторы с
  массивами/структурами, proxy-контракты и внешние import’ы могут требовать
  ручной настройки workspace.
- `SOL-107`/`SOL-129`/`SOL-132`/`SOL-141` в сложных протоколах могут требовать
  протокол-специфичного контекста (owner, balances, tokens); при нехватке
  контекста гипотеза честно `refuted`, а не ложный PASS.
- Halmos/Medusa не обязательны; Halmos fallback на Foundry fuzzing реализован.
- `ai_filled=0` в benchmark: deterministic шаблоны покрыли корпус; AI остаётся
  fallback.

---

## 9. Ключевые файлы

| Файл | Назначение |
| --- | --- |
| `src/detectors/*.rs` | 28 Rust-детекторов |
| `src/sema.rs`, `src/workspace.rs`, `src/taint.rs` | семантика, workspace, taint |
| `src/mcp.rs` | MCP-сервер, 8 инструментов |
| `src/onchain.rs` | Sourcify v2 / Etherscan V2, stable cache |
| `vuln_forge/core/adapters.py` | SolGuard finding → Foundry adapter |
| `vuln_forge/core/math_props.py` | реальные Step 4 properties |
| `vuln_forge/core/orchestrator.py` | 5-step closed loop |
| `vuln_forge/core/onchain.py` | `--address/--chain` bridge |
| `scripts/benchmark_centurion.py` | exploit corpus + metrics |
| `benchmarks/exploits/` | 6 vuln/safe пар |
| `STAGE14_REPORT.md` | краткая сводка Stage 14 |
| `FIELD_AUDIT_2026-12-03_UNISWAP_V4_CORE.md` | полевой прогон v4-core |

---

## 10. Итог

Stage 14 превратил SolGuard из «статического анализатора с отчётом» в
замкнутую цепочку:

```text
найти finding
  -> инспектировать реальную функцию
  -> собрать адаптер под её ABI
  -> подтвердить forge-тестом
  -> выпустить CenturionAttack.t.sol
```

Проверено на 6-кейсовом корпусе, property fuzzing и живом WETH через
Sourcify v2. Основные ограничения — сложные протокол-специфичные адаптеры и
небольшой синтетический корпус; они зафиксированы честно, без ложных PASS.
