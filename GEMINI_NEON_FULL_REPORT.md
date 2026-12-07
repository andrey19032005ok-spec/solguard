# SolGuard / Centurion — полный отчёт для Gemini Neon

**Дата:** 7 декабря 2026
**Релиз:** `v1.0.6`
**Репозиторий:** `C:\Users\andre\OneDrive\Documenten\Проект по умолчанию\solguard`
**Синхронизированная копия:** `D:\solguard`
**Назначение документа:** передать Gemini Neon полный контекст проекта, текущее
состояние, проверенные команды, ограничения и следующий backlog.

> Границы: этот отчёт про Solidity/Rust-анализатор SolGuard и Python-слой
> Centurion. Интеграция с телефоном/VPS в текущий фокус не входит.

---

## 1. Что это за проект

Две связанные системы:

1. **SolGuard** — локальный семантический анализатор Solidity на Rust.
   Не требует `solc`, Node.js или внешних сервисов. Парсит исходники
   `solang-parser`, строит семантическую модель, граф вызовов, taint-сводки и
   запускает 28 детекторов.
2. **Centurion** — Python-слой поверх SolGuard:
   - KB/RAG из 147 карточек;
   - классификатор вертикалей;
   - low-level EVM/compiler scanner;
   - протокол-адаптеры;
   - Foundry/Halmos-проверки;
   - AI-заполнение fork-PoC;
   - судейская калибровка Immunefi/Sherlock/Cantina/Guardian/Remedy.

Главная идея Stage 14:

```text
SolGuard finding
  -> solguard_inspect_function
  -> real-ABI Foundry adapter
  -> deterministic body / local AI fill
  -> forge test + compile repair
  -> CenturionAttack.t.sol
```

---

## 2. Текущее состояние

| Компонент | Состояние |
| --- | --- |
| Rust-анализатор | 28 детекторов, 234 теста |
| Python Centurion | 54 pytest-теста |
| Foundry | 1.10.1 (`forge`, `anvil`, `cast`) |
| KB | 147 карточек |
| BGE-M3 | 147 × 1024, `vuln_db/index/vectors.npz` |
| MCP | 8 инструментов, 3 промпта, 1 ресурс |
| Exploit corpus | 6 vuln/safe пар |
| Release | `v1.0.6` |
| Полевой прогон | Uniswap v4-core: 0 findings после precision-фиксов |
| On-chain smoke | WETH mainnet: Sourcify v2 full match, `inconclusive` |
| Halmos/Medusa | не установлены; Step 4 использует Forge fuzz fallback |

---

## 3. Rust SolGuard: архитектура

### Основные модули

| Файл | Роль |
| --- | --- |
| `src/main.rs` | CLI, scan/scan-address/fuzz-gen/diff-upgrade/mcp/serve/init |
| `src/engine.rs` | orchestration сканирования,ScanConfig, профили |
| `src/sema.rs` | семантическая модель контрактов/функций/состояния |
| `src/workspace.rs` | workspace, imports, remappings, inheritance |
| `src/taint.rs` | source/sanitizer/sink-маски и сводки |
| `src/detectors/*.rs` | 28 детекторов |
| `src/mcp.rs` | MCP stdio JSON-RPC, 8 tools, prompts/resources |
| `src/onchain.rs` | Sourcify v2 + Etherscan V2, stable cache |
| `src/fuzz.rs` | генератор Foundry/Medusa invariant harness |
| `src/upgrade.rs` | C3 storage diff, gap/auth checks |
| `src/ai.rs` | Gemini/DeepSeek/Ollama/custom, verify/fix/poc |
| `src/reporter.rs` | pretty/JSON/SARIF/Markdown |
| `src/lsp.rs` | LSP, диагностики, autofix, suppress |
| `src/server.rs` | Studio REST/UI |

### Детекторы

28 правил, ключевые:

- `SOL-104` unchecked low-level call;
- `SOL-107` reentrancy;
- `SOL-115` `tx.origin` auth;
- `SOL-121` divide-before-multiply;
- `SOL-122` unchecked ERC20;
- `SOL-126` unprotected initializer;
- `SOL-129` arbitrary `transferFrom`;
- `SOL-132` ERC-4626 inflation/rounding;
- `SOL-133` unprotected hook/callback;
- `SOL-139` delegate storage/uninitialized implementation;
- `SOL-141` wrong rounding direction;
- `SOL-142` scaling/decimal truncation;
- `SOL-143` zero truncation.

Профили:

```text
ci      -> High/High
default -> Medium/Medium
audit   -> Low/Low
```

### Точность

Полевой прогон Uniswap v4-core выявил два ложных срабатывания:

- `SOL-139` на `PoolManager.initialize` — обычный `initialize`, не
  proxy-initializer;
- `SOL-121` на `TickMath.maxUsableTick/minUsableTick` — намеренное округление
  вниз до кратного `tickSpacing`.

Исправлено:

- `SOL-139` требует upgradeable-base или `initializer`/`reinitializer`;
- `SOL-121` игнорирует идиому `(a / b) * b`;
- low-level scanner не читает комментарии/`test/`, не считает
  `mstore(0x40, add(...))` ошибкой, корректно обрабатывает fixed-size
  `abi.encodePacked`.

Результат на v4-core:

```text
ci/default/audit: 0 findings
low-level: 62 -> 15, high 15 -> 0
```

### MCP

8 инструментов:

1. `solguard_scan`
2. `solguard_inspect_function`
3. `solguard_call_graph`
4. `solguard_storage_layout`
5. `solguard_verify_poc`
6. `solguard_generate_fuzz_harness`
7. `solguard_diff_upgrade`
8. `solguard_query_kb`

`solguard_query_kb`:

- lexical Symbol Grounding по умолчанию;
- `semantic: true` → BGE-M3;
- фильтр `vertical`;
- опциональный triage через `triage_calibrator.py`.

---

## 4. Stage 14.1 — авто-генератор протокол-адаптеров

### Реализация

Step 1 orchestrator сохраняет `solguard.findings`.

Для Critical/High findings поддерживаемых правил вызывается
`solguard_inspect_function` и строится адаптер под реальную сигнатуру.

Новый `vuln_forge/core/adapters.py`:

- импортирует настоящий контракт;
- deploy в `setUp` или live target через fork RPC;
- генерирует вызов под реальные параметры;
- добавляет rule-specific impact assertion;
- оставляет маркер `// __CENTURION_AI_TODO__`;
- учитывает `pragma solidity` исходника (legacy-контракты).

Поддержанные правила:

- `SOL-133` unprotected callback/hook;
- `SOL-132` ERC-4626 inflation/rounding;
- `SOL-129` arbitrary `transferFrom`;
- `SOL-107` reentrancy;
- `SOL-126` unprotected initializer;
- `SOL-141` wrong rounding.

`_run_adapters`:

1. deterministic body имеет приоритет;
2. AI заполняет только отсутствующее тело;
3. при compiler/runtime error — `repair_with_ai()` до 3 попыток;
4. при PASS пишет `CenturionAttack.t.sol` + `EXPORTED_REPORT.md`.

`runnable=False` больше не ставится адаптерам, где SolGuard знает контракт и
функцию. Он остаётся только для неинтерактивных low-level static/invariant
гипотез.

### Проверка

На `VulnerableVault.initialize`:

```text
status=confirmed
adapter-SOL-126-VulnerableVault-initialize confirmed
ai={"provider":"ollama","model":"centurion-deep:latest","filled":true}
CenturionAttack.t.sol generated
```

---

## 5. Stage 14.2 — корпус эксплойтов и метрики

### Корпус

`benchmarks/exploits/` — 6 пар `vuln.sol` / `safe.sol`:

| Case | Уязвимость | Правило |
| --- | --- | --- |
| `01_hook_sender_check` | hook без PoolManager auth | `SOL-133` |
| `02_transfer_from` | arbitrary `transferFrom` | `SOL-129` |
| `03_reentrancy` | classic state-after-call | `SOL-107` |
| `04_erc4626_donation` | donation/share inflation | `SOL-132` |
| `05_rounding` | withdrawal rounding | `SOL-132` |
| `06_initializer` | unprotected initializer | `SOL-126` |

### Скрипт

```powershell
python scripts/benchmark_centurion.py
python scripts/benchmark_centurion.py --no-ai
```

Для каждого case:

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
Ollama-путь остаётся fallback для случаев без deterministic body.

---

## 6. Stage 14.3 — реальный property fuzzing

Заглушка `assertTrue(true)` в Step 4 заменена.

`vuln_forge/core/math_props.py`:

- `convertToShares`/`convertToAssets`:
  - `convertToAssets(convertToShares(x)) <= x`;
  - монотонность `convertToShares(x1) <= convertToShares(x2)` при `x1 <= x2`.
- `mulDiv(a,b,c)`:
  - `result >= floor(a*b/c)`;
  - `result <= floor(a*b/c) + 1` — нет утечки больше 1 wei.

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

## 7. Stage 14.4 — one-command on-chain audit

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
4. Source tree материализуется в stable workspace:
   `%TEMP%\solguard-onchain-cache\<chainId>\<address>`.
5. JSON `scan-address` содержит поле `workspace`.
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

## 8. Проверки и воспроизведение

### Rust

```powershell
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Ожидаемо: **234 passed**, 0 failed, clean.

### Python

```powershell
python -m pytest -q
```

Ожидаемо: **54 passed**.

### Foundry demo

```powershell
python scripts/centurion_demo.py
```

Ожидаемо:

```text
[PASS] test_CenturionAttack()
profit (wei): 1000000000000000000
```

### Exploit corpus

```powershell
python scripts/benchmark_centurion.py
```

Ожидаемо: 6/6, recall 100%, FPR 0%, confirmation 100%.

### On-chain

```powershell
python -m vuln_forge audit --address <verified> --chain mainnet --rpc-url <archive-rpc>
```

---

## 9. Ключевые файлы

| Файл | Назначение |
| --- | --- |
| `src/detectors/*.rs` | 28 детекторов |
| `src/sema.rs` | семантическая модель |
| `src/workspace.rs` | imports/remappings/inheritance |
| `src/taint.rs` | taint-анализ |
| `src/mcp.rs` | MCP-сервер |
| `src/onchain.rs` | Sourcify v2 / Etherscan V2 |
| `src/ai.rs` | AI-провайдеры |
| `vuln_forge/core/orchestrator.py` | 5-step closed loop |
| `vuln_forge/core/adapters.py` | finding → Foundry adapter |
| `vuln_forge/core/math_props.py` | Step 4 properties |
| `vuln_forge/core/onchain.py` | `--address/--chain` |
| `vuln_forge/core/ai_filler.py` | Gemini/DeepSeek/Ollama filler |
| `vuln_forge/core/solguard_bridge.py` | MCP inspect client |
| `vuln_forge/core/triage_calibrator.py` | judge calibration |
| `scripts/benchmark_centurion.py` | exploit corpus |
| `benchmarks/exploits/` | 6 vuln/safe пар |
| `STAGE14_REPORT.md` | краткая сводка Stage 14 |
| `FIELD_AUDIT_2026-12-03_UNISWAP_V4_CORE.md` | полевой прогон |
| `SOLGUARD_14_REPORT.md` | отчёт по Stage 14 |

---

## 10. Ограничения

- Корпус 6/6 — синтетический; не гарантия 100% на реальном протоколе.
- WETH on-chain — smoke-проверка инфраструктуры.
- Адаптеры поддерживают ограниченный набор сигнатур; конструкторы с
  массивами/структурами, proxy и внешние import’ы могут требовать ручной
  настройки workspace.
- `SOL-107/129/132/141` в сложных протоколах могут требовать
  протокол-специфичного контекста; при нехватке — честный `refuted`, не
  ложный PASS.
- Halmos/Medusa не установлены; Halmos fallback на Forge fuzzing реализован.
- `ai_filled=0` в benchmark: deterministic шаблоны покрыли корпус; AI остаётся
  fallback.
- Для live Gemini/DeepSeek нужны API-ключи; offline demo использует mock
  transport.

---

## 11. Следующий backlog (рекомендация Gemini Neon)

1. **Расширить corpus** реальными postmortem-контрактами (не только
   синтетикой), с фиксацией источника.
2. **Протокол-адаптеры:** constructor args, proxy, внешние import’ы,
   автоматический `remappings` из verified source.
3. **AI-first benchmark:** отдельный прогон без deterministic body, с
   измерением `ai_filled` и success rate.
4. **Precision:** больше real-world false-positive прогонов, особенно для
   `SOL-132/141` и low-level `ASSEMBLY_NARROW_TYPE`.
5. **Halmos/Medusa:** optional bootstrap + сравнение с Forge fuzz.
6. **On-chain:** proxy resolution, multiple verified sources, chain-specific
   RPC presets.
7. **Документация:** держать `STAGE14_REPORT.md` и `SOLGUARD_14_REPORT.md` в
   синхроне с изменениями.

---

## 12. Правила для агента

- Не менять immutable shell `CenturionAttack.t.sol` вне маркера.
- Не подменять реальные проверки на `assertTrue(true)`.
- Все новые детекторы/правила сопровождать негативными и позитивными тестами.
- После изменений запускать `cargo fmt`, `clippy`, `cargo test`, `pytest`.
- Для PoC: PASS только при измеримом impact; иначе `refuted/skipped`.
- Не выдавать `inconclusive` за подтверждённую уязвимость.
- Не коммитить секреты/API-ключи.
