# Centurion: отчёт по четырём реализованным блокам

**Проект:** SolGuard / Centurion
**Версия:** 1.0.6
**Репозиторий:** `C:\Users\andre\OneDrive\Documenten\Проект по умолчанию\solguard`
**Синхронизированная копия:** `D:\solguard`
**Дата отчёта:** 6 декабря 2026
**Последний коммит:** `v1.0.6` — телефонный workbench и Stage 14.1–14.4

---

## 1. Краткое резюме

> Примечание по нумерации: сообщения с Task 1 и Task 2 пришли подряд, поэтому
> классификатор/сканер и генератор инвариантов были закоммичены в одном
> коммите `040fefc`. Ниже они разделены по смыслу на блоки 1 и 2.

Реализованы четыре связанных блока Centurion:

1. **База знаний 2016–2026, классификатор вертикалей и сканер EVM/компиляторных ловушек.**
2. **Генератор доменных инвариантов, Foundry/Medusa handlers, Weird ERC-20 моки и symbolic runners.**
3. **Замкнутый 5-ступенчатый пайплайн поиска уязвимостей и DeFiHackLabs-style fork-PoC.**
4. **Судейский калибратор Immunefi v2.3 / Sherlock / Cantina / Guardian / Remedy и Centurion UI.**

Ключевые цифры:

| Показатель | Значение |
| --- | ---: |
| Карточек базы знаний | **147** |
| Категорий KB | **19** |
| Проверок Perp DEX | **40** |
| Symbol Grounding символов | **939** |
| BGE-M3 индекс | **147 × 1024** (`vectors.npz`) |
| Foundry | **1.10.1** (`forge` + `anvil`) |
| Python-тестов (pytest) | **54 passed** |
| Rust-тестов | **234 passed** |
| CI runs | 9 успешных run + релизы `v1.0.0`–`v1.0.6` |
| Файлов в `D:\solguard` | **344** |

---

## 2. Блок 1 — база знаний, классификатор, EVM-сканер

### 2.1. Структура знаний

Создан каталог:

```text
vuln_db/raw/kb_2026/
├── cards.jsonl          # machine-readable корпус
├── manifest.json        # 147 карточек, 19 категорий
├── README.md
└── kb2026-*.md          # 147 человекочитаемых карточек
```

Каждая карточка содержит обязательные пять атрибутов:

1. **Суть**
2. **Корневая причина**
3. **Антипаттерн**
4. **Метод детекции**
5. **Маппинг Immunefi / C4 / Sherlock**

Покрытие:

- OWASP SC01/SC03/SC04/SC05/SC06/SC07/SC08/SC09/SC10;
- signatures/EIP-712/ERC-2612/ERC-2771;
- Spot DEX/Uniswap v4 Hooks;
- Intent/ERC-7683;
- ERC-4626/Lending/Stablecoin;
- RWA;
- **все 40 Guardian-проверок Perp DEX**;
- LRT/Staking/DAO;
- Bridge;
- 24+ weird ERC-20;
- 6 edge-кейсов ERC-20;
- 5 hybrid-векторов.

Генератор:

```text
scripts/kb_seed_2026.py
scripts/generate_kb.py
```

Детерминированная проверка:

```powershell
python scripts/generate_kb.py --check
```

### 2.2. RAG-индексация

`scripts/rank_vectors.py` реализует:

- BGE-M3 backend (`BAAI/bge-m3`) через `FlagEmbedding` или `sentence-transformers`;
- Symbol Grounding:
  - Solidity-идентификаторы;
  - ERC/EIP-номера;
  - селекторы и адреса;
  - алиасы (`TSTORE -> EIP-1153`, `ERC4626 -> vault/shares/inflation`, `ERC7683 -> intent/solver/filler`, `Permit2 -> witness/nonce/deadline` и т.д.);
- офлайн-режим `--symbols-only`;
- lexical fallback для `--query` без модели;
- `vuln_db/index/symbol_index.json` — **147 карточек, 939 символов**;
- `--self-test` проверяет наличие всех пяти атрибутов.

Полный векторный индекс:

```powershell
pip install -r vuln_forge/requirements-rag.txt
python scripts/rank_vectors.py --build
python scripts/rank_vectors.py --query "read-only reentrancy oracle" --top-k 5
```

В текущем окружении собран **полный BGE-M3-индекс**:
`147 × 1024` векторов, `vuln_db/index/vectors.npz` (~560 КБ), модель
`BAAI/bge-m3` загружена через `FlagEmbedding`. Поиск по смыслу проверен
запросом `read-only reentrancy oracle` (первый результат — KB26-0008).

### 2.3. Классификатор вертикалей

`vuln_forge/core/vertical_classifier.py` поддерживает 10 архетипов:

1. Uniswap v4 Hook
2. Intent / ERC-7683
3. ERC-4626 / Lending / Stablecoin
4. RWA
5. Perp DEX
6. LRT / Staking / DAO
7. Bridge
8. L2
9. ERC-4337 / EIP-7702
10. ZK Verifier

Классификатор:

- извлекает контракты, функции, импорты и state-переменные;
- считает взвешенные семантические сигналы;
- использует бонусы по именам контрактов/файлов;
- возвращает primary/secondary архетипы, confidence, matches и релевантный пакет инвариантов;
- для Perp DEX подтягивает все 40 проверок из KB.

Пример:

```powershell
python -m vuln_forge classify src/ --json
```

### 2.4. Сканер EVM/компиляторных ловушек

`vuln_forge/core/low_level_scanner.py` проверяет:

- solc 0.8.28–0.8.33 + transient storage (TSTORE poison);
- `tx.origin == msg.sender`;
- `extcodesize == 0` и EIP-7702 delegated EOA;
- TSTORE без явной очистки;
- SELFDESTRUCT после EIP-6780;
- строгое `address(this).balance == internalBalance`;
- low-level `.call` без gas cap;
- неограниченный returndata / Returnbomb;
- Yul overwrite `0x40`/`0x60`;
- удаление элементов `bytes` в памяти;
- assembly narrowing (`uint8`/`address`/`bool`);
- `sdiv(type(int256).min, -1)`;
- `return` внутри modifier;
- `abi.encodePacked` с несколькими динамическими аргументами;
- L2: `applyL1ToL2Alias`, `sequencerUptimeFeed`, `block.number` deadlines;
- ERC-4337: `userOpHash`, `validationData` bit packing, `postOp` gas;
- устаревший Vyper < 0.4.0.

Выход — JSON с `severity`, `code`, `file`, `line`, `recommendation`, `evidence`.

---

## 3. Блок 2 — инварианты, handlers и Weird ERC-20

### 3.1. InvariantSuiteBuilder

`vuln_forge/generators/foundry_suite_gen.py` генерирует:

- 6 классов инвариантов:
  - solvency;
  - conservation;
  - roundtrip;
  - share/BPT monotonicity;
  - state consistency/order independence;
  - callback-safe invariants для read-only reentrancy.
- `CenturionHandler.sol`:
  - акторы `ALICE`, `BOB`, `CHARLIE`, `ATTACKER`;
  - `useActor`, `_edge` с точками `0,1,2,8,9,max`;
  - ghost-переменные `ghost_depositSum`, `ghost_withdrawSum`, `ghost_feeSum`, `ghost_mintedSum`;
  - donation/micro-deposit spam;
  - `afterInvariant`;
  - `echidna_maximize_profit()` и `invariant_profit_leak()`.
- `CenturionInvariant.t.sol`:
  - `targetContract`;
  - строгий `targetSelector`;
  - профиль `[profile.centurion_fuzz]`:
    - depth 200;
    - runs 1000;
    - max_time_delay 864000;
    - max_block_delay 1000.

### 3.2. Weird ERC-20

`vuln_forge/templates/mocks/WeirdERC20Suite.sol` содержит детерминированные моки:

- `FeeOnTransferToken`
- `RebasingToken`
- `NoReturnBoolToken`
- `ReturnFalseToken`
- `BlocklistToken`
- `PausableToken`
- `ApprovalRaceToken`
- `RevertOnZeroTransferToken`
- `LowDecimalToken`
- `TwoDecimalToken`
- `HighDecimalToken`
- `TransferLessThanMaxToken`
- `Bytes32MetadataToken`

### 3.3. Medusa / Halmos / Certora

- `medusa_runner.py` — optimization config (`optimization: true`, `seqLen`, `testLimit`) и команда `medusa fuzz --config`.
- `halmos_runner.py` — `--loop = max_array_len + 2`, solver timeout, без слепой суммаризации сложных `mulDiv`/rounding функций.
- `certora_runner.py` — `-optimisticSummary false` и явный loop unroll.

---

## 4. Блок 3 — замкнутый 5-ступенчатый пайплайн и fork-PoC

### 4.1. run_closed_loop_audit

`vuln_forge/core/orchestrator.py` реализует пять шагов.

**Шаг 1. Static Recon & Compiler Audit**

- `scan_low_level_traps()`;
- Slither и Aderyn, если установлены;
- версия solc, assembly, TSTORE, tx.origin, callbacks.

**Шаг 2. Vertical Classification & Invariant Loading**

- `classify_vertical()`;
- загрузка доменных инвариантов;
- KB-срез: для Perp DEX — 40 карточек, для Hook/Intent/Lending/RWA — соответствующие.

**Шаг 3. Iterative Refutation via Execution**

Генерируются и запускаются шесть стресс-паттернов:

- donation 1 wei при `totalSupply == 0`;
- 50–65 микро-операций на 8–9 wei;
- multicall/TSTORE/read-only reentrancy;
- Returnbomb/EIP-150;
- recursive tick lock на 1–2 wei;
- слэшинг 10–50% с полным выходом.

Через `ForgeExecutor` запускается тест. Подтверждёнными остаются только
гипотезы, прошедшие ожидаемый PASS/FAIL; остальные помечаются
`refuted/noise/skipped`.

**Шаг 4. Property Fuzzing & Symbolic Edge Cases**

Извлекаются функции `convertToShares`, `convertToAssets`, `mulDiv` и смежные
math-хелперы. Для них генерируются реальные свойства:

- `convertToAssets(convertToShares(x)) <= x`;
- монотонность `convertToShares(x1) <= convertToShares(x2)` при `x1 <= x2`;
- `mulDiv` не округляет ниже floor и не «утекает» больше 1 wei.

Один и тот же harness содержит `check_*` (Halmos) и `testFuzz_*` (Foundry).
Если Halmos установлен — запускается он; если нет, Centurion автоматически
запускает `forge test` с fuzzing. Никаких `assertTrue(true)` больше нет.

**Шаг 5. Platform Calibration Gate**

Проверяются:

- target resolved;
- fork isolation;
- `vm.label`;
- минимальный капитал;
- flash-loan helpers;
- impact assertions;
- trace command.

Финальный PoC не выпускается, пока gate не пройден.

### 4.2. DeFiHackLabs PoC

`vuln_forge/generators/defihacklabs_poc.py` генерирует:

- `CenturionAttack.t.sol`;
- `EXPORTED_REPORT.md`.

Обязательные элементы:

1. **Fork isolation**
   - `vm.createSelectFork(RPC_URL, FORK_BLOCK)`;
   - `vm.label(...)` для target, attacker, Balancer, Aave, Uniswap.
2. **Реалистичный капитал и flash-loan**
   - `vm.deal(ATTACKER, MINIMAL_CAPITAL)`;
   - Balancer Vault `0xBA12...F2C8`;
   - Aave V3 Pool;
   - Uniswap V3 flash callback;
   - запрет на «бесконечный баланс из воздуха».
3. **Impact assertions**
   - `assertGt(profit, ...)`;
   - `assertGt(stolenShares, ...)`;
   - `vm.expectRevert(...)`;
   - команда `forge test --match-contract CenturionAttack -vvvv`.

### 4.3. Workbench

`vuln_forge/api/workbench.py`:

- `Workbench.audit()`;
- `Workbench.triage()`;
- `Workbench.build_poc()`;
- HTTP endpoints:
  - `GET /health`
  - `GET /last`
  - `GET /` — UI
  - `POST /audit`
  - `POST /triage`
  - `POST /poc`

`POST /poc` блокируется, если после аудита нет валидного калиброванного результата.

---

## 5. Блок 4 — судейский калибратор и UI

### 5.1. Четыре правила

`vuln_forge/core/triage_calibrator.py`:

**Rule 1 — экономика и повторяемость**

- `attack_capital > profit` и нет free scaling → downgrade + warning;
- loss `<0.01%` и `<$10` без повтора → QA/Invalid;
- Sherlock free-repeat → эффективная потеря 100%.

**Rule 2 — платформенные пороги**

- Sherlock: High `>1%` и `>$10`; Medium `>0.01%` и `>$10` при внешних условиях;
- Immunefi v2.3: principal/NFT/freeze/insolvency/governance → Critical;
- unclaimed yield — максимум High;
- Code4rena (legacy, closed May 2026), Cantina, Guardian, Remedy: contest profiles with the High/Medium vocabulary; Code4rena legacy remains available for old reports with a closure warning.

**Rule 3 — OOS и приватный мемпул**

- фильтрация:
  - внешний оракул без манипуляции;
  - внешний depeg;
  - нехватка ликвидности;
  - Sybil/51%;
  - trusted admin abuse, кроме timelock/cap bypass;
- Sherlock front-run на Mainnet/Arbitrum/Optimism/Base/zkSync:
  - High → Medium;
  - Medium → Invalid.

**Rule 4 — дедупликация и PoC-гейт**

- High/Medium/Critical без `poc_passed=True` → Invalid;
- Reentrancy/Access Control/Front-running без `max_severity_path` → Invalid;
- duplicate/known issue → Invalid.

Выход содержит:

- `verdict`;
- `severity`;
- `primary_reason`;
- `reasons`;
- `warnings`;
- ROI;
- victim-loss %;
- effective-loss %;
- `poc_required` / `poc_passed`.

Примеры verdict:

```text
VALID CRITICAL (Immunefi v2.3: Direct Principal Theft; ROI 10.0x)
DOWNGRADED TO MEDIUM (Sherlock: Private Mempool Front-run; ROI 10.0x)
INVALID (Sherlock: Rounding Dust)
```

### 5.2. UI

`vuln_forge/api/static/index.html`:

- переключатель площадки:
  - Immunefi v2.3;
  - Sherlock;
  - Cantina;
  - Guardian;
  - Remedy;
  - Code4rena (legacy, closed May 2026);
- переключатель сети:
  - Mainnet, Arbitrum, Base, Optimism, Polygon, L2;
- форма экономических параметров;
- карточки confirmed-багов с плашкой судейского вердикта;
- авто-подстановка verdict в `EXPORTED_REPORT.md`;
- отображение `EXPORTED_REPORT.md` и трассировки.

Проверен HTTP smoke:

```text
GET /        -> 200, UI
GET /health  -> 200, platform=immunefi
POST /triage -> DOWNGRADED TO MEDIUM (Sherlock: Private Mempool Front-run)
```

---

## 6. Тесты и проверки

### Python

```powershell
python -m pytest -q
# 54 passed
```

Разбиение:

- `tests/test_vuln_forge.py` — 29 тестов (KB, classifier, scanner, generator, closed loop, stress hardening, AI repair, Ollama auto-config, protocol adapters, math properties, on-chain workspace, workbench);
- `tests/test_triage_calibrator.py` — 14 тестов (все 4 правила, platform presets, UI/builder);
- `tests/test_vertical_classifier.py` — 11 тестов (10 архетипов + scan_repository).

### Rust

```powershell
cargo test
# 234 passed, 0 failed
```

`cargo fmt --check` и `cargo clippy --all-targets -- -D warnings` — чистые.

### KB

```powershell
python scripts/generate_kb.py --check
python scripts/rank_vectors.py --self-test
# 147 cards, 5 attributes, symbols extracted
```

### CI

| Commit | Workflow run | Result |
| --- | ---: | --- |
| `040fefc` | `47080380261` | success |
| `d2dc405` | `47081882577` | success |
| `11ca145` | `47083675680` | success |
| `22a5dce` | `47097659972` | success |
| `36ac207` | `47183667362` | success |
| `v1.0.0` | `47183677458` (Release) | success |
| `92d6cc4` | `47651332535` | success |
| `v1.0.1` | `47651335675` (Release) | success |
| `3e903db` | `47655460766` | success |
| `v1.0.2` | `47655471339` (Release) | success |
| `e3b0904` | `47658003769` | success |
| `v1.0.3` | `47658013854` (Release) | success |
| `9202155` | `47660086531` | success |
| `v1.0.4` | `47660099035` (Release) | success |
| `bc23707` | `47661943632` | success |
| `v1.0.5` | `47661955631` (Release) | success |
| `2f98379` | `47771776571` | success |
| `v1.0.6` | `47771791228` (Release) | success |

---

## 7. Карта основных файлов

```text
vuln_db/
├── raw/kb_2026/                    # 147 карточек + cards.jsonl + manifest
└── index/symbol_index.json         # 939 symbols

scripts/
├── kb_seed_2026.py                 # seed taxonomy
├── generate_kb.py                  # генератор карточек
└── rank_vectors.py                 # BGE-M3 + Symbol Grounding

vuln_forge/
├── core/
│   ├── vertical_classifier.py      # 10 архетипов
│   ├── low_level_scanner.py        # EVM/compiler traps
│   ├── invariant_gen.py            # re-export InvariantSuiteBuilder
│   ├── orchestrator.py             # 5-ступенчатый loop
│   ├── execution.py                # Slither/Forge/Halmos adapters
│   └── triage_calibrator.py        # 4 judge rules
├── generators/
│   ├── foundry_suite_gen.py        # handlers + invariants + profile
│   ├── medusa_runner.py
│   ├── halmos_runner.py
│   ├── certora_runner.py
│   └── defihacklabs_poc.py         # CenturionAttack.t.sol + report
├── api/
│   ├── workbench.py                # HTTP workbench
│   └── static/index.html           # UI
└── templates/mocks/
    └── WeirdERC20Suite.sol

tests/
├── test_vuln_forge.py
├── test_triage_calibrator.py
└── test_vertical_classifier.py
```

---

## 8. Ограничения текущего окружения

1. **Foundry установлен и проверен.**
   `forge 1.10.1`, `anvil 1.10.1`; `forge build` на тестовом контракте
   компилирует Solc 0.8.20. Slither, Aderyn, Halmos и Medusa не установлены —
   их отсутствие не блокирует базовый pipeline, соответствующие шаги
   возвращают `skipped` / `inconclusive`.
2. **BGE-M3-эмбеддинги построены.**
   `BAAI/bge-m3`, 147 × 1024, `vuln_db/index/vectors.npz`; Symbol-Grounded
   индекс и `--query` проверены.
3. **Fork-PoC и AI filler.**
   Оболочка `CenturionAttack.t.sol` (fork/label/capital/flash-loan/assert)
   фиксирована. Gemini/DeepSeek/Ollama заполняют только маркер
   `__CENTURION_AI_TODO__`; без API-ключа остаётся явный маркер, а не пустой
   `TODO`. Offline-демо использует детерминированный mock transport.
4. **`low_level_scanner` — эвристический.**
   Финальное подтверждение должно идти через Rust semantic detectors и
   Foundry/Halmos.
5. **UI проверен smoke-тестом и статическим тестом**, полноценный браузерный
   E2E не запускался.

---

## 9. Настройка окружения (13.1)

```text
Foundry: 1.10.1
forge:   C:\Users\andre\.cargo\bin\forge.exe
anvil:   C:\Users\andre\.cargo\bin\anvil.exe
solc:    0.8.20 (forge build smoke test)
```

Установка:

- GitHub release `foundry_v1.10.1_win32_amd64.zip`;
- SHA-256 сверен: `997c006ff3ba51f685886c1cb4d4a81eae3643b531ede0a1b84b312507f46d8e`;
- бинарники `forge`, `anvil`, `cast`, `chisel`, `solar` установлены в
  `C:\Users\andre\.foundry\bin` и продублированы в уже входящий в PATH
  `C:\Users\andre\.cargo\bin`;
- `forge --version` → `1.10.1`;
- `anvil --version` → `1.10.1`;
- `forge build` на минимальном контракте → `Compiler run successful`;
- `forge test` на минимальном `Smoke.t.sol` → `[PASS] testPing()`.

Векторная база:

```powershell
python scripts/rank_vectors.py --build
# 147 cards, 939 symbols, dimension 1024, vectors.npz
python scripts/rank_vectors.py --query "read-only reentrancy oracle" --top-k 3
```

---

## 10. Дополнения 13.2–13.3

### 13.2. SolGuard как единственный static recon

`vuln_forge/core/execution.py` больше не вызывает Slither/Aderyn. Шаг 1
orchestrator использует:

```text
target/release/solguard.exe scan <path> --profile audit --format json
+ scan_low_level_traps()
```

Проверка на фикстуре CorkHook:

```text
step1 status=complete, returncode=0, summary.total=0
```

Добавлен MCP-инструмент `solguard_query_kb`:

- lexical Symbol Grounding по умолчанию (быстро);
- `semantic: true` — BGE-M3 поиск;
- `vertical` filter для hook/intent/lending/RWA/perp/staking/bridge;
- опциональный `triage` payload через `triage_calibrator.py`.

Проверено:

```text
solguard_query_kb -> 2 cards + VALID HIGH (Cantina)
```

Платформы калибратора:

- Immunefi v2.3;
- Sherlock;
- Cantina;
- Guardian;
- Remedy;
- Code4rena — **legacy, closed May 2026**, с предупреждением и списком
  рекомендованных площадок.

### 13.3. AI-заполнение fork-PoC

- `vuln_forge/core/ai_filler.py`: Gemini / DeepSeek / Ollama, только блок
  `__CENTURION_AI_TODO__`.
- `vuln_forge/core/solguard_bridge.py`: вызывает
  `solguard_inspect_function` через MCP и передаёт функции/сигнатуру в контекст.
- `DeFiHackLabsPoCBuilder.fill_with_ai()` сохраняет fork/labels/capital/
  flash-loans/impact assertions неизменными.
- `AIFiller` отклоняет ответы с `TODO`, `pragma`, `import` или попыткой
  переписать контракт.
- Offline-демо `scripts/centurion_demo.py`:
  - CorkHook fixture без PoolManager-проверки;
  - RoundingVault fixture с donation-инфляцией цены shares;
  - AI body: deploy + `vm.deal` + `drain`/donation + `withdraw`;
  - `forge test` для обоих:

```text
[PASS] test_CenturionAttack() (gas: 353504)  # CorkHook
[PASS] test_CenturionAttack() (gas: 624131)  # RoundingVault
profit (wei): 1000000000000000000
stolenShares: 1
```

- `EXPORTED_REPORT.md` содержит judge verdict и structural checks:
  `target_resolved`, `fork_isolation`, `address_labels`, `minimal_capital`,
  `flashloan_helper`, `impact_assertions`, `trace_command`.

### 13.4. Финальный релиз v1.0.0 и полевой прогон

Версия выровнена по всем точкам входа:

```text
Cargo.toml / Cargo.lock       1.0.0
MCP serverInfo                1.0.0
VSIX package.json             1.0.0
solguard --version            1.0.0
```

Полевой прогон на живом чужом проекте:

- `Uniswap/v4-core` @ `bea7f6d`, 46 production-файлов;
- `forge build` — успешно;
- `solguard init opencode` и `solguard init antigravity` — MCP/agent-конфиги
  сгенерированы в репозитории;
- первый `audit` — 3 находки;
- после калибровки детекторов — 0 находок во всех профилях;
- Centurion: `uniswap_v4_hook` confidence 0.9876, 10 инвариантов, 10 KB-карточек;
- live fork mainnet PoolManager:
  `0x000000000004444c5dc75cB358380D2e3dE08A90`, RPC
  `https://ethereum-rpc.publicnode.com`;
- step 3: 0 confirmed, 3 refuted, 7 skipped → `inconclusive`, PoC не экспортирован.

Что показал полевой прогон:

| Проблема | Исправление |
| --- | --- |
| `SOL-139` считал обычный `initialize` признаком upgradeable-контракта | требование upgradeable-base или `initializer`-модификатора |
| `SOL-121` ругался на `(MAX_TICK / tickSpacing) * tickSpacing` | игнорируется идиома округления вниз `(a / b) * b` |
| low-level сканер читал комментарии и `test/` | комментарии вырезаются, `test`/`tests`/`script`/`scripts` исключены |
| `base` в комментарии включал L2-правила для всего проекта | L2-детектор требует сильных индикаторов (`arbitrum`, `optimism`, `l1tol2alias`, `sequencer` и т.п.) |
| `mstore(0x40, add(...))` считался перезаписью free-memory pointer | легитимное выделение памяти исключено |
| `abi.encodePacked(bytes32, bytes32)` считался dynamic | fixed-size объявления проверяются по исходнику |
| `TRANSIENT_NOT_CLEARED` был high для любого TSTORE | `false` признаётся очисткой, остаток понижен до medium |
| stress-скелет мог подтвердить «эксплойт» на адресе без кода | обязательны `target.code.length`, fork и profit-assert |
| static/invariant гипотезы подтверждались случайным падением теста | `runnable=false`, выполнение только через протокол-адаптер |

Итог по low-level сканеру на v4-core:

```text
до:    62 findings, high 15
после: 15 findings, high 0
```

Ограничения:

- live Gemini/DeepSeek не вызывались без `GEMINI_API_KEY`/`DEEPSEEK_API_KEY`;
- Halmos/Medusa не установлены, шаги корректно возвращают `skipped`;
- generic stress-паттерны требуют протокол-специфичных адаптеров, поэтому
  live-прогон завершился `inconclusive`, а не ложным PoC.

### 13.5. Второй fixture и локальный Ollama (post-release)

- `RoundingVault.sol` превращён в реальную donation-инфляцию: `withdraw` считает цену shares от `address(this).balance`, поэтому seed-баланс увеличивает выплату первому вкладчику.
- `scripts/centurion_demo.py` гоняет оба fixture:
  - `--fixture cork|rounding|both` (по умолчанию `both`);
  - `--ai-provider mock|ollama|gemini|deepseek`;
  - mock-прогон детерминированный, Ollama-прогон использует реальную локальную модель.
- `vuln_forge/core/ollama.py` — dependency-free discovery:
  - `/api/tags`, выбор установленной модели (`centurion-deep` → `centurion-fast` → `qwen2.5-coder` → `llama3.1`);
  - нормализация `OLLAMA_HOST` / `SOLGUARD_OLLAMA_BASE_URL` в OpenAI-compatible `/v1`.
- `AIConfig.from_env("auto")` теперь выбирает локальный Ollama, если нет облачных ключей; `SOLGUARD_AI_PROVIDER=ollama` форсирует local, `SOLGUARD_DISABLE_OLLAMA=1` отключает auto-detect.
- `AIFiller` получил compact local-fixture prompt, `deployment_note`/`fixture_contract`/`fixture_deploy_line`, а также `repair()` с compiler/runtime feedback.
- `DeFiHackLabsPoCBuilder.repair_with_ai()` сохраняет immutable shell и заменяет только маркер.
- `python -m vuln_forge ai-check` проверяет провайдера, список моделей и реальный prompt.
- Workbench: `GET /ai/models`, кнопка **Check local models**, auto-выбор Ollama в UI.
- Rust SolGuard: auto-detect локального Ollama при отсутствии ключей, выбор установленной модели, `SOLGUARD_OLLAMA_MODEL` override.

Проверка реального локального AI:

```text
ollama centurion-deep:latest
  CorkHook:     [PASS] attempt 1/5, profit 1 ETH
  RoundingVault:[PASS] attempt 1/5, profit 1 ETH

python -m vuln_forge ai-check --prompt "Return exactly CENTURION_OK"
  provider=ollama model=centurion-deep:latest reply=CENTURION_OK

solguard scan <tx.origin fixture> --ai-verify (auto provider)
  SOL-134 -> ai_status=filtered, structured JSON reason returned
```

`qwen2.5-coder:3b`/`centurion-fast` остаются нестабильными на длинном
fork-шаблоне; `centurion-deep` (7B) проходит compact local-fixture prompt с
первой попытки. Gemini/DeepSeek по-прежнему требуют API-ключей.

### 14.1. Авто-генератор протокол-адаптеров (Шаг 3)

- Шаг 1 теперь сохраняет `solguard.findings` в отчёте orchestrator, а не только summary.
- Для каждого Critical/High finding из поддерживаемых правил:
  - `SOL-133` unprotected callback/hook;
  - `SOL-132` ERC-4626 inflation/rounding;
  - `SOL-129` arbitrary `transferFrom`;
  - `SOL-107` reentrancy;
  - `SOL-126` unprotected initializer;
  - `SOL-141` wrong rounding direction;

  вызывается `solguard_inspect_function` с реальными `contract`/`function` и путём к файлу.
- `vuln_forge/core/adapters.py` строит исполняемый `CenturionAttack.t.sol`:
  - импортирует настоящий контракт;
  - разворачивает его в `setUp` (или подключает live target через fork RPC);
  - генерирует вызов под реальную сигнатуру/параметры;
  - добавляет rule-specific impact assertion;
  - оставляет один `__CENTURION_AI_TODO__` для локальной модели.
- `_run_adapters` вызывает `AIFiller.fill`, затем `forge test`; при compiler/runtime error делает `repair` через `repair_with_ai()` до 3 попыток.
- Гипотезы-адаптеры больше не помечаются `runnable=False`, если SolGuard знает контракт/функцию; `runnable=False` остаётся только для low-level static/invariant гипотез без исполняемого контракта.
- При подтверждении orchestrator пишет `centurion_output/CenturionAttack.t.sol` и `EXPORTED_REPORT.md` с rule/contract/signature/state writes/external calls.

Проверка на `demo_vulnerable.sol`:

```text
python -m vuln_forge audit <tmp-project> --ai-provider auto --iterations 1
status=confirmed
adapter-SOL-126-VulnerableVault-initialize confirmed (attempt 1)
poc=...\centurion_output\CenturionAttack.t.sol
ai={"provider":"ollama","model":"centurion-deep:latest","filled":true}
calibration={target_resolved:true, function_inspected:true,
             adapter_compiled:true, impact_assertion:true, trace_command:true}
```

`SOL-107`/`SOL-129`/`SOL-132`/`SOL-141` адаптеры также генерируются и запускаются; если модели не хватает контекста для сложного протокольного сценария, гипотеза честно получает `refuted`, а не ложный PASS. Конструкторы с массивами/структурами и view-only callbacks без наблюдаемого impact пока помечаются `supported=False` с причиной.

### 14.2. Корпус эксплойтов и Recall/Precision

- Добавлен `benchmarks/exploits/` с 6 парами `vuln.sol`/`safe.sol`:
  - Uniswap v4-style hook без PoolManager sender check (`SOL-133`);
  - arbitrary `transferFrom` (`SOL-129`);
  - classic state-after-call reentrancy (`SOL-107`);
  - ERC-4626 first-depositor donation (`SOL-132`);
  - rounding/truncation (`SOL-132` в текущем детекторе);
  - unprotected initializer (`SOL-126`).
- `scripts/benchmark_centurion.py` копирует каждый case в временный Foundry-проект
  и гоняет полный `run_closed_loop_audit` для vuln и safe.
- Метрики последнего прогона `--ai-provider auto`:

```text
cases:                        6
static recall:                100.0%
static false positive rate:   0.0%
exploit confirmation rate:    100.0%
safe exploit confirmation:    0.0%
AI-filled PoCs:               0 (deterministic rule adapters passed first)
```

- `results.json` фиксирует per-case rules, confirmed adapters и safe status.
- Ollama остаётся встроенным fallback для адаптеров без deterministic body;
  на этом корпусе rule-specific шаблоны закрыли все 6 кейсов без AI.
- Ограничение: корпус намеренно компактный и синтетический; 100% на нём не
  означает 100% recall на произвольном реальном протоколе.

### 14.3. Реальный Foundry property fuzzing (Шаг 4)

- `vuln_forge/core/math_props.py` заменил заглушку `assertTrue(true)`.
- Для `convertToShares`/`convertToAssets` генерируются:
  - `convertToAssets(convertToShares(x)) <= x`;
  - монотонность `convertToShares(x1) <= convertToShares(x2)` при `x1 <= x2`.
- Для `mulDiv(a,b,c)`:
  - результат не ниже floor `(a*b)/c`;
  - результат не больше `floor + 1` (нет утечки больше 1 wei).
- Один harness содержит `check_*` для Halmos и `testFuzz_*` для Foundry.
- Если Halmos не установлен, Step 4 автоматически запускает `forge test` с
  fuzzing (256 runs по умолчанию Foundry).
- Проверка на Vault с корректными conversion-функциями:

```text
step4 status=passed runner=forge-fuzz
[PASS] testFuzz_monotonic_Vault_convertToShares (runs: 256)
[PASS] testFuzz_roundtrip_Vault_convertToShares (runs: 256)
```

- Ограничения: поддержаны 1-аргументные conversion-функции и 3-аргументный
  `mulDiv`; конструкторы с аргументами и нестандартные сигнатуры пока
  пропускаются, а не подменяются фиктивным `assertTrue`.

### 14.4. One-command live on-chain audit (`--address` + `--chain`)

- `vuln_forge/cli.py`:
  ```powershell
  python -m vuln_forge audit --address 0x... --chain mainnet --rpc-url ...
  ```
  `path` теперь опционален; адресный режим вызывает `core/onchain.py`.
- Rust `scan-address` переведён на Sourcify v2:
  `GET /server/v2/contract/{chainId}/{address}?fields=all`; Etherscan V2 остаётся
  fallback при наличии `ETHERSCAN_API_KEY`.
- Sourcify source tree материализуется в стабильный кэш:
  `%TEMP%\solguard-onchain-cache\<chainId>\<address>`; JSON теперь содержит поле
  `workspace`.
- `prepare_workspace()` добавляет `foundry.toml` (`src="."`, `test="test"`) и
  минимальный `forge-std` shim, чтобы fork-проверки могли запускаться без
  исходного репозитория протокола.
- `run_onchain_audit()` передаёт живой адрес как `target` и `rpc_url` в
  orchestrator: Step 3 запускает stress/fork-тесты против deployed code.
- Проверка на mainnet WETH
  `0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2`:
  - Sourcify v2 full match, 1 файл, workspace создан;
  - `status=inconclusive` (0 high/critical findings — ожидаемо);
  - stress-тесты выполнились, `3 noise` и `8 skipped`, без compiler_error;
  - `onchain` metadata содержит address/chain/workspace/source.
- Ограничения: verified source с внешними import’ами всё ещё требует
  remappings/зависимостей; proxy-контракты и нестандартные конструкторы могут
  требовать ручного workspace.

### 14.5. Phone workbench и мобильный доступ

- `scripts/phone_access.py` запускает workbench на `0.0.0.0`, печатает tokenized LAN URL, QR-код и при необходимости поднимает Cloudflare Quick Tunnel.
- Workbench получил:
  - token auth (`X-Centurion-Token` / `?token=`), `/health` и UI-shell публичны;
  - mobile CSS, PWA manifest + icon;
  - поля verified address / chain / RPC и on-chain audit через `run_onchain_audit`.
- Проверено:
  - LAN `health`/`ai/models` — 200;
  - public tunnel `/health` — 200, `/ai/models` — 200;
  - без токена `/ai/models` — 401.
- Инструкция: `PHONE_ACCESS.md`; на телефоне открыть ссылку/QR и Add to Home Screen.

---

## 11. Итог

Четыре блока образуют замкнутую цепочку:

```text
KB / RAG
  -> классификация архетипа
  -> низкоуровневый скан
  -> 6 стресс-инвариантов
  -> forge-подтверждение
  -> Halmos edge cases
  -> judge calibration
  -> fork-PoC + EXPORTED_REPORT.md
```

Все изменения закоммичены, отправлены в `origin/main`, CI зелёный,
`D:\solguard` синхронизирован.
