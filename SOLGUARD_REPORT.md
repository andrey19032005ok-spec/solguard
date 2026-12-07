# SolGuard — итоговый отчёт о разработке

**Проект:** SolGuard — семантический статический анализатор Solidity  
**Версия:** 1.0.6
**Период разработки:** 27 ноября – 6 декабря 2026
**Дата отчёта:** 6 декабря 2026
**Статус:** Step 5, Stage 6.1–6.4, Stage 7.1–7.4, Stage 8.1–8.4, Stage 9.1–9.4, Stage 10.1–10.3, Stage 11.1–11.3, Stage 12.1–12.4, Centurion 13.1–13.5 и Stage 14.1 завершены, полевой прогон Uniswap v4-core и локальный Ollama выполнены

> Отчёт описывает весь путь проекта: от ядра анализатора и первых детекторов до веб-студии, AI-аудита, on-chain сканирования, LSP, VS Code и GitHub Action.

---

## 1. Краткое резюме

SolGuard — локальный анализатор безопасности Solidity-контрактов, написанный на Rust. Он не требует `solc`, Node.js или сторонних сервисов: исходники парсятся через `solang-parser`, после чего собственный семантический слой строит модель контрактов, функций, состояния, наследования и графа вызовов. На этой модели работают 28 детекторов уязвимостей.

Практически работа включала: проектирование архитектуры и модели данных, реализацию парсера/семантики/графа вызовов, написание 28 детекторов с негативными тестами, интеграцию AI и on-chain источников, разработку Studio и отчётности, создание LSP/VS Code/GitHub Action, workspace-режим LSP с VFS и AST-кэшем, поддержку EIP-1153 и современных DeFi-интерфейсов, релизные бинарники, `--fail-on`, VSIX-упаковку, полевой стресс-тест, батчинг AI, хирургическую зачистку FP Stage 7.1, ось уверенности и профили `ci`/`default`/`audit` Stage 7.2, лексер-безопасный shim, дисковый AI-кэш и multi-root LSP Stage 7.3, precision-gate, CI-зачистку 22→1, живую проверку VS Code и GitHub rollout Stage 7.4, инкрементальный git-diff-скан Stage 8.1, три детектора EVM 2026 Stage 8.2, LSP-автофиксы Stage 8.3, межконтрактный граф Stage 9.1, лёгкий taint-анализ Stage 9.2, усиление SOL-105/129 и SOL-136/137 Stage 9.3, переименование бинарника Stage 9.4, верификацию PoC Stage 10.1, три семантических детектора Stage 10.2, crates.io-метаданные и воспроизводимый бенчмарк Stage 10.3, встроенный MCP-сервер Stage 11.1, три детектора округления и точности Stage 11.2, документацию и precision gate Stage 11.3, one-command интеграцию `solguard init` Stage 12.1, Gemini/Ollama-провайдеры и MCP Prompts/Resources Stage 12.2, генератор stateful invariant harness и шестой MCP-инструмент Stage 12.3, проверку совместимости версий `diff-upgrade` и седьмой MCP-инструмент Stage 12.4, Centurion 13.1–13.4, а также финальную проверку сборки, линтеров, 234 тестов и полевого прогона v1.0.0.

Вокруг ядра построена полноценная экосистема:

- CLI с форматами `pretty`, `json`, `sarif`, `markdown`;
- ось уверенности `High`/`Medium`/`Low`, профили `ci`/`default`/`audit` и `--min-confidence`;
- SolGuard Studio — локальная веб-студия с подсветкой находок, AI-действиями, экспортом и интерактивным SVG-графом вызовов;
- сканирование верифицированных контрактов on-chain через Sourcify и Etherscan;
- опциональный AI-аудит через DeepSeek: verify, deep, fix, PoC;
- `solguard.toml` и стабильный baseline;
- LSP-сервер с multi-root workspace, VFS-overlay и кэшем AST, плюс VS Code-расширение без npm-зависимостей;
- персистентный AI-кэш `.solguard-cache/ai.json` для verify/fix/poc;
- precision-gate на реальных FP-паттернах (Solady Yul, OZ ReentrancyGuard/ERC721, Uniswap v4, proxy self-delegate, balance snapshot, authorized execute, mocks/ext/wake);
- composite GitHub Action с загрузкой SARIF, checksum-проверкой релиза и `fail_on`;
- 234 автоматических теста (Rust) и 53 pytest-теста, чистые `fmt` и `clippy`.

### Ключевые цифры

| Показатель | Значение |
| --- | ---: |
| Детекторов | 28 |
| MCP-инструментов | 8 |
| MCP-промптов | 3 |
| MCP-ресурсов | 1 |
| Тестов | 234 Rust + 53 Python (все passed) |
| Файлов в проекте | 344 (синхронизированная копия `D:\solguard`) |
| Объём проекта | 1,48 МБ |
| Rust-код | 33 107 строк (24 464 production + 8 643 теста) |
| `crates.io` пакет | 61 файл, 237,9 КиБ compressed |
| Бенчмарк 395 файлов | 1,27 с warm, 207,9 МБ RSS, 30/1/31 |
| UI (JS/HTML/CSS) | 1 326 строк |
| VS Code extension | 327 строк |
| Release-бинарник | около 6,6 МБ |
| Базовый fixture | 17 находок (12 правил) |
| Step 6.2 fixture | 7 находок, все 5 новых правил |

---

## 2. Задача

Ручной аудит Solidity требует много времени, а существующие инструменты часто зависят от `solc`, Node.js, внешних API или тяжёлых фреймворков. Цель проекта — получить быстрый, автономный и расширяемый анализатор, который:

1. Работает локально и не отправляет код наружу без явного AI-флага.
2. Понимает не только отдельные строки, но и семантику: наследование, модификаторы, вызовы, запись состояния, Yul.
3. Даёт минимум ложных срабатываний за счёт анализа потока вызовов и контекста.
4. Встраивается в реальный рабочий процесс: CLI, IDE, веб-отчёт, CI.
5. Позволяет подавлять известные находки и не шуметь на повторных сканах.

---

## 3. Технологический стек и ограничения

| Слой | Решение |
| --- | --- |
| Язык | Rust 2021, `rust-version = 1.80` |
| Парсинг Solidity | `solang-parser` 0.3.5, без `solc` |
| Параллелизм | `rayon` |
| CLI | `clap` |
| Терминальный вывод | `ariadne`, `colored` |
| Сериализация | `serde`, `serde_json` |
| HTTP-сервер | `tiny_http` |
| HTTP-клиент / TLS | `ureq` + `rustls` |
| Конфигурация | `toml` |
| Обход файлов | `walkdir` |
| UI | встроенные HTML/CSS/JS через `include_str!`, без CDN и npm |

Принципиальные ограничения, которые соблюдались:

- **Никакого C/OpenSSL.** TLS реализован через `rustls`.
- **Никакого Node.js/npm для Studio.** Все ассеты встроены в бинарник.
- **Никакого `solc`.** Парсер и семантическая модель полностью свои.
- **Windows GNU toolchain.** Сборка проверена на `stable-x86_64-pc-windows-gnu` с WinLibs; проект также переносим на Linux, что используется в GitHub Action.
- **Офлайн по умолчанию.** Сеть задействуется только при on-chain сканировании или явных `--ai-*` флагах.

---

## 4. Архитектура

### 4.1 Карта модулей

| Файл | Ответственность |
| --- | --- |
| `src/main.rs` | CLI: `scan`, `scan-address`, `serve`, `lsp`, `mcp`, `init`, `package-vsix`; форматы и exit codes |
| `src/engine.rs` | Единый pipeline сканирования: конфиг, детекторы, фильтры, AI, baseline, обогащение находок |
| `src/workspace.rs` | Поиск корня проекта, remappings, импорты, наследование, выбор файлов |
| `src/source.rs` | Span-ы, лексер-безопасный parser shim, форматирование ошибок парсинга |
| `src/ast.rs` | Обход AST: statements, expressions, вложенные конструкции |
| `src/sema.rs` | Семантическая модель: контракты, функции, состояние, вызовы, граф, Yul |
| `src/detector.rs` | Трейт `Detector`, `Finding`, `Severity`, `Confidence`, `Summary` |
| `src/detectors/` | 28 файлов детекторов |
| `src/reporter.rs` | `pretty`, JSON, SARIF, Markdown, HTML-конвертер, контекст кода |
| `src/ai.rs` | DeepSeek/Gemini/Ollama/custom: verify/deep/fix/poc, промпты, разбор ответов, дисковый кэш |
| `src/onchain.rs` | Sourcify v2, Etherscan V2, кэш-воркспейс, chain aliases |
| `src/server.rs` | REST API и раздача встроенной Studio |
| `src/ui/` | `index.html`, `styles.css`, `app.js` |
| `src/config.rs` | `solguard.toml`, `[ai]` provider/model/base_url, baseline, fingerprints |
| `src/lsp.rs` | JSON-RPC LSP поверх stdin/stdout, multi-root workspace |
| `src/mcp.rs` | MCP stdio JSON-RPC 2.0, 8 инструментов, 3 промпта, `solguard://rules`, C3 storage layout, taint summary, PoC sandbox, fuzz harness, upgrade diff, Centurion KB/triage |
| `src/init.rs` | `solguard init` для OpenCode/Gemini/Antigravity/pre-commit, JSON-merge, agent rules/workflows |
| `editors/vscode/` | Dependency-free VS Code client |
| `action.yml` | Composite GitHub Action |
| `tests/` | 20 интеграционных наборов + фикстуры |

### 4.2 Поток анализа

```text
CLI / Studio / LSP
        │
        ▼
    engine.rs
        │
        ├── workspace.rs ──► source.rs ──► solang-parser ──► sema.rs
        │                                              │
        │                                              ▼
        │                                        12 detectors
        │                                              │
        ▼                                              ▼
 config / suppress / severity / AI / baseline ──► findings
        │
        ▼
 reporter.rs ──► pretty / JSON / SARIF / Markdown / HTML
```

### 4.3 Семантическая модель

`src/sema.rs` — самый крупный модуль проекта (2 431 строка). Он строит:

- контракты, интерфейсы, библиотеки и их отношения;
- функции, конструкторы, fallback/receive, модификаторы;
- state variables и их чтение/запись;
- наследование, в том числе кросс-файловое;
- граф вызовов внутри контракта и транзитивные вызовы;
- внешние взаимодействия: `call`, `delegatecall`, `staticcall`, `callcode`, `send`, `transfer`, `safeTransfer`;
- Yul/inline assembly: `call`, `delegatecall`, `selfdestruct`, `sstore`, `callvalue`;
- признаки `msg.value`, `tx.origin`, `block.timestamp`, `block.chainid` и т.п.;
- inline-подавления и привязку находок к контракту/функции.

Именно семантика, а не regex, позволяет отличать:

- native `transfer(address)` от ERC20 `transfer(address,uint256)`;
- обычное чтение `tx.origin` от авторизации через `tx.origin`;
- `MathLib.max(a,b)` от внешнего вызова;
- `nonReentrant`/CEI-паттерн от реального нарушения порядка;
- запись в nonce от простого чтения.

### 4.4 Workspace и импорты

`workspace.rs` находит корень проекта по маркерам:

- `foundry.toml`;
- `remappings.txt`;
- `solguard.toml`;
- `node_modules/`;
- `lib/`.

Поддерживается:

- `remappings.txt` и remappings из `foundry.toml`;
- `lib/openzeppelin-contracts/...`, `node_modules/...`;
- транзитивные импорты;
- наследование state variables, функций и модификаторов;
- `using ... for` и библиотечные вызовы;
- исключение `lib/`, `node_modules/`, `test/`, `tests/`, `script/`, `*.t.sol`, `*.s.sol` по умолчанию;
- флаги `--include-libs` и `--include-tests`.

Импортированные библиотеки парсятся для наследования, но не попадают в отчёт без явного флага.

---

## 5. Что реализовано за всё время

### 5.1 Ядро анализатора

- CLI `solguard` с подкомандами `scan`, `scan-address`, `serve`, `lsp`.
- Парсинг Solidity без `solc`, с понятными ошибками и указанием позиции.
- Единый `Detector` trait: id, name, severity, check.
- Модель `Finding`: правило, заголовок, описание, рекомендация, локация, secondary spans, контракт, функция, fingerprint.
- Сортировка находок по позиции, severity и rule id.
- Подсветка primary/secondary spans в терминале через `ariadne`.
- JSON-вывод со сводкой и всеми полями находок.
- Exit codes: `0` — чисто (или ниже `--fail-on`), `1` — есть находки на пороге, `2` — ошибка анализа/AI. Без `--fail-on` любая находка даёт 1.
- Параллельное сканирование файлов через `rayon`.

### 5.2 Детекторы

Все 28 правил:

| ID | Правило | Severity | Что обнаруживает |
| --- | --- | --- | --- |
| SOL-104 | `unchecked-low-level-call` | High | низкоуровневый вызов, результат которого отброшен: bare `call`/`delegatecall`/`staticcall`/`send`, включая Yul `pop(call(...))` |
| SOL-105 | `unprotected-selfdestruct-or-delegatecall` | Critical | `selfdestruct`/`delegatecall` в доступной функции без авторизации, с caller-controlled/parameter/mutable target |
| SOL-107 | `reentrancy-state-change` | Critical | внешнее взаимодействие до записи состояния; напрямую или через внутренний вызов; Yul `sstore` |
| SOL-115 | `tx-origin-authorization` | Critical | `tx.origin` в `require`/`assert`, условиях `if`/циклов, сравнениях; `msg.sender == tx.origin` уходит в SOL-134 |
| SOL-120 | `msg-value-in-loop` | High | `msg.value`/`callvalue()` в цикле или во внутренней функции, вызванной из цикла |
| SOL-121 | `divide-before-multiply` | Medium | деление до умножения; константная арифметика игнорируется |
| SOL-122 | `unchecked-erc20-return` | High | bare ERC20 `transfer`/`transferFrom`; native one-arg `transfer` не считается ошибкой |
| SOL-123 | `weak-randomness` | Medium | `block.timestamp`/`difficulty`/`prevrandao`/`blockhash` в `keccak256` или modulo |
| SOL-124 | `donation-attack-balance` | High | точное сравнение `address(this).balance` или `balanceOf(address(this))` в guard-условии |
| SOL-125 | `unsafe-ecrecover-or-replay` | High | отсутствие проверки recovered address на `address(0)` и/или отсутствие chain-id/nonce-защиты в exposed-функции |
| SOL-126 | `unprotected-initializer` | Critical | exposed `initialize`/`init`, пишущий state без `initializer`/`reinitializer` или boolean-guard |
| SOL-127 | `missing-slippage-protection` | High | DEX swap/deposit с `amountOutMin`/`amountOutMinimum`/`minShares`/`minOut` равным нулю |
| SOL-128 | `stale-oracle-price` | High | `latestRoundData()` без `updatedAt`-свежести, положительного `answer` и проверки `answeredInRound`/`roundId` |
| SOL-129 | `arbitrary-from-erc20` | Critical | exposed `transferFrom`/`safeTransferFrom`, где `from` приходит из параметра вместо `msg.sender` |
| SOL-130 | `storage-collision-upgradeable` | Critical | upgradeable-база без финального `uint256[N] private __gap`, неверный порядок gap или незащищённый `_authorizeUpgrade` |
| SOL-131 | `transient-storage-not-cleared` | High | публичный `tstore` без финального обнуления слота; утечка transient-состояния между вызовами multicall |
| SOL-132 | `erc4626-inflation-or-rounding` | High | прямое `balanceOf(address(this))` в цене shares без virtual offset или округление в пользу пользователя в withdraw/redeem |
| SOL-133 | `unprotected-callback-or-hook` | Critical | exposed callback/hook Uniswap v3/v4, Algebra/Pancake или flash-loan с записью state/внешним вызовом без `msg.sender`, модификатора или validator-проверки |
| SOL-134 | `eip7702-broken-eoa-assumption` | High | `msg.sender == tx.origin` или `msg.sender.code.length == 0` как EOA-проверка; Yul `caller()`/`origin()`/`extcodesize` |
| SOL-135 | `unsafe-permit-or-infinite-deadline` | Medium | внешний `permit` вне `try/catch` перед `transferFrom`/`deposit` или `type(uint256).max` в deadline/expiration/sigDeadline |
| SOL-136 | `arbitrary-external-call-target` | Critical | raw `target.call(data)`, где target и data приходят из calldata, без whitelist/авторизации и фиксированного селектора |
| SOL-137 | `cross-contract-reentrancy` | Critical | public caller без лока вызывает workspace-callee с внешним вызовом, затем пишет собственный state после возврата |
| SOL-138 | `read-only-reentrancy` | Critical | write-функция с локом обновляет state после внешнего вызова, а публичная price/share view без лока читает этот state и вызывается из другого контракта workspace |
| SOL-139 | `delegate-storage-collision-or-uninitialized-impl` | Critical | upgradeable implementation без `_disableInitializers()` в конструкторе или proxy/implementation с обычными state-переменными в слоте 0 разных типов/имён |
| SOL-140 | `fee-on-transfer-balance-assumption` | High | произвольный пользовательский ERC20 `transferFrom`, после которого внутренний баланс/доли начисляются на запрошенный `amount` без измерения фактической дельты |
| SOL-141 | `wrong-rounding-direction` | High | округление вверх для активов/паёв, выплачиваемых пользователю, или вниз для требуемого входа/сжигаемых паёв; обычное деление в exact-output/mint-путях |
| SOL-142 | `asymmetric-scaling-or-decimal-truncation` | High | down-scaling decimals перед долгом/burn/инвариантом без zero-check или floor-масштабирование требуемого входа exact-output swap |
| SOL-143 | `unchecked-zero-truncation-in-fee-or-index` | Medium | dust-комиссия округляется в ноль и обходит протокол, либо приращение reward/index усекается в ноль при всё ещё обновляемом timestamp |

Для каждого правила есть положительные и отрицательные тесты. Особое внимание уделено ложным срабатываниям:

- SOL-104 не срабатывает, если результат присвоен, обёрнут в `require` или используется в условии.
- SOL-107 учитывает `nonReentrant` и корректный CEI-порядок.
- SOL-115 не считает любое чтение `tx.origin` уязвимостью и не дублирует `msg.sender == tx.origin` — это SOL-134.
- SOL-122 отличает native transfer от ERC20.
- SOL-124 не срабатывает на `>=`/`<=`/неравенства.
- SOL-127 не срабатывает на ненулевой `minOut` и на вызовы без slippage-параметров.
- SOL-125 отдельно проверяет zero-signer и replay-защиту.
- SOL-126 принимает `initializer`-модификатор и собственный boolean-guard.
- SOL-128 считает проверки во внутренней/вызывающей обёртке покрытием и требует freshness + positive + round.
- SOL-129 пропускает `msg.sender` и явный `require(from == msg.sender)`.
- SOL-130 принимает валидный финальный gap и namespaced storage, проверяет только upgradeable-базы.
- SOL-131 не срабатывает на финальный `tstore(slot, 0)` и на internal-функции без публичного входа.
- SOL-132 принимает virtual offset и floor-округление в `redeem`.
- SOL-141 не срабатывает на библиотеки, корректное protocol-favouring округление и уже покрытые SOL-132 `withdraw`/`redeem` направления; High — только явный `mulDivUp`/`mulDivDown`/`Math.Rounding`, Medium — обычное деление в required-input путях.
- SOL-142 пропускает `library`, учитывает `require(scaled > 0)`/`if (scaled == 0)` и upward-scaling; High — только при прямом изменении reserve/invariant.
- SOL-143 требует реальный fee-transfer или timestamp-write; `minAmount`, `fee > 0` и `require(increment > 0)` подавляют находку.
- SOL-138 требует лок на write-пути (поэтому не дублирует SOL-107), view без `nonReentrant`/storage-lock и реальный cross-contract вызов из воркспейса; `address(this).balance` учитывается только при ETH-вызове.
- SOL-139 пропускает abstract/mock-контракты, ERC-1967/ERC-7201 namespaced storage и реализации без обычных state-переменных.
- SOL-140 не срабатывает на `balanceAfter - balanceBefore` и на immutable/constant токен; для произвольного токена остаётся Medium, чтобы не шуметь в `ci`.

### 5.3 Подавление находок и приоритеты

Inline-подавления:

```solidity
// solguard-disable-next-line SOL-104
recipient.send(1 ether);

// solguard-disable-next-line
recipient.send(1 ether);
```

Директива действует на следующую физическую строку. Без rule id подавляет всё на этой строке.

Приоритет фильтров:

1. `--min-severity` из CLI;
2. `min_severity` из `solguard.toml`;
3. значение по умолчанию `low`.

Disabled rules и inline-подавления применяются после детекторов, но до baseline и отчёта.

### 5.4 AI-аудит (DeepSeek)

AI — опциональный слой, который не включается без флага.

```powershell
$env:DEEPSEEK_API_KEY = "sk-..."
cargo run --quiet -- scan . --ai-verify
cargo run --quiet -- scan . --ai-deep
cargo run --quiet -- scan examples/demo_vulnerable.sol --ai-fix
cargo run --quiet -- scan examples/demo_vulnerable.sol --ai-poc
```

Возможности:

- `--ai-verify` — отправляет компактный контекст функции, графа вызовов и состояния; просит строгий JSON `{confirmed, reason}`; скрывает отклонённые находки и помечает подтверждённые `[AI: CONFIRMED]`;
- `--show-filtered` — оставляет отклонённые с пометкой `[AI: FILTERED]`;
- `--ai-deep` — ищет экономические/логические проблемы, добавляет `AI-LOGIC`;
- `--ai-fix` — генерирует unified diff;
- `--ai-poc` — генерирует шаблон Foundry-теста для High/Critical;
- `--ai-model` — модель, по умолчанию `deepseek-chat`;
- `--ai-verify` — параллельный пул (4 потока по умолчанию, `SOLGUARD_AI_THREADS`), таймаут `SOLGUARD_AI_TIMEOUT_SECS`, retry на HTTP 429/5xx;
- бенчмарк на 17 находках и mock-задержке 120 мс: 1 поток — 2.19 с, 2 — 1.13 с, 4 — 0.64 с (~3.4×);
- без ключа — понятная ошибка с инструкцией, а не паника;
- HTTP через `ureq` + `rustls`, без OpenSSL;
- тесты AI работают через локальный mock HTTP, без реальных токенов.

### 5.5 On-chain сканирование

```powershell
cargo run --quiet -- scan-address 0x... --chain base --format pretty
```

Поддерживаются chain aliases:

- `ethereum` / `1`
- `arbitrum` / `42161`
- `base` / `8453`
- `bsc` / `56`
- `optimism` / `10`
- `polygon` / `137`

Логика:

1. Sourcify v2 (без ключа).
2. Если исходников нет — Etherscan V2 при наличии `ETHERSCAN_API_KEY`.
3. Multi-file дерево и metadata remappings записываются во временный cache workspace.
4. Дальше работает обычный pipeline: импорты, наследование, Yul, детекторы, AI, отчёты.

Для тестов и приватных gateway предусмотрены `SOURCIFY_BASE_URL` и `ETHERSCAN_BASE_URL`. Интеграционные тесты используют локальные mock-серверы.

### 5.6 SolGuard Studio

```powershell
cargo run --quiet -- serve --port 8080
```

Studio — локальная веб-студия без CDN и npm. Возможности:

- вкладки: вставить исходник / локальный workspace / on-chain адрес;
- фильтры по severity, правилу и тексту;
- split-view исходника с красной primary- и жёлтой secondary-подсветкой;
- карточки находок с переходом к строке;
- AI Verify / Generate Patch / Generate Foundry PoC для выбранной находки;
- интерактивный SVG-граф вызовов с wheel zoom, drag pan и reset;
- экспорт JSON, SARIF, Markdown;
- print-ready HTML-превью аудиторского отчёта;
- REST endpoints: `/api/health`, `/api/scan/source`, `/api/scan/path`, `/api/scan/address`, `/api/ai/action`.

Граф вызовов строится на клиенте из `nodes`/`edges`, которые отдаёт сервер. Узлы содержат:

- имя и контракт;
- inherited-флаг;
- количество issues;
- максимальную severity;
- признак external call.

Клик по узлу с находками переключает на исходник и выбирает первую связанную находку.

### 5.7 Отчёты

Форматы:

- `pretty` — терминальный отчёт с подсветкой и контекстом;
- `json` — машиночитаемый отчёт;
- `sarif` — SARIF 2.1.0: rules, regions, severity, `relatedLocations`;
- `markdown` — клиентский аудит-отчёт;
- HTML — печатное превью в Studio (Print / Save PDF).

Markdown-отчёт содержит:

- executive summary;
- распределение по severity;
- список проверенных файлов;
- детальные находки;
- call graph;
- code context с маркерами `>>` и `!!`;
- рекомендации;
- AI verdict / patch / PoC, если они есть.

Пути в отчёте делаются относительно корня сканирования, чтобы не утекали абсолютные локальные пути. HTML-конвертер поддерживает заголовки до `<h4>`, таблицы, code fences с language-классом, inline code, bold, списки и horizontal rule; весь пользовательский текст экранируется.

### 5.8 Конфигурация и baseline

`solguard.toml`:

```toml
min_severity = "medium"
disabled_rules = ["SOL-104"]
exclude_paths = ["src/mocks", "test"]
remappings = ["@oz/=lib/openzeppelin-contracts/"]
```

Поведение:

- конфиг ищется от корня проекта;
- CLI `--min-severity` переопределяет конфиг;
- excluded paths не попадают в отчёт, но импорты продолжают парситься для наследования;
- remappings влияют на разрешение импортов;
- disabled rules исключаются из вывода.

Baseline:

```powershell
cargo run --quiet -- scan . --save-baseline solguard-baseline.json
cargo run --quiet -- scan . --baseline solguard-baseline.json
```

Fingerprint состоит из:

- rule id;
- workspace-relative path;
- contract;
- function;
- нормализованной строки исходника.

В fingerprint **намеренно не входят** line number и byte offset. Поэтому добавление пустых строк или сдвиг кода вниз не «воскрешает» уже известные находки. Это проверено отдельным интеграционным тестом.

### 5.9 LSP и VS Code

```powershell
cargo run --quiet -- lsp
```

Реализация:

- JSON-RPC 2.0 поверх stdin/stdout;
- `Content-Length` framing;
- методы: `initialize`, `initialized`, `textDocument/didOpen`, `didChange`, `didSave`, `didClose`, `textDocument/codeAction`, `workspace/didChangeWatchedFiles`, `shutdown`, `exit`;
- workspace-корень из `rootUri` или первого элемента `workspaceFolders`, с тем же поиском `solguard.toml` / `foundry.toml` / `remappings.txt`, что и в CLI;
- VFS-overlay `HashMap<PathBuf, String>` для открытых и изменённых буферов: разрешение импортов сначала смотрит в память, затем на диск;
- двухуровневый кэш: библиотеки `lib/` и `node_modules/` парсятся один раз при старте, активный буфер перепарсивается на `didChange`, sema перестраивается только для затронутой цепочки импортов;
- переанализ открытых зависимых файлов при изменении импортируемого буфера;
- `workspace/didChangeWatchedFiles` сбрасывает конфигурацию и AST-кэш при изменении `solguard.toml`, `foundry.toml` или `remappings.txt` без перезапуска;
- `publishDiagnostics` с `relatedInformation` для вторичных span-ов;
- quick fix: preferred autofix для SOL-115 (`tx.origin` → `msg.sender`) и SOL-122/SOL-104 (`require(call, "...")`), затем suppress `// solguard-disable-next-line <RULE_ID>`;
- корректная работа с URI документа, включая Windows drive letters и percent-encoding.

VS Code-расширение `editors/vscode/`:

- dependency-free клиент на чистом JS;
- настройки `solguard.executable`, `solguard.args`, `solguard.enableRelatedInformation`;
- команда `SolGuard: Restart Language Server`;
- автоматический `didOpen`/`didChange`/`didSave`;
- file watcher для `solguard.toml`, `foundry.toml`, `remappings.txt`, отправляющий `workspace/didChangeWatchedFiles`;
- универсальный маппинг LSP `edit.changes[uri]` в `vscode.WorkspaceEdit` и `isPreferred` в `CodeAction`;
- без npm-пакетов.

### 5.10 GitHub Action

`action.yml` — composite action:

1. скачивает `solguard-<version>-<target>.tar.gz` из GitHub Releases;
2. проверяет архив по `SHA256SUMS`;
3. при `build_from_source: true` вместо скачивания собирает `solguard` из исходников;
4. сканирует target с `--format sarif` и `--fail-on`;
5. всегда загружает SARIF через `github/codeql-action/upload-sarif@v3`;
6. последним шагом валит job, если сработал порог `fail_on`;
7. не пытается загрузить отсутствующий SARIF.

Входы: `path`, `min_severity`, `fail_on` (по умолчанию `high`), `sarif_file`,
`version`, `repository`, `build_from_source`, `args`.

Пример workflow:

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4
  - uses: owner/solguard@v1
    with:
      path: .
      min_severity: low
      fail_on: high
      sarif_file: solguard.sarif
```

---

### 5.11 Что вошло именно в Step 5

| Блок | Реализация |
| --- | --- |
| Новые детекторы | `SOL-125` unsafe ecrecover/replay, `SOL-126` unprotected initializer, `SOL-127` missing slippage protection + positive/negative tests |
| Конфигурация | `src/config.rs`, автозагрузка `solguard.toml`, disabled rules, exclude paths, remappings, CLI override |
| Baseline | JSON-fingerprints без line/byte offset, `--save-baseline` / `--baseline`, тест на сдвиг строк и пустые строки |
| Отчёты | Markdown-аудит, print-ready HTML, относительные пути, code context, call graph, AI verdict/patch/PoC |
| Studio | модальное окно Audit Report, экспорт MD/JSON/SARIF, интерактивный SVG call graph |
| LSP | `src/lsp.rs`: JSON-RPC, diagnostics, relatedInformation, quick fix suppression |
| VS Code | `editors/vscode/`: dependency-free клиент, настройки, restart |
| CI | `action.yml` + workflow: сборка, SARIF, загрузка в Code Scanning |
| QA | 56 тестов на момент Step 5, fmt/clippy, `node --check`, YAML-валидация, release-сборка |

### 5.12 Stage 6.1 — Workspace-режим LSP

| Блок | Реализация |
| --- | --- |
| Корень workspace | `rootUri` / первый `workspaceFolders`; поиск `solguard.toml`, `foundry.toml`, `remappings.txt` как в CLI |
| VFS overlay | `SourceOverlay = HashMap<PathBuf, String>`; `didOpen`/`didChange` кладут буфер в память, импорты ищутся сначала там |
| AST-кэш | `AstCache`: `lib/` и `node_modules/` парсятся один раз при `initialized`; активный буфер перепарсивается на изменение |
| Затронутая цепочка | `Workspace::discover_for_lsp` собирает только активный файл и транзитивные импорты; sema перестраивается для этой цепочки |
| Зависимые файлы | при изменении импортируемого буфера переанализируются открытые документы, которые его используют |
| Watched files | `workspace/didChangeWatchedFiles` сбрасывает конфиг и кэш при изменении `solguard.toml`, `foundry.toml`, `remappings.txt` |
| Инкрементальные правки | `didChange` поддерживает full-text и range-based content changes с UTF-16 позициями |
| VS Code | file watcher отправляет watched-file события без перезапуска сервера |
| Тесты | 4 LSP workspace-теста: наследование из `lib/`, VFS-правка импортируемого файла, перезагрузка `solguard.toml`, смена remappings |

### 5.13 Stage 6.2 — EIP-1153 и пять DeFi-детекторов

| Блок | Реализация |
| --- | --- |
| Sema: transient storage | `tstore`/`tload` учитываются в `FunctionInfo`, `FunctionSemantics` и транзитивных writes; SOL-107 видит transient-изменения и распознаёт lock/unlock-гард |
| SOL-128 | `stale-oracle-price`: `latestRoundData()` без freshness/positive/round-проверок; проверки в обёртке учитываются |
| SOL-129 | `arbitrary-from-erc20`: `transferFrom`/`safeTransferFrom` с `from` из параметра, кроме `msg.sender` и явной проверки |
| SOL-130 | `storage-collision-upgradeable`: missing/misordered `__gap`, malformed gap, unprotected UUPS `_authorizeUpgrade`; namespaced storage принимается |
| SOL-131 | `transient-storage-not-cleared`: публичный `tstore` без финального `tstore(slot, 0)`, включая internal-хелперы |
| SOL-132 | `erc4626-inflation-or-rounding`: прямой `balanceOf(address(this))` без virtual offset, floor в withdraw, ceil в redeem |
| Интеграция | `tests/cases/step62.sol` + CLI-тест регистрации всех пяти правил |
| QA | 82 теста, fmt/clippy, JS/YAML, release-сборка |

### 5.14 Stage 6.3 — Мгновенный CI, релизы и VSIX

| Блок | Реализация |
| --- | --- |
| Release workflow | `.github/workflows/release.yml` на тег `v*`; проверка версии Cargo и tag |
| Targets | `x86_64-unknown-linux-musl`, `x86_64-pc-windows-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin` |
| Артефакты | `solguard-<version>-<target>.tar.gz`, `SHA256SUMS`, `solguard-<version>.vsix` |
| Action download | `curl` архива и checksum-проверка до запуска; кэш не нужен |
| Fallback | `build_from_source: true` собирает бинарник из исходников |
| `--fail-on` | `low`/`medium`/`high`/`critical`/`none`; exit code 1 только при достижении порога |
| SARIF | загрузка всегда до финального fail-step |
| VSIX | `package-vsix` на Rust без npm/Node/`vsce`; ZIP с `[Content_Types].xml` и `extension.vsixmanifest` |
| QA | 87 тестов, fmt/clippy, JS/YAML, release-сборка, проверка ZIP |

### 5.15 Stage 6.4 — Полевой стресс-тест, AI-батчинг и Studio smoke

| Проверка | Результат |
| --- | --- |
| OpenZeppelin v5 `dbb6104` | 233 файла, 30 находок, 0.32 с, паник нет |
| Uniswap v3-periphery `24ccf01` | 53 файла, 7 находок, 0.08 с, паник нет |
| Uniswap v4-periphery `c6e4754` | 69 файлов, 14 находок, 0.11 с, паник нет |
| Solady `ca783f2` | 140 файлов, 63 находки, 0.43 с, паник нет |
| Итого | 495 файлов, 114 находок, 0 паник, 0 подтверждённых эксплойтов |
| FP-разбор | 111 FP (97.4%), 3 требуют контекста модели угроз, 0 confirmed |
| Парсер | same-length shim для зарезервированного `instance`; OZ/Solady теперь парсятся без правки исходников |
| AI batching | 17 находок, mock 120 мс/запрос: 1 поток 2.19 с, 2 потока 1.13 с, 4 потока 0.64 с (~3.4×) |
| Studio | 60-узловой граф: wheel zoom, drag pan, reset; отчёт открывается, `@media print` присутствует |
| Action | YAML/шаги проверены; живой push в GitHub заблокирован отсутствием auth/remote в окружении |

FP-разбор: 30 находок OZ (28 FP + 2 зависят от доверия к underlying-токену), 7 Uniswap v3 (FP), 14 Uniswap v4 (FP), 63 Solady (62 FP + 1 контекстная). Основные источники FP — консервативный SOL-107 на view/trusted-вызовах, SOL-104 на намеренных `pop(staticcall(...))` в библиотеках и SOL-130 на mock/base-контрактах.

### 5.16 Stage 7.1 — Хирургическая зачистка FP

| Механизм | До | После | Эффект |
| --- | ---: | ---: | ---: |
| SOL-104: Yul staticcall/precompile/returndata | 44 | 7 | −84% |
| SOL-107: view/static + storage lock guards | 27 | 13 | −52% |
| SOL-122: ERC721/super/Currency/WETH/V2-pair | 11 | 1 | −91% |
| SOL-130: abstract/mock/leaf | 16 | 0 | −100% |
| **Четыре источника** | **98** | **21** | **−79%** |
| **Все находки** | **114** | **41** | **−64%** |

Финальный полевой прогон после Stage 7.1:

| Репозиторий | Находок | Время |
| --- | ---: | ---: |
| OpenZeppelin v5 | 8 | 1.93 с |
| Uniswap v3-periphery | 4 | 0.07 с |
| Uniswap v4-periphery | 4 | 0.09 с |
| Solady | 25 | 0.35 с |

Ручной триаж 41 находки: 26 FP, 15 контекстных/trusted-call, 0 подтверждённых эксплойтов. Остаточные FP — в основном SOL-105 proxy delegatecall, SOL-121 constant/tick math и SOL-107 trusted protocol calls; это уже другие источники, не входившие в четыре задачи Stage 7.1.

### 5.17 Stage 7.2 — Ось уверенности и профили

Добавлена независимая от severity ось `Confidence` (`High`, `Medium`, `Low`):

- `Finding` хранит уверенность; SOL-107 понижает её для configured/mutable целей, SOL-104 — для `staticcall`, SOL-121 — до `Medium`;
- встроенные профили: `ci` = high/high + `fail_on = high`, `default` = medium/medium, `audit` = low/low;
- CLI `--profile` и `--min-confidence`, ключи `profile`/`min_confidence` в `solguard.toml`; явные CLI/config значения перекрывают пресет;
- SARIF пишет уверенность в `properties.precision` (`high`/`medium`/`low`);
- Studio получил фильтр уверенности и бейджи `HIGH`/`MEDIUM`/`LOW CONF`.

Полевой прогон на тех же 495 файлах:

| Профиль | Находок | Уверенность |
| --- | ---: | --- |
| `ci` (high/high) | 22 | 22 high |
| `default` (medium/medium) | 40 | 22 high + 18 medium |
| `audit` (low/low) | 41 | 22 high + 18 medium + 1 low |

`default` снижает шум с 41 до 40 находок, `ci` — до 22 за счёт отсечения medium severity/confidence. На `tests/fixtures/basic`: `ci` — 15, `default` — 17, `audit` — 17 находок; `--min-confidence high` даёт 16. SARIF на фикстуре содержит 17 results, первая находка имеет `properties.precision = high`.

### 5.18 Stage 7.3 — Lexer-safe shim, AI-кэш и multi-root LSP

- `source.rs`: однопроходный байтовый сканер пропускает `//`, `/* ... */`, `"..."`, `'...'`, `hex"..."` и `unicode"..."`; зарезервированные слова заменяются только в коде с сохранением длины. Текущее отображение — `instance → instanc_`, таблица расширяемая.
- `ai.rs`: ответы verify/fix/poc кэшируются в `.solguard-cache/ai.json` по ключу `sha256(fingerprint + ai_mode + model + normalized_function_body)`. Кэш используют и CLI, и Studio; `--no-ai-cache` игнорирует чтение и обновляет записи, `SOLGUARD_AI_CACHE_DIR` переопределяет каталог.
- `lsp.rs`: `BTreeMap<PathBuf, WorkspaceState>`; у каждого корня свои config, remappings и AST-кэш. Для URI выбирается ближайший родительский корень, а вложенные проекты монорепозитория обнаруживаются при открытии файла.

Добавлены регрессионные тесты: shim не трогает комментарии/строки/hex/unicode и соблюдает границы идентификаторов; повторные `--ai-verify` и `--ai-fix` работают без API, а `--no-ai-cache` делает свежий запрос; LSP выбирает конфигурацию для двух workspace folders и для вложенных пакетов.

### 5.19 Stage 7.4 — Precision gate и живая проверка VS Code

`tests/precision_gate.rs` фиксирует компактные реальные паттерны, которые ранее попадали в FP:

| Fixture | Источник паттерна | Проверка |
| --- | --- | --- |
| `solady_yul.sol` | Solady `SafeTransferLib` / `FixedPointMathLib` | Yul `call`/`staticcall` с проверкой returndata |
| `oz_reentrancy_guard.sol` | OZ v5 `ReentrancyGuard` | `nonReentrant` при external call до state reset |
| `oz_erc721.sol` | OZ v5 `ERC721` | `_checkOnERC721Received` с try/catch |
| `uniswap_v4_router.sol` | Uniswap v4-periphery | `BaseActionsRouter` + permissioned hook |
| `safe_proxy_delegatecall.sol` | OZ/Solady proxy + Multicallable | `address(this)` и proxy fallback без calldata-таргета |
| `balance_snapshot.sol` | Solady `forceSafeTransferETH` | локальный snapshot баланса, не permanent DoS |
| `authorized_execute_counter.sol` | EIP-6551-style account | authorized `execute` + counter `sstore` |
| `intentional_yul_pop.sol` | Solady explicit `pop(call(...))` | Medium в audit, 0 в CI |
| `path_hygiene/` | OZ mocks + Solady Wake fixtures | mocks/`ext/wake/`/`*Mock.sol` исключены по умолчанию |

Каждый true-negative fixture сканируется с `--min-severity low --min-confidence low` и обязан дать **0 findings**; contextual Yul pop проверяется отдельно: 0 в `ci`, Medium в `audit`.

Для устойчивости к реальным ответам модели добавлен mock-тест, где verify-verdict, fix-patch и PoC приходят в markdown-обёртке ` ```json ... ``` ` и с текстовой преамбулой.

Контрольный замер v0.3.0 на корпусе 495 файлов: `default` — 27 находок, `ci` — 1, `audit` — 28 (v0.2.0 — 114, из них 111 классифицированы как FP). Числа вынесены в шапку `README.md` и `RELEASE_NOTES_v0.3.0.md`.

Живая проверка VS Code:

- собран и установлен `solguard-0.3.0.vsix` (`code --install-extension`);
- расширение активировано в реальном окне VS Code 1.147.0;
- на `SmokeVault.sol` получены диагностики **SOL-107** и **SOL-115** с диапазонами строк;
- для SOL-107 отображается `relatedInformation` («State variable `balances` is changed after the external call»);
- Quick Fix предлагает `Suppress SOL-107 with solguard-disable-next-line` и `Suppress SOL-115 with solguard-disable-next-line`;
- расширение теперь передаёт в LSP все `workspaceFolders`, а не только первый корень.

Живая выкатка GitHub проверена: публичный репозиторий, тег `v0.3.0`, релиз с 4 таргетами, `SHA256SUMS`, VSIX, Code Scanning и тестовый PR. Live AI smoke выполнен через Gemini 3.1 Flash Lite (OpenAI-совместимый endpoint): 7 находок, 6 confirmed, 1 filtered, 6 патчей и 1 Foundry PoC; кэш переиспользован без сети. DeepSeek-специфичный ключ не использовался.

### 5.20 Stage 7.4b — CI precision cleanup (22 → 1)

Пять кластеров точечных правок:

| Кластер | Изменение | Минус |
| --- | --- | ---: |
| A. Path hygiene | `mocks/`, `ext/wake/`, `*Mock.sol` исключаются по умолчанию; `--include-tests` возвращает их | 4 |
| B. SOL-105 | `address(this)`/Yul `address()` и proxy fallback подавляются; внутренние слоты без calldata — Low confidence | 9 |
| C. SOL-104 | явный Yul `pop(call(...))` — Medium confidence; bare `call(...)` остаётся High | 6 |
| D. SOL-124 | равенство с локальным snapshot баланса подавляется; обычный `if` без revert/return — Low | 1 |
| E. SOL-107 | authorized `execute`/`executeBatch` с counter/nonce `sstore` — Medium confidence | 1 |

Итог: **22 → 1** в CI, `default` 40 → 27, `audit` 41 → 28. Единственная high-confidence находка — `SOL-122` в `PermissionedPositionManager._sweep` (`underlying.transfer` без SafeERC20); она оставлена намеренно.

### 5.21 Live GitHub rollout

- Публичный репозиторий: <https://github.com/andrey19032005ok-spec/solguard>.
- Релиз `v0.3.0`: 4 таргета, `SHA256SUMS` и `solguard-0.3.0.vsix`; контрольная SHA256 для Linux-архива совпала.
- macOS-таргеты собираются на `macos-15-intel`; `aarch64-apple-darwin` кросс-компилируется на Intel-раннере.
- В `action.yml` исправлен разбор `releases/latest` (устранён SIGPIPE из `curl | grep -m1`) и путь загрузки ассетов.
- Тестовый PR: <https://github.com/andrey19032005ok-spec/solguard/pull/1>. Action скачал релизный бинарник, выполнил скан и загрузил SARIF; проверка `solguard` зелёная.
- Code Scanning показывает алерты на `test.sol` и `demo/CodeScanningDemo.sol` с относительными путями.
- Self-scan на `main` в v0.3.0 был намеренно красным из-за уязвимого `test.sol`; в v0.4.0 demo перенесён в `examples/`, исключён из directory scan и self-scan зелёный.
- Live AI smoke выполнен через Gemini 3.1 Flash Lite: 7 находок, 6 confirmed, 1 filtered, 6 патчей, 1 Foundry PoC. DeepSeek-специфичный ключ не использовался.

### 5.22 Live AI smoke (Gemini)

- Модель: `gemini-3.1-flash-lite` через OpenAI-совместимый endpoint Gemini; анализатор использовал существующие переменные `DEEPSEEK_API_KEY`/`DEEPSEEK_BASE_URL` как compatibility-aliases.
- `tests/cases/step62.sol`: 7 находок → 6 `confirmed`, 1 `filtered`, 6 unified-diff патчей.
- `tests/cases/ai.sol`: сгенерирован Foundry PoC (1518 байт, `forge-std/Test.sol`).
- Кэш: 18 записей в `.solguard-cache/ai.json`; повторный `--ai-verify --ai-fix` с заведомо мёртвым base URL завершился успешно, то есть все ответы взяты из кэша.
- Более крупные `gemini-3.8-flash`/`gemini-3.7-flash` периодически отдавали 503/TLS EOF на free tier; `3.1-flash-lite` оказался стабильным. Парсер корректно принял реальные ответы без markdown-обвязки.
- Ключ не записан в репозиторий; после смоука его рекомендуется перевыпустить.

### 5.23 Stage 8.1 — инкрементальный скан PR (`--git-diff`)

- Новый модуль `src/git.rs`: системный `git` без libgit2. Сначала `rev-parse --show-toplevel`, затем `diff --unified=0 --no-color --no-ext-diff <rev>`.
- Парсер понимает `@@ -old[,count] +new[,count] @@`, опущенный count (одна строка), `new_count == 0` (чистое удаление не даёт диапазона), `+++ /dev/null` и кавычки в путях.
- Фильтр применяется в `engine.rs` после детекторов и AI, перед baseline и `Summary`: полная семантическая модель (remappings, наследование, модификаторы) строится как обычно.
- Находка сохраняется при пересечении primary span или любого `secondary_spans` с изменённым диапазоном. Это ловит SOL-107, когда старый внешний вызов не менялся, а новая запись состояния добавлена ниже.
- CLI: `scan . --git-diff <REV>`; поддерживаются `A..B` и `A...B`, потому что ревизия передаётся в `git diff` без изменений.
- Action: новый input `diff_base` (по умолчанию пустой). При заданном значении добавляется `--git-diff "$diff_base"`; README показывает PR-пример с `fetch-depth: 0` и `github.event.pull_request.base.sha`.
- Ошибки git (нет бинарника, не репозиторий, несуществующая ревизия) возвращают exit code `2`, а не пустой отчёт.
- Тесты `tests/git_diff_cli.rs`: старый техдолг игнорируется, новый баг ловится, secondary-span сохраняет SOL-107, невалидный rev даёт exit 2. Плюс три unit-теста парсера диффа.

### 5.24 Stage 8.2 — детекторы EVM 2026 (SOL-133..SOL-135)

- **SOL-133 `unprotected-callback-or-hook`** (Critical, High/Medium): точные имена Uniswap v4 hooks/`unlockCallback`, Uniswap v3/Algebra/Pancake callbacks и flash-loan hooks. Срабатывает только для public/external не-view функций, которые пишут state/transient storage или делают внешний вызов, включая эффекты через internal-хелперы. Авторизация берётся из `has_auth_check` (модификаторы, включая унаследованные, и внутренние проверки). Явный `msg.sender`/`caller()` или `onlyPoolManager`/`onlyVault`/`onlyLendingPool` подавляют находку; вызов `verifyCallback`/`computeAddress` без явной проверки даёт Medium.
- **SOL-134 `eip7702-broken-eoa-assumption`** (High, High/Medium): `msg.sender == tx.origin` в `require`/`assert` и `if ... revert`, плюс Yul `iszero(eq(caller(), origin()))`; `msg.sender.code.length == 0` и Yul `iszero(extcodesize(caller()))` дают Medium. SOL-115 больше не дублирует `msg.sender == tx.origin`, но по-прежнему ловит `tx.origin == owner`. Исключения: проверка целевого контракта, ERC1271/SignatureChecker и low-level call по `msg.sender`.
- **SOL-135 `unsafe-permit-or-infinite-deadline`** (Medium, Medium/High): внешний `permit` с параметрами `v/r/s`/`signature` вне `try/catch`, после которого идёт `transferFrom`/`safeTransferFrom`/`deposit` и нет проверки `allowance`; отдельно — `type(uint256).max` или all-`f` hex в deadline/expiration/sigDeadline для swap/permit/struct-параметров.
- Регистрация: 20 детекторов в `default_detectors`; precision-корпус (Uniswap v4, OZ, Solady) не даёт новых срабатываний.
- Полевой прогон новых правил: OpenZeppelin v5 — 159 файлов, 0; Solady — 114, 0; Uniswap v3-periphery — 53, 3 Medium `SOL-133` (реальные `uniswapV3*Callback` с `CallbackValidation.verifyCallback`, без явного `msg.sender`); Uniswap v4-periphery — 69, 0 новых, CI по-прежнему 1 (`SOL-122`).
- Тесты: 11 unit-тестов новых детекторов и 2 интеграционных `tests/evm2026_cli.rs` (split SOL-115/SOL-134, безопасные callback/bounded deadline). Итого 131 тест.

### 5.25 Stage 8.3 — LSP-автофиксы (WorkspaceEdit)

- `textDocument/codeAction` теперь возвращает до двух действий на диагностику: сначала автофикс с `"isPreferred": true`, затем suppress с `"isPreferred": false`. Оба содержат исходную диагностику в `diagnostics`.
- SOL-115: если байтовый срез диагностики ровно `tx.origin`, TextEdit заменяет его на `msg.sender`. Заголовок `Replace tx.origin with msg.sender (SOL-115)`.
- SOL-122: срез должен быть одиночным `<expr>.transfer(...)`/`.transferFrom(...)` без переносов строк, с балансом скобок и без Yul; замена — `require(<call>, "transfer failed")`, с сохранением `;`, если span покрывает statement.
- SOL-104: то же для `.send(...)` с сообщением `"send failed"`.
- Диапазоны диагностик и TextEdit теперь считаются из байтовых offset-ов с UTF-16 колонками, а не из 1-based character column.
- `editors/vscode/extension.js`: `provideCodeActions` асинхронно запрашивает сервер, универсально мапит любой `edit.changes[uri]` в `vscode.WorkspaceEdit`, проставляет `isPreferred` и прикрепляет совпадающую диагностику; локальный suppress остаётся fallback-ом.
- Тесты: 2 unit-теста (`single_call`, UTF-16 range) и 1 LSP integration test с SOL-115/122/104. Итого 134 теста.

### 5.26 Stage 8.4 — гигиена, QA и v0.4.0

- Корневой `test.sol` перенесён в `examples/demo_vulnerable.sol`; `solguard.toml` исключает `examples` из directory scan, а `contracts/Safe.sol` даёт чистый anchor для self-scan. `scan .` теперь 1 файл и 0 находок; прямой `scan examples/demo_vulnerable.sol` по-прежнему даёт 17 находок.
- Версия `0.4.0` зафиксирована в `Cargo.toml`, `Cargo.lock`, `editors/vscode/package.json` и `action.yml`; добавлены `RELEASE_NOTES_v0.4.0.md` и обновлён README.
- Финальная матрица: `fmt` pass, `clippy --all-targets` 0 warnings, `cargo test` 134 passed.
- Полевой контроль на доступном 395-файловом корпусе (OZ v5, Uniswap v3/v4, Solady): `ci` ровно 1 (`SOL-122`), `default` 30, `audit` 31; новых high/CI FP от SOL-133..135 нет. Три Medium `SOL-133` в Uniswap v3 callback validators ожидаемы.
- Собран `solguard-0.4.0.vsix` (5 файлов внутри, без Node/npm). Live-проверка в VS Code 1.148.0: три preferred autofix (`tx.origin` → `msg.sender`, `require(token.transfer(...))`, `require(to.send(...))`) с корректными `WorkspaceEdit` и suppress-действия с `isPreferred: false`.
- Merge `v0.4.0` → `main`: self-scan зелёный (<https://github.com/andrey19032005ok-spec/solguard/actions/runs/46664334151>).
- Тег `v0.4.0`: release workflow зелёный (<https://github.com/andrey19032005ok-spec/solguard/actions/runs/46664413014>), 4 таргета + `SHA256SUMS` + VSIX; SHA256 Linux-архива сверен. Релиз: <https://github.com/andrey19032005ok-spec/solguard/releases/tag/v0.4.0>.
- Тестовый PR #2 (<https://github.com/andrey19032005ok-spec/solguard/pull/2>) с published action `@v0.4.0` и `diff_base`: demo-workflow и self-scan зелёные, SARIF содержит ровно 1 новый `SOL-115`. Старый demo PR #1 закрыт.

### 5.27 Stage 9.1 — межконтрактный граф вызовов

- `WorkspaceIndex` строится до детекторов по распарсенным AST: `contracts` (только конкретные контракты), `implementors` (транзитивные реализации interface/abstract), функции, state-типы и прямые эффекты.
- `receiver.fn(...)` разрешается в `CrossContractCall` при прямом типе контракта/касте, единственном reportable-реализаторе интерфейса или `new Vault(...)`. `IERC20(token).transfer(...)` с несколькими/внешними реализациями остаётся opaque external.
- `FunctionInfo.cross_contract_calls` заполняется из индекса; `compute_transitive_semantics` добавляет эффекты целей. Обход использует `HashSet<(ContractId, FuncId)>`, циклы `Pool → Hook → Pool` завершаются.
- Studio JSON: у рёбер появился `kind: internal | cross_contract | external`; добавлен `workspace_graph` с узлами файлов/контрактов/строк и cross-target/external узлами. Per-file `call_graph` сохраняет обратную совместимость.
- UI: cross-contract рёбра рисуются пунктирной фиолетовой линией, external — пунктирной циановой; клик по cross-target узлу переключает файл и подсвечивает целевую строку в code view.
- Тесты: 2 unit-теста индекса (direct/unique/factory/opaque и цикл) + server test `workspace_graph`; всего 137 тестов. Полевой `ci` остаётся 1.

### 5.28 Stage 9.2 — лёгкий taint-анализ

- Новый `src/taint.rs`: `u8`-маски `TAINT_CALLDATA`, `TAINT_SENDER`, `TAINT_VALUE`, `TAINT_UNTRUSTED_RET`; распространение через присваивания, арифметику, касты, поля, индексацию и Yul `let`/`add`.
- `FuncTaintSummary`: параметры, доходящие до `return` и до внешних sinks, включая путь через `CrossContractEdge`; summaries считаются фиксированной точкой за 3 прохода.
- Санитайзеры: `require(x == msg.sender/constant/trusted state)`, `require(allowlisted[x])`, `if (x != trusted) revert`; `keccak256` снимает прямой контроль адреса для call/delegatecall-таргета.
- Summaries прикреплены к `FunctionInfo.taint_summary`, доступны через `WorkspaceIndex` и отдаются в Studio graph nodes (`param_to_return`, `param_to_sink`, `return_mask`, `sink_mask`).
- Тесты: 7 unit-тестов taint (sources, sanitizers, Yul, hash target, msg.value, external return) + cross-contract summary test; всего 145 тестов. Полевой `ci` остаётся 1.

### 5.29 Stage 9.3 — усиление правил и SOL-136/137

- SOL-105 теперь проверяет `entry.taint_summary.param_to_sink`: delegatecall по параметру helper-цепочки подавляется, если `TAINT_CALLDATA` не доходит до sink или параметр санитизирован (`require(target == msg.sender)`).
- SOL-129 получил `param_to_transfer_from`/`transfer_from_mask` в taint-summary: несанитизированный `from` отслеживается через internal/cross-contract вызовы до `transferFrom`/`safeTransferFrom`; direct-находки не дублируются.
- **SOL-136 `arbitrary-external-call-target`** (Critical, High): raw `target.call(data)`, где и target, и data происходят из `TAINT_CALLDATA`; whitelist/`has_auth_check`/фиксированный селектор и smart-account контексты (`execute`, Safe, Proxy, Multicall, ERC4337/6551) подавляют находку.
- **SOL-137 `cross-contract-reentrancy`** (Critical, High/Medium): public caller без `nonReentrant`/storage-lock вызывает workspace-callee через `CrossContractEdge`, callee делает внешний вызов, после возврата caller пишет свой state. High — прямой external call callee, Medium — только транзитивный.
- Тесты: SOL-136 unit (raw/whitelist/fixed-selector/auth), SOL-129 cross-contract Router→Vault, SOL-137 Vault→Strategy, sanitized SOL-105 helper; всего 151 тест. Полевой `ci` остаётся 1, новых FP нет.

### 5.30 Stage 9.4 — бинарник `solguard` и гигиена

- `Cargo.toml`: канонический `[[bin]] name = "solguard"`; CLI help/examples, `action.yml`, `release.yml`, `editors/vscode/extension.js`, `editors/vscode/package.json` и все тесты переведены на `solguard`.
- VS Code default `solguard.executable` — `solguard` (поиск в PATH), README расширения обновлён.
- `solguard-0.4.0.vsix` удалён из git-индекса, `*.vsix` добавлен в `.gitignore`; release workflow по-прежнему собирает VSIX и прикладывает его к релизу.
- Демонстрационный PR #2 закрыт.
- В `release.yml` и `solguard-action.yml` добавлен `FORCE_JAVASCRIPT_ACTIONS_TO_NODE24: true`.
- `action.yml` сохраняет fallback на старое имя `analyzer` в архивах до переименования.
- Проверки: `solguard 0.4.0`, release build, VSIX 0.4.0; 151 тест, `fmt`/`clippy` clean. Полевой `ci` остаётся 1.

### 5.31 Stage 10.1 — верификация Foundry PoC

- Новый `src/poc_runner.rs`: sandbox `<temp>/solguard-poc-<hash>/`, копии `foundry.toml`/`remappings.txt`/Solidity-дерева, `lib` через junction/symlink с fallback-копированием, тест в `test/SolGuardPoC_<RULE_ID>.t.sol`.
- Запуск: `forge test --match-path ... -vvv --offline` (или `--fork-url`), без `--ffi`; таймаут `SOLGUARD_FORGE_TIMEOUT_SECS` (30с).
- Один repair-проход при compiler failure: первые 40 строк ошибок уходят в `ai::repair_poc`, затем ровно один повторный запуск.
- `Finding.poc_verified/poc_log/poc_reason`; CLI `--verify-poc`, `--only-verified-poc`, `--fork-url`; статусы `[POC: VERIFIED]`/`[POC: UNVERIFIED]`.
- Studio: кнопка `Run & Verify PoC`, бейдж `POC VERIFIED` и раскрывающийся forge trace; серверный action использует тот же runner.
- При отсутствии `forge` явный `--verify-poc` завершается кодом `2` с понятным сообщением. В текущем окружении forge не установлен, поэтому проверен fail-closed путь; позитивный forge-прогон остаётся для окружения с Foundry.
- Тесты: 4 unit-теста runner (классификация ошибок, UTF-8 truncation, имя теста, sandbox) + CLI missing-forge test; всего 156 тестов. Полевой `ci` остаётся 1.

### 5.32 Stage 10.2 — SOL-138..SOL-140

- **SOL-138 `read-only-reentrancy`** (Critical, High/Medium): ищет write-функцию с `nonReentrant`/storage-lock, которая пишет state после внешнего вызова (не staticcall), и публичную view без лока, читающую тот же state или `address(this).balance`. View должен вызываться из другого контракта workspace через `CrossContractEdge`. High — price/share view (`getPrice`, `totalAssets`, `convertToShares`, `getVirtualPrice`), Medium — остальной несогласованный state. `address(this).balance` учитывается только для ETH-подобных вызовов.
- **SOL-139 `delegate-storage-collision-or-uninitialized-impl`** (Critical, High): (1) upgradeable/initializable implementation с конструктором без `_disableInitializers()`; (2) proxy с обычной state-переменной в слоте 0 и `delegatecall` на implementation из workspace, у которого слот 0 отличается по имени/типу. Исключаются abstract/mock-контракты, ERC-1967/ERC-7201 namespaced storage и реализации без обычных state-переменных.
- **SOL-140 `fee-on-transfer-balance-assumption`** (High, Medium): exposed-функция принимает произвольный ERC20-параметр, вызывает `transferFrom`/`safeTransferFrom` от `msg.sender` и затем начисляет ровно запрошенный `amount` в `balances`/`shares` или через `_mint`. Не срабатывает, если измеряется `balanceAfter - balanceBefore` или токен immutable/constant.
- Для SOL-139 в `WorkspaceIndex` добавлен `IndexedContract.first_mutable_state` (слот-0 кандидат); SOL-138 использует существующие `CrossContractEdge`, `state_reads`/`state_writes` и прямые записи функции.
- Тесты: 12 unit-тестов (4/4/4 по правилам, включая cross-contract workspace, slot collision, namespaced storage, balance delta и immutable token) + 4 CLI-теста `tests/stage10_2_cli.rs`; всего 172 теста. Полевой `ci` остаётся 1, новых FP на self-scan нет.

### 5.33 Stage 10.3 — crates.io и финальный бенчмарк

- `Cargo.toml`: `license = "MIT"`, `repository`, `homepage`, `readme`, `keywords = ["solidity", "security", "static-analysis", "ethereum", "audit"]`, `categories = ["command-line-utilities", "development-tools"]`, `exclude = ["editors/", "examples/", "tests/", ...]`; добавлен `LICENSE` (MIT).
- `cargo publish --dry-run` проверен на GNU-тулчейне (в окружении нет MSVC `link.exe`): пакет — 54 файла, 866,5 КиБ, 183,4 КиБ в сжатом виде; сборка пакета успешна, upload остановлен dry-run. Имя `solguard` на crates.io свободно (API вернул 404).
- `benchmarks/corpus.lock.json` фиксирует 395-файловый корпус: OpenZeppelin v5.0.2 `dbb6104` (`contracts` + `certora`, без `mocks`) — 159, Solady v0.1.27 `ca783f2` (`src`) — 114, Uniswap v3-periphery `24ccf01` (`contracts`, без `test`) — 53, Uniswap v4-periphery `c6e4754` (`src`) — 69.
- `scripts/benchmark.ps1`: `-Download`/`-SourceRoot`, `-RefreshCorpus`, `-Runs`, `-DropCacheCommand`; собирает корпус, проверяет ровно 395 файлов, измеряет cold/warm startup, first/warm scan, peak working set и findings, пишет `benchmarks/results.json`.
- Результаты release-сборки (Windows 11, Ryzen 5 6600H, 15,2 ГБ): startup 86,3 мс cold / 39,6 мс warm median; 395 файлов — 1,27 с warm median; peak RSS 207,9 МБ; findings `default` 30, `ci` 1, `audit` 31. Полевой `ci` остаётся 1, новых FP нет.
- Тесты: +1 regression test для SOL-138 (helper до внешнего вызова не считается) и `tests/crates_io_metadata.rs`; всего 174 теста, `fmt`/`clippy` clean.

### 5.34 Stage 11.1 — встроенный MCP-сервер

- Новый `src/mcp.rs` и подкоманда `solguard mcp [--root <PATH>]`: newline-delimited JSON-RPC 2.0 на stdin/stdout, все диагностические сообщения — только в stderr. Без новых зависимостей.
- Реализованы `initialize` (`protocolVersion = "2024-11-05"`, `capabilities.tools = {}`, `serverInfo = { name: "solguard", version: "0.7.0" }`), `notifications/initialized` без ответа, `ping`, `tools/list` и `tools/call` с `content: [{ type: "text", text: "<JSON>" }]` и `isError`.
- `solguard_scan`: `path`, `profile`, `min_severity`, `git_diff`; возвращает findings с fingerprints, primary/secondary spans и summary.
- `solguard_inspect_function`: точный исходник функции, определения всех модификаторов (включая унаследованные из `lib/`), direct/transitive state reads/writes, Yul `sstore`/`tstore`/`tload`, internal/cross/external calls и taint summary с масками `calldata`/`sender`/`value`/`untrusted_return`.
- `solguard_call_graph`: C3-фильтруемый граф; к рёбрам `internal`/`cross_contract` из `WorkspaceIndex` добавлены недостающие inherited-internal рёбра из семантической модели и synthetic-узлы внешних вызовов.
- `solguard_storage_layout`: C3-linearized порядок от base к derived, `__gap` с размером, ERC-7201 `@custom:storage-location`, `constant`/`immutable`/`mutable` и `occupies_storage`.
- `solguard_verify_poc`: `poc_runner::verify_test_code` запускает присланный Foundry-тест в той же песочнице (копии `foundry.toml`/`remappings.txt`/source/lib, без `--ffi`, таймаут `SOLGUARD_FORGE_TIMEOUT_SECS`), возвращает `{ passed, compiler_error, stdout_trace, gas_used }`.
- Пакет crates.io после добавления `src/mcp.rs`: 55 файлов, 915,6 КиБ (194,1 КиБ compressed); `cargo publish --dry-run` проходит.
- Тесты: 2 unit-теста `mcp` (C3, taint-маски), 2 unit-теста `poc_runner` (санитизация имени теста, парсинг gas) и 5 CLI-тестов `tests/mcp_cli.rs` (lifecycle/JSON-RPC errors, inherited modifier, taint, storage layout gap/ERC-7201, call graph, scan, fail-closed PoC); всего 183 теста. `fmt`/`clippy` clean, self-scan без новых находок.

### 5.35 Stage 11.2 — SOL-141..SOL-143

- **SOL-141 `wrong-rounding-direction`** (High): в прикладных `contract` (библиотеки пропускаются) ищет явное `mulDivUp`/`mulDivDown`/`Math.Rounding.Ceil|Up|Floor|Down` в функциях выдачи/минта (deposit/redeem/convertTo*) и требуемого входа (withdraw/mint/exact-output). High — явное неправильное направление, Medium — обычное `(a * b) / c` в required-input/mint путях. Пересечение с SOL-132 убрано: `withdraw`/`previewWithdraw` floor и `redeem`/`previewRedeem` up остаются за SOL-132; SOL-141 берёт deposit/mint/convertTo*/AMM/lending.
- **SOL-142 `asymmetric-scaling-or-decimal-truncation`** (High, Medium/High): Pattern A — down-scaling `amount / (10 ** (18 - decimals))`, `/ 1e12`, `/ scalingFactor`, `_downscale(...)` перед debt/burn/reserve/invariant без `require(scaled > 0)`; Pattern B — floor-масштабирование required `amountIn` в `*GivenOut`/`swapExactOut`/`buyExact*`. High — при прямом изменении reserve/invariant.
- **SOL-143 `unchecked-zero-truncation-in-fee-or-index`** (Medium): dust fee `fee = amount * feeBps / 10000` + `amount - fee` без `minAmount`/`fee > 0`; либо `index += reward * 1e18 / totalSupply` с последующим `lastUpdateTimestamp = block.timestamp` без `require(increment > 0)`.
- Все три детектора пропускают `library`, abstract/interface; SOL-141 дополнительно не дублирует строки SOL-132.
- Тесты: 13 unit-тестов (4 SOL-141, 4 SOL-142, 5 SOL-143) + 4 CLI-теста `tests/stage11_2_cli.rs`; всего 200 тестов. Полевой бенчмарк 395 файлов остаётся 30/1/31, новых FP нет. `fmt`/`clippy` clean.
- Пакет crates.io после трёх детекторов: 58 файлов, 977,2 КиБ (204,0 КиБ compressed); `cargo publish --dry-run` проходит.

### 5.36 Stage 11.3 — документация и Stage 11 tests

- README: готовый `mcpServers`-конфиг для Claude Desktop / Claude Code / Cursor (`args: ["mcp"]`), пути `claude_desktop_config.json`, `.mcp.json` и `.cursor/mcp.json`, `cargo install --path .` и предупреждение «Use code with caution».
- `tests/mcp_cli.rs`: 5 интеграционных тестов полного цикла — lifecycle/JSON-RPC errors, `tools/list`, `solguard_scan`, `solguard_inspect_function` (унаследованный `onlyOwner` + taint summary), `solguard_call_graph`, `solguard_storage_layout` (gap/ERC-7201) и `solguard_verify_poc` с mock-forge (`[PASS]`, gas 12345) плюс fail-closed при отсутствии forge.
- `tests/cases/step11_rounding.sol` + `tests/stage11_3_cli.rs`: ровно 2 находки SOL-141 (только `WrongRounding`), 2 SOL-142 (`ScalingBad`) и 2 SOL-143 (`FeeBad`/`IndexBad`); корректные `Math.Rounding.Ceil` на withdraw/mint и `Floor` на deposit/redeem, zero-guard и `mulDivUp` не дают находок. Добавлен unit-тест на `Math.Rounding`.
- Precision gate / поле: полный 395-файловый корпус — `ci` ровно **1**; OpenZeppelin `Math.sol`/`ERC4626.sol`, Uniswap v3-core `5ea68a7` и v4-core `e50237c` `FullMath.sol`/`SqrtPriceMath.sol`, Solady `FixedPointMathLib.sol` — **0 находок** в `ci`.
- Тесты: +1 unit (`Math.Rounding`) и +1 CLI (`stage11_3_cli`); всего 202 теста. `fmt`/`clippy` clean.

### 5.37 Stage 12.1 — `solguard init`

- Новая подкоманда `solguard init <TARGET> [--global]` для `opencode`, `gemini`, `antigravity`, `pre-commit` и `all`.
- JSON-конфиги читаются как объект, изменяется только `solguard`-запись; остальные ключи и дополнительные поля внутри существующей `solguard`-записи сохраняются. Невалидный JSON или несовместимый тип ключа останавливают команду без перезаписи. Запись атомарная (temp + rename).
- OpenCode: `opencode.json` с `$schema`, `mcp.solguard = { type: "local", command: ["solguard","mcp"], enabled: true }`; `AGENTS.md` и `.opencode/commands/audit.md`/`poc.md` с конвейером scan → inspect → call graph → PoC.
- Gemini CLI: `.gemini/settings.json` c `mcpServers.solguard = { command, args, trust: true }`; секция правил в `GEMINI.md`.
- Antigravity: `.agent/mcp_config.json` + `.agents/mcp_config.json`, `.agent/rules/solguard-security.md`, `.agent/workflows/solidity-audit.md`; при наличии `antigravity`/`agy` печатается команда установки VSIX (`SOLGUARD_INSTALL_VSIX=1` — попытаться установить).
- pre-commit: аккуратно вставляет маркированный блок в существующий `.git/hooks/pre-commit`, сохраняя пользовательские команды; запускает `solguard scan . --git-diff HEAD --profile ci --fail-on high`.
- `init all` выполняет project-настройку всех четырёх целей; `--global` поддержан для OpenCode/Gemini/Antigravity и несовместим с `all`/`pre-commit`.
- Тесты: 2 unit (`init`) + 5 CLI (`tests/init_cli.rs`: merge OpenCode/Gemini, Antigravity files, hook preservation, all/global paths); всего 209 тестов. `fmt`/`clippy` clean.
- Пакет crates.io после `init`: 59 файлов, 1001,9 КиБ (210,7 КиБ compressed); `cargo publish --dry-run` проходит.

### 5.38 Stage 12.2 — Gemini/Ollama и MCP Prompts/Resources

- `AiProvider` (`deepseek|gemini|ollama|custom`) в CLI `--ai-provider` и секции `[ai]` (`provider`, `model`, `base_url`) в `solguard.toml`; `AiOptions` теперь несёт `provider`/`base_url`, а `--ai-model` стал необязательным.
- Gemini: default base `https://generativelanguage.googleapis.com/v1beta/openai`, model `gemini-3.1-flash-lite-preview`, key `GEMINI_API_KEY`; автоопределение выбирает Gemini, только если `GEMINI_API_KEY` задан, а `DEEPSEEK_API_KEY` — нет.
- Ollama: `http://127.0.0.1:11434/v1`, без ключа, default `llama3.1`; `SOLGUARD_OLLAMA_BASE_URL`/`OLLAMA_HOST` переопределяют URL.
- Custom: `SOLGUARD_AI_BASE_URL`/`DEEPSEEK_BASE_URL` и опциональный `SOLGUARD_AI_API_KEY`/`DEEPSEEK_API_KEY`; `AiClient` больше не отправляет Authorization, если ключа нет.
- MCP: `initialize` объявляет `capabilities.prompts`/`resources`; добавлены `prompts/list`, `prompts/get` (`audit-workspace`, `prove-finding`, `review-pr-diff`) и `resources/list`, `resources/read` для `solguard://rules` со всеми 28 правилами и примерами фиксов.
- Тесты: +1 unit `AiProvider`, +1 unit каталога правил, +3 AI CLI (Gemini explicit/auto, Ollama без ключа, `[ai]` config) и +1 MCP prompts/resources; всего 215 тестов. `fmt`/`clippy` clean.
- Пакет crates.io после AI/MCP-расширения: 59 файлов, 1023,4 КиБ (216,6 КиБ compressed); `cargo publish --dry-run` проходит.

### 5.39 Stage 12.3 — генератор stateful invariant harness

- Новый `src/fuzz.rs`: разрешает `CONTRACT_OR_FILE` (имя контракта, `.sol`-файл или корень проекта), выбирает конкретный контракт, строит `AnalysisContext` и генерирует `Handler.t.sol` + `Invariant.t.sol` (классы `<Contract>Handler`/`<Contract>Invariant`) в `--out` (по умолчанию `test/invariants`).
- Handler извлекает все public/external state-changing функции, их параметры, `payable`-флаг и role-модификаторы; аргументы ограничиваются через Foundry `bound(...)` (1e30 для uint256/int256, типовые границы для остальных целых), `msg.value` — до 1 ETH из предварительно пополненного баланса handler.
- Role-gated вызовы выполняются через `vm.prank(owner)`; владелец берётся из `owner()`/`admin()`/`governance()`/`authority()` или одноимённой public state variable. Ghost-переменные `ghost_calls`, `ghost_deposits`, `ghost_withdrawals`, `ghost_other` учитывают активность; state-token переменные (`IERC20`, `*Token`, `address asset/underlying`) пробрасываются в invariant.
- Invariant-шаблон проверяет наличие кода у target и state-токенов, а также ghost-accounting; для `totalAssets`/`totalSupply`, `totalDebt`/`totalAssets`, `totalBorrows`/`totalDeposits` оставлены готовые закомментированные формулы. Агенту остаётся включить 2–3 протокол-специфичных условия.
- Сложные параметры (struct/enum/fixed array), для которых нельзя безопасно построить значение, не ломают шаблон: функция попадает в `// skipped:` и в предупреждение CLI. Проверка шаблонов выполнена парсером `solang-parser`; `forge` в окружении отсутствует, поэтому live-компиляция не запускалась.
- CLI: `solguard fuzz-gen <CONTRACT_OR_FILE> [--contract NAME] [--out test/invariants]`; MCP: шестой инструмент `solguard_generate_fuzz_harness` (`path`, `contract`, `out`) возвращает оба исходника, пути, список функций/токенов и следующие шаги.
- `sema::render_type` теперь сохраняет размер fixed-size массивов (`uint256[2]`), поэтому сгенерированная сигнатура handler совпадает с target; динамические массивы по-прежнему ограничиваются fuzzer-ом, а не `bound(...)`.
- Тесты: +2 unit (`fuzz`: генерация/парсинг, выбор контракта и ошибка неоднозначности), +2 CLI (`tests/fuzz_gen_cli.rs`: файл/по имени, ambiguous target) и +1 MCP (tool call пишет файлы); всего 220 тестов. `fmt`/`clippy` clean.
- Пакет crates.io после генератора: 60 файлов, 1,0 МиБ (225,9 КиБ compressed); `cargo publish --dry-run` проходит.

### 5.40 Stage 12.4 — сравнение версий контракта

- Новый `src/upgrade.rs`: принимает два `.sol`-файла или две git-спецификации `revision:path`, поднимает для каждой стороны отдельный `Workspace` (для git — временный `git worktree`, автоматически удаляемый) и сравнивает один и тот же контракт.
- C3-раскладка: `linearize` из workspace index, порядок base → derived, собственные state-переменные каждого слоя; простой упаковщик считает `slot`, `offset`, `slots`, включая `uint256[K] __gap`, mapping/array (1 слот) и fixed-size массивы. Сравнение идёт по паре `(C3-слой, имя)`, поэтому `STORAGE_COLLISION` ловит удаление, смену типа и сдвиг слота, в том числе в base-контрактах.
- `GAP_MISMATCH`: для каждого слоя с `__gap` проверяется, что новый размер равен `old_gap - рост слотов перед gap`; отдельно ловится новое поле после gap и удаление самого gap.
- `AUTH_REMOVED`: по сигнатуре функции сравниваются `onlyOwner`/`onlyAdmin`/`onlyRole`-подобные модификаторы и `nonReentrant`/кастомный storage-guard; при потере хотя бы одной категории выводится finding с `old_protection`, `new_protection` и `lost`.
- Информационные списки: новые public/external функции (включая изменение visibility с internal), новые внешние вызовы по `(функция, method, target, kind)` с номером строки; конструкторы и internal-хелперы учитываются в вызовах, но не в публичном API.
- CLI: `solguard diff-upgrade <OLD> <NEW> [--contract NAME] [--format pretty|json|markdown]` и `--from <rev:path> --to <rev:path>`; `--json` — сокращение для JSON. Успешный анализ возвращает exit 0 даже при findings.
- MCP: седьмой инструмент `solguard_diff_upgrade` (`old`/`new` или `from`/`to`, `contract`) возвращает тот же JSON, включая `storage.old`/`storage.new`, `summary`, `findings`, `new_public_functions`, `new_external_calls`.
- Тесты: +5 unit (`upgrade`: сдвиг/тип, gap mismatch, корректный gap, потеря auth + новый API, C3-наследование) +5 CLI (`tests/upgrade_cli.rs`: файлы, git-ревизии, ошибки аргументов/контракта, JSON-схема) +1 MCP; всего 231 тест. `fmt`/`clippy` clean.
- Пакет crates.io после upgrade-check: 61 файл, 1,1 МиБ (237,9 КиБ compressed); `cargo publish --dry-run` проходит.

### 5.41 Centurion 13.1–13.4 — v1.0.0 и полевой прогон

- Версия выровнена по `Cargo.toml`/`Cargo.lock`, MCP `serverInfo`, VSIX `package.json` и документации; `solguard --version` → `1.0.0`.
- Полевой прогон: `Uniswap/v4-core` @ `bea7f6d` (46 production-файлов), `forge build` успешен, `solguard init opencode`/`antigravity` сгенерировал MCP/agent-конфиги.
- Исходный `audit` дал 3 находки: critical `SOL-139` на `PoolManager` (ложная: обычный `initialize` без `initializer`, контракт не upgradeable) и две medium `SOL-121` в `TickMath.maxUsableTick`/`minUsableTick` (ложные: намеренное округление вниз до кратного `tickSpacing`).
- Детекторы ужесточены: `SOL-139` требует upgradeable-base или `initializer`-модификатор; `SOL-121` игнорирует идиому `(a / b) * b`. После пересборки `ci`/`default`/`audit` → **0** находок.
- `low_level_scanner` после полевой калибровки: 62 → **15** находок, high 15 → **0**. Исключены `test/`-файлы, комментарии, generic-слово `base` в L2-детекторе, легитимный `mstore(0x40, add(...))`; fixed-size аргументы `abi.encodePacked` больше не считаются dynamic.
- Centurion live-прогон на fork mainnet PoolManager (`0x000000000004444c5dc75cB358380D2e3dE08A90`): step 1 SolGuard 0, classifier `uniswap_v4_hook` 0.9876, 10 KB-карточек; step 3 — 0 confirmed, 3 refuted, 7 skipped (adapter required). Статус `inconclusive`, ложный PoC не экспортирован.
- Добавлена защита stress-скелетов: проверка `target.code.length`, опциональный `vm.createSelectFork`, обязательный profit-assert для profit-паттернов и `vm.skip(true)` для паттернов без протокол-адаптера; static/invariant гипотезы помечены `runnable=false` и не могут подтвердиться случайным падением теста.
- Ограничения: live Gemini/DeepSeek не вызывались без ключей; Halmos/Medusa отсутствуют и корректно дают `skipped`; generic stress-паттерны требуют протокол-адаптеров.

### 5.42 Локальный Ollama (post-release)

- Rust `src/ai.rs`: при отсутствии `DEEPSEEK_API_KEY`/`GEMINI_API_KEY` сканер пробует локальный Ollama (`/api/tags`), выбирает установленную модель (`centurion-deep` → `centurion-fast` → `qwen2.5-coder` → `llama3.1`) и использует её для `--ai-verify`/`--ai-deep` без API-ключа.
- Python: `vuln_forge/core/ollama.py` (discovery, нормализация URL, preferred model), `AIConfig.from_env("auto")`, `python -m vuln_forge ai-check`, `GET /ai/models` и кнопка **Check local models** в workbench.
- Centurion demo: `--ai-provider auto` на локальном `centurion-deep` проходит CorkHook и RoundingVault с первой попытки, profit 1 ETH.
- Проверка Rust: `solguard scan <fixture> --ai-verify` без ключей вернул структурированный `ai_status=filtered` для SOL-134.
- `SOLGUARD_DISABLE_OLLAMA=1` отключает auto-detect; `SOLGUARD_AI_PROVIDER=ollama` форсирует local; `SOLGUARD_OLLAMA_MODEL` задаёт модель.

### 5.43 Stage 14.1 — авто-адаптеры SolGuard findings

- `StaticToolsRunner` теперь возвращает `findings`, а Step 1 orchestrator сохраняет их в JSON.
- `vuln_forge/core/adapters.py` для правил `SOL-133/132/129/107/126/141`:
  - вызывает `solguard_inspect_function`;
  - строит Foundry-тест с реальным импортом, конструктором, сигнатурой и rule-specific assertion;
  - оставляет AI-маркер и проходит compile-repair через `repair_with_ai()`.
- `_hypotheses` создаёт `kind="adapter"` с `runnable=True` для известных контракт/функций; low-level static/invariant остаются `runnable=False`.
- Подтверждённый адаптер пишется как `centurion_output/CenturionAttack.t.sol` + `EXPORTED_REPORT.md`.
- E2E на `demo_vulnerable.sol`: `status=confirmed`, `adapter-SOL-126-VulnerableVault-initialize`, локальный `centurion-deep:latest`, 1 попытка.

### 5.44 Stage 14.2 — корпус эксплойтов и метрики

- `benchmarks/exploits/`: 6 vulnerable/safe pairs (hook sender check, arbitrary `transferFrom`, reentrancy, ERC-4626 donation, rounding, initializer).
- `scripts/benchmark_centurion.py`: полный audit на каждом case, static recall, static FPR, exploit confirmation, safe confirmation, JSON results.
- Последний прогон `auto`: recall 100%, FPR 0%, exploit confirmation 100%, safe confirmation 0%; `ai_filled=0`, потому что deterministic adapters прошли первыми.
- Результаты: `benchmarks/exploits/results.json`; корпус исключён из self-scan через `solguard.toml`.

### 5.45 Stage 14.3 — реальный property fuzzing

- `vuln_forge/core/math_props.py`: вместо `assertTrue(true)` генерируются реальные свойства для `convertToShares`/`convertToAssets` (roundtrip + монотонность) и `mulDiv` (floor ≤ result ≤ floor + 1).
- Один harness содержит `check_*` для Halmos и `testFuzz_*` для Foundry.
- Если Halmos отсутствует, Step 4 автоматически запускает `forge test` с fuzzing.
- Проверка: `step4 status=passed runner=forge-fuzz`, 2 fuzz-теста по 256 runs.
- Неподдерживаемые сигнатуры/конструкторы пропускаются, а не маскируются фиктивной проверкой.

### 5.46 Stage 14.4 — one-command live on-chain audit

- Python `vuln_forge audit --address 0x... --chain mainnet --rpc-url ...` связывает Rust `scan-address` и Centurion.
- Sourcify переведён на v2 API (`/server/v2/contract/...`); Etherscan V2 остаётся fallback.
- Workspace стабилен: `%TEMP%\solguard-onchain-cache\<chainId>\<address>`, JSON отдаёт `workspace`.
- `prepare_workspace()` добавляет `foundry.toml` и forge-std shim; live address передаётся как target/fork target.
- Проверка на WETH mainnet: Sourcify v2 full match, 1 файл, `inconclusive`, stress-тесты без compiler_error.

### 5.47 Phone workbench

- `scripts/phone_access.py`: LAN URL + QR + token; `--download-tunnel` запускает Cloudflare Quick Tunnel с `--protocol http2`.
- Workbench: token auth (`X-Centurion-Token`/`?token=`), PWA manifest/icon, mobile CSS, verified address + chain + RPC fields.
- `/health` и UI-shell публичны; `/audit`, `/ai/models`, `/last` требуют токен.
- Проверено: LAN health/API 200; public tunnel `/health` 200 и `/ai/models` 200.

---

## 6. Хронология разработки

Разработка заняла 27 ноября – 2 декабря 2026. Ниже — логические этапы, восстановленные по состоянию кода и истории файлов; это не формальные спринты.

| Период | Этап | Результат |
| --- | --- | --- |
| 27.11, 23:23–00:00 | Step 1 — фундамент | Rust-проект, CLI, парсинг Solidity, AST/source helpers, базовая семантика, первые правила SOL-104/105/107/115, pretty/JSON, inline suppressions, первые тесты |
| 28.11, 00:00–01:00 | Step 2 — глубокая семантика | `sema.rs`, граф вызовов, наследование, workspace/remappings/imports, Yul, правила SOL-120–124, SARIF, Foundry-фикстуры |
| 28.11, 00:26–03:23 | Step 3 — AI-слой | DeepSeek verify/deep/fix/poc, строгий JSON, mock HTTP-тесты, обработка отсутствия ключа |
| 28.11, 03:16–04:00 | Step 4 — on-chain и Studio | Sourcify/Etherscan, cache workspace, REST API, встроенный UI, карточки находок, AI-действия, экспорт |
| 28.11, 04:02–04:42 | Step 5 — экосистема | SOL-125/126/127, `solguard.toml`, baseline, Markdown/HTML, LSP, VS Code, GitHub Action, SVG-граф |
| 29.11 | Финализация Step 5 | Прогон fmt/clippy/tests, исправление HTML-конвертера и относительных путей, документация, финальные проверки |
| 30.11 | Stage 6.1 — LSP workspace | root discovery, VFS overlay, AST-кэш библиотек, переанализ зависимой цепочки, watched config |
| 30.11 | Stage 6.2 — DeFi-детекторы | EIP-1153 tstore/tload, SOL-128–132, интеграционная фикстура, 82 теста |
| 30.11 | Stage 6.3 — релизы и CI | release workflow на 4 target, checksum-download в Action, `--fail-on`, VSIX без Node, 84 теста |
| 30.11 | Stage 6.4 — обкатка | 4 real-world репозитория, parser shim, AI batching 4 потока, Studio zoom/pan, 87 тестов |
| 30.11 | Stage 7.1 — FP cleanup | view/static/guards в SOL-107, Yul precompile/returndata в SOL-104, ERC721/super в SOL-122, abstract/mock/leaf в SOL-130; 91 тест |
| 01.12 | Stage 7.2 — confidence/profiles | Confidence High/Medium/Low, профили `ci`/`default`/`audit`, `--min-confidence`, SARIF precision, фильтр Studio; 93 теста |
| 01.12 | Stage 7.3 — shim/cache/multi-root | Лексер-безопасный shim, `.solguard-cache/ai.json`, `--no-ai-cache`, `BTreeMap<PathBuf, WorkspaceState>` в LSP; 99 тестов |
| 01.12 | Stage 7.4 — precision gate / VS Code | 4 negative fixtures, precision-gate test, VSIX 0.3.0, живая проверка диагностик/relatedInformation/Quick Fix, markdown-обёртки AI; 101 тест; GitHub live verified, DeepSeek blocked |
| 01.12 | Stage 7.4b — CI precision cleanup | mocks/ext/wake path hygiene, proxy-aware SOL-105, Medium для explicit Yul pop, balance-snapshot и authorized execute; CI 22→1, default 40→27, audit 41→28; 111 тестов |
| 01.12 | Stage 8.1 — incremental PR scan | `src/git.rs`, `--git-diff <REV>`, фильтр primary/secondary spans, `diff_base` в Action, 4 CLI-теста и 3 unit-теста парсера; 118 тестов |
| 01.12 | Stage 8.2 — EVM 2026 detectors | SOL-133 callback/hook auth, SOL-134 EIP-7702 EOA assumptions (split from SOL-115), SOL-135 permit/deadline; 11 unit + 2 CLI теста; 131 тест |
| 01.12 | Stage 8.3 — LSP autofixes | preferred WorkspaceEdit для SOL-115/122/104, UTF-16 ranges, универсальный маппинг в extension.js; 2 unit + 1 LSP тест; 134 теста |
| 01.12 | Stage 8.4 — v0.4.0 release | demo в examples/, self-scan green, версия 0.4.0, RELEASE_NOTES, 134 теста, field ci=1, VSIX, merge/tag/release и diff_base PR |
| 01.12 | Stage 9.1 — cross-contract graph | `WorkspaceIndex`, direct/unique/factory resolution, cycle-safe transitive effects, Studio `workspace_graph` + dashed cross edges/click-through; 137 тестов |
| 01.12 | Stage 9.2 — lightweight taint | bitmask sources, propagation, sanitizers, fixed-point `FuncTaintSummary` through cross-contract edges, Studio taint node data; 145 тестов |
| 01.12 | Stage 9.3 — taint upgrades + SOL-136/137 | SOL-105/129 taint-aware, arbitrary external call target, cross-contract reentrancy; 151 тест |
| 01.12 | Stage 9.4 — binary rename/hygiene | канонический `solguard`, action/release/VSIX/tests обновлены, VSIX вне git-индекса, Node24 env, PR #2 закрыт; 151 тест |
| 01.12 | Stage 10.1 — PoC verification | sandboxed `forge test`, no `--ffi`, timeout, one repair retry, `--verify-poc`/`--only-verified-poc`/`--fork-url`, Studio Run & Verify; 156 тестов |
| 01.12 | Stage 10.2 — SOL-138..SOL-140 | read-only reentrancy, proxy slot collision/uninitialized impl, fee-on-transfer balance assumption; 12 unit + 4 CLI тестов; 172 теста |
| 01.12 | Stage 10.3 — crates.io + benchmark | MIT metadata, LICENSE, `cargo publish --dry-run`, pinned 395-file corpus, `scripts/benchmark.ps1` (cold/warm startup, RSS, findings), 174 теста |
| 01.12 | Stage 11.1 — MCP server | `solguard mcp --root`, newline-delimited JSON-RPC 2.0, 5 tools (scan/inspect/call graph/storage/PoC), inherited modifiers, taint summary, C3 storage layout, sandboxed verify; 183 теста |
| 01.12 | Stage 11.2 — rounding/precision detectors | SOL-141 wrong rounding direction, SOL-142 decimal scaling/exact-output truncation, SOL-143 dust fee/index precision; libraries skipped, SOL-132 dedupe; 200 тестов |
| 01.12 | Stage 11.3 — docs + Stage 11 tests | Claude Desktop/Code/Cursor `mcp.json`, mock-forge verify, `step11_rounding.sol` (2/2/2), Math.Rounding unit test, precision gate 395 files ci=1, math libraries 0; 202 теста |
| 01.12 | Stage 12.1 — `solguard init` | OpenCode/Gemini/Antigravity MCP merge + agent rules/commands, preserved pre-commit hook, `init all`, VSIX hint; 209 тестов |
| 01.12 | Stage 12.2 — Gemini/Ollama + MCP Prompts | `--ai-provider`, `[ai]`, Gemini/Ollama defaults, custom base, MCP prompts `audit-workspace`/`prove-finding`/`review-pr-diff`, `solguard://rules`; 215 тестов |
| 02.12 | Stage 12.3 — invariant harness generator | `src/fuzz.rs`, CLI `fuzz-gen` (contract/file/dir, `--contract`, `--out`), bounded handlers, role pranks, ghosts, state tokens, solvency TODOs, sixth MCP tool, parser/CLI/MCP tests; 220 тестов |
| 02.12 | Stage 12.4 — upgrade diff | `src/upgrade.rs`, CLI `diff-upgrade` (files or `--from`/`--to` git specs), C3 slot packing, STORAGE_COLLISION, GAP_MISMATCH, AUTH_REMOVED, new public functions/calls, seventh MCP tool, unit/CLI/MCP tests; 231 тест |
| 03.12 | Stage 13.1–13.4 — Centurion + v1.0.0 | Foundry 1.10.1, BGE-M3 147×1024, SolGuard-only static recon, `solguard_query_kb`, AI fork-PoC filler, judge calibration; version 1.0.0, Uniswap v4-core field run, SOL-139/SOL-121 precision fixes, low-level 62→15 |
| 06.12 | Local Ollama integration | auto-discovery in Rust/Python, `ai-check`, workbench `/ai/models`, compact local-fixture prompt; `centurion-deep` passes CorkHook + RoundingVault with profit 1 ETH |
| 06.12 | Stage 14.1 — protocol adapters | SolGuard findings → `solguard_inspect_function` → real-ABI Foundry adapter → local AI fill/repair → confirmed `CenturionAttack.t.sol`; SOL-126 E2E confirmed |
| 06.12 | Stage 14.2 — exploit corpus | 6 vuln/safe pairs, `scripts/benchmark_centurion.py`, recall/FPR/confirmation metrics; last run 100/0/100/0 |
| 06.12 | Stage 14.3 — property fuzzing | `math_props.py`, real roundtrip/monotonic/mulDiv properties, Halmos `check_*` + Forge `testFuzz_*` fallback; 2 fuzz tests × 256 runs passed |
| 06.12 | Stage 14.4 — on-chain one-command | Sourcify v2 + Etherscan V2, `audit --address/--chain`, stable cache workspace, Foundry prep, WETH live fork smoke |
| 07.12 | Phone access | tokenized workbench, PWA, mobile UI, LAN QR + Cloudflare Quick Tunnel (`--protocol http2`) |

---

## 7. Тесты и качество

### 7.1 Наборы тестов

| Набор | Что проверяет | Тестов |
| --- | --- | ---: |
| Unit (`src`) | семантическая модель, 28 детекторов, fingerprint, HTML-конвертер, парсинг, LSP changes, VSIX ZIP, lexer-safe parser shim, Stage 7.1 guards, confidence, AI cache path, workspace/proxy/Yul-pop/balance-snapshot/authorized-execute heuristics, git diff parser, callback/EIP-7702/permit heuristics, LSP autofix ranges, cross-contract index/cycles, taint summaries/sanitizers, SOL-136/137, PoC runner, read-only reentrancy, proxy slot collisions, fee-on-transfer, MCP C3/taint masks, rounding/scaling/zero-truncation, Math.Rounding, init merge helpers, AI provider selection, rules catalog, fuzz harness generation, upgrade storage/gap/auth diff, field-run SOL-139/SOL-121 precision | 154 |
| `ai_cli` | verify/deep/fix/poc, параллельный verify, retry 429, дисковый кэш, `--no-ai-cache`, Gemini/Ollama, `[ai]` config и markdown-обёртки через mock HTTP | 13 |
| `baseline_cli` | сдвиг строк и пустые строки не воскрешают находки | 1 |
| `cli` | форматы, exit codes, suppressions, правила, `--fail-on`, профили/`--min-confidence`, SARIF precision, Step 6.2 fixture | 9 |
| `config_cli` | discovery, min severity, disabled rules, excludes, `profile` presets | 2 |
| `git_diff_cli` | игнорирование старого техдолга, новая находка, пересечение по secondary span, невалидный rev | 4 |
| `evm2026_cli` | SOL-133..135 end-to-end, split SOL-115/SOL-134, безопасные callback и bounded deadline | 2 |
| `lsp_cli` | framing, диагностика, relatedInformation, suppress quick fix, preferred autofix для SOL-115/122/104 | 2 |
| `lsp_workspace` | workspace root, VFS overlay, наследование из lib, watched config/remappings, multi-root и вложенные корни | 6 |
| `onchain_cli` | Sourcify/Etherscan mocks, chain aliases, cache | 2 |
| `precision_gate` | true-negative fixtures (Solady Yul, OZ ReentrancyGuard/ERC721, Uniswap v4, proxy self-delegate, balance snapshot), path hygiene, contextual Yul pop and authorized executor CI/audit splits | 4 |
| `server_cli` | Studio assets, REST, report payload, call graph, workspace cross-contract graph, confidence filter, AI action | 3 |
| `poc_runner_cli` | explicit `--verify-poc` fails closed with exit 2 when forge is missing | 1 |
| `stage10_2_cli` | SOL-138..SOL-140 end-to-end through the default registry, locked path does not duplicate SOL-107, measured balance delta stays quiet | 4 |
| `crates_io_metadata` | license/keywords/categories/exclude, repository/homepage and LICENSE for crates.io | 1 |
| `mcp_cli` | MCP lifecycle/JSON-RPC errors, tool schemas, inspect with inherited modifier and taint, storage gap/ERC-7201, call graph, scan, fail-closed PoC, prompts/rules resource, fuzz harness, upgrade diff, KB query/triage | 9 |
| `fuzz_gen_cli` | `fuzz-gen` file and contract-name targets, generated handler/invariant files, ambiguity error | 2 |
| `stage11_2_cli` | SOL-141..SOL-143 end-to-end, safe rounding/scaling/guards and library exclusion | 4 |
| `stage11_3_cli` | `step11_rounding.sol` positive/negative contracts, correct `Math.Rounding.Ceil`/`Floor` stay quiet | 1 |
| `init_cli` | OpenCode/Gemini merge preservation, Antigravity rules/workflow, existing hook preservation, all/global paths | 5 |
| `upgrade_cli` | `diff-upgrade` across two files and git revisions, C3 slot JSON, argument/contract errors | 5 |
| **Итого** | | **234** |

### 7.2 Проверки

| Проверка | Результат |
| --- | --- |
| `cargo fmt --all -- --check` | pass |
| `cargo clippy --all-targets` | pass, 0 warnings |
| `cargo test` | 234 passed, 0 failed |
| `node --check src/ui/app.js` | pass |
| `node --check editors/vscode/extension.js` | pass |
| `package.json` parse | pass |
| `action.yml` + workflow YAML parse | pass |
| Release build | pass |
| Поиск TODO/FIXME/unimplemented | ничего не найдено |

### 7.3 Метрики на фикстурах

- `tests/fixtures/basic`: **17 находок** в `default`, 15 в `ci`, 17 в `audit`; 12 правил, `safe.sol` — 0 находок.
- `tests/cases/step62.sol`: **7 находок**, все пять новых правил SOL-128–132.
- SARIF: 17 results, 4 с `relatedLocations`; `properties.precision` принимает `high`/`medium`/`low` (на фикстуре — 16 high, 1 medium).
- `examples/demo_vulnerable.sol`: 17 находок (7 critical, 8 high, 2 medium).
- Markdown-отчёт для `examples/demo_vulnerable.sol`: 493 строки, 0 абсолютных путей.
- Foundry-фикстура: кросс-файловое наследование OpenZeppelin, remappings, Yul.
- Синтетический прогон 120 файлов: около 0,10–0,13 с на debug-сборке.

### 7.4 Что покрыто тестами

- позитивные и негативные сценарии всех 28 детекторов;
- native `transfer` vs ERC20;
- `nonReentrant` и корректный CEI;
- Yul `call`/`delegatecall`/`sstore`/`callvalue`;
- кросс-файловое наследование и remappings;
- inline suppressions;
- baseline при сдвиге строк;
- discovery и фильтры `solguard.toml`, профили `ci`/`default`/`audit`;
- confidence-фильтрация и `properties.precision` в SARIF;
- лексер-безопасный shim для `instance` в комментариях, строках и hex/unicode-литералах;
- on-chain Sourcify/Etherscan через mock;
- LSP framing, multi-root workspace, VFS overlay, наследование из `lib/`, watched config;
- MCP lifecycle/JSON-RPC errors, 7 tools, inherited modifiers, taint summary, C3 storage layout, gap/ERC-7201, fail-closed PoC, генерация fuzz-harness и upgrade diff;
- REST API, Markdown, HTML, call graph;
- AI verify/deep/fix/poc через mock HTTP, повторное использование дискового кэша и `--no-ai-cache`;
- precision-gate: Solady Yul, OZ ReentrancyGuard/ERC721, Uniswap v4, proxy self-delegate, balance snapshot, authorized execute и path hygiene дают 0 findings; explicit Yul pop и authorized execute — 0 в CI и Medium в audit;
- живая проверка VSIX 0.3.0 в VS Code: диагностики, relatedInformation и Quick Fix.

---

## 8. Ключевые инженерные решения

1. **Собственная семантика вместо regex.** Детекторы работают по модели кода, а не по текстовым шаблонам. Это позволило аккуратно обрабатывать наследование, модификаторы и граф вызовов.
2. **Отказ от `solc`.** `solang-parser` даёт AST без компилятора; проект остаётся лёгким и переносимым.
3. **Отказ от OpenSSL.** `ureq` + `rustls` снимают проблему сборки на Windows GNU.
4. **Baseline без номеров строк.** Fingerprint по rule + path + contract + function + snippet устойчив к форматированию.
5. **LSP без фреймворка.** Ручной JSON-RPC с `Content-Length` — минимум зависимостей и полный контроль.
6. **Встроенная Studio.** HTML/CSS/JS лежат в бинарнике; нет CDN, npm и внешних ассетов.
7. **Отчёты как продукт.** Markdown/HTML не просто дамп JSON, а структурированный аудит с summary, таблицами, кодом и рекомендациями.
8. **Относительные пути.** Отчёты не раскрывают локальную файловую структуру.
9. **Тесты без сети.** AI и on-chain проверяются локальными mock-серверами, поэтому CI стабилен.
10. **CI-friendly SARIF.** GitHub Action загружает результаты в Code Scanning и корректно обрабатывает exit code 1.
11. **VFS + двухуровневый кэш.** Открытые буферы имеют приоритет над диском; библиотечные AST переиспользуются, а sema перестраивается только для затронутой цепочки.
12. **Multi-root LSP.** Каждый workspace folder получает собственные config, remappings и AST-кэш; для URI выбирается ближайший родительский корень, а вложенные проекты обнаруживаются на лету.
13. **Лексер-безопасный shim.** Замена зарезервированных слов выполняется только в коде; комментарии и строковые литералы сохраняются байт-в-байт.
14. **Персистентный AI-кэш.** Ответы привязаны к fingerprint, режиму, модели и нормализованному телу функции, поэтому сдвиг строк не сбрасывает кэш, а изменение кода — сбрасывает.
15. **Precision gate вместо ручного триажа.** Реальные FP-паттерны закреплены как negative fixtures и проверяются на минимальных порогах severity/confidence.

---

## 9. Ограничения

- Детекторы эвристические: это не формальная верификация. Перед production нужен ручной аудит.
- AI-функции требуют API-ключ; тесты используют mock HTTP. Live smoke выполнен через Gemini 3.1 Flash Lite (OpenAI-совместимый endpoint), не через DeepSeek-специфичный API. Кэш не имеет TTL и не шифруется — это локальный артефакт проекта.
- GitHub Action проверен live: релиз `v0.3.0` скачивается, SARIF загружается в Code Scanning, тестовый PR #1 проходит. Self-scan на `main` был красным из-за уязвимого `test.sol`; в v0.4.0 demo перенесён в `examples/` и self-scan зелёный.
- VS Code проверен живьём: VSIX 0.3.0 установлен, диагностики/relatedInformation/Quick Fix подтверждены в реальном окне.
- Studio проверена в реальном браузере: 60-узловой граф, wheel zoom, drag pan, reset и открытие audit report. Нативный диалог печати/сохранения PDF не автоматизировался; наличие и структура `@media print` проверены.
- Парсер может не поддерживать отдельные экзотические конструкции Solidity; для них будет ошибка парсинга, а не молчаливый пропуск.

---

## 10. Как запустить

### Сборка

```powershell
cargo build --release
```

Windows GNU (пример):

```powershell
$env:Path = "$env:LOCALAPPDATA\Microsoft\WinGet\Packages\...\mingw64\bin;$env:USERPROFILE\.cargo\bin;$env:Path"
cargo +stable-x86_64-pc-windows-gnu build --release
```

### Сканирование

```powershell
cargo run --quiet -- scan examples/demo_vulnerable.sol --format pretty
cargo run --quiet -- scan . --format json
cargo run --quiet -- scan . --format sarif > results.sarif
cargo run --quiet -- scan . --format markdown > audit-report.md
cargo run --quiet -- scan . --include-libs --include-tests
cargo run --quiet -- scan . --fail-on high
cargo run --quiet -- package-vsix --source editors/vscode --output solguard-0.3.0.vsix
code --install-extension solguard-0.3.0.vsix
```

### Baseline

```powershell
cargo run --quiet -- scan . --save-baseline solguard-baseline.json
cargo run --quiet -- scan . --baseline solguard-baseline.json
```

### Studio

```powershell
cargo run --quiet -- serve --port 8080
```

Открыть `http://127.0.0.1:8080`.

### LSP

```powershell
cargo run --quiet -- lsp
```

### On-chain

```powershell
cargo run --quiet -- scan-address 0x... --chain base --format pretty
```

### AI

```powershell
$env:DEEPSEEK_API_KEY = "sk-..."
cargo run --quiet -- scan . --ai-verify
```

Ответы verify/fix/poc сохраняются в `.solguard-cache/ai.json` и переиспользуются при повторных запусках и в Studio. Для принудительного обновления добавьте `--no-ai-cache`; каталог можно переопределить через `SOLGUARD_AI_CACHE_DIR`.

### GitHub release

```powershell
gh auth login
git init
git add .
git commit -m "SolGuard 0.3.0"
git branch -M main
git remote add origin git@github.com:OWNER/solguard.git
git tag v0.3.0
git push -u origin main --tags
```

Тег `v0.3.0` запускает `release.yml`: четыре target, `SHA256SUMS` и `solguard-0.3.0.vsix`. После публикации релиза `action.yml` скачивает нужный архив и загружает SARIF в Security → Code scanning.

---

## 11. Итог

За время работы проект прошёл путь от базового CLI-анализатора до законченной экосистемы:

- собственный семантический анализ Solidity без `solc`;
- 28 детекторов с положительными и отрицательными тестами;
- workspace-разрешение импортов, наследования и remappings;
- Yul/inline assembly, включая EIP-1153 `tstore`/`tload`;
- лексер-безопасный shim для зарезервированных слов;
- AI-аудит с четырьмя режимами, параллельной verify-проверкой и дисковым кэшем;
- on-chain сканирование;
- полевая обкатка на OZ v5, Uniswap v3/v4 и Solady: 495 файлов, 0 паник, 114→41 находка после Stage 7.1, 40 в `default` после Stage 7.2 и 27/1 в `default`/`ci` после Stage 7.4b;
- ось уверенности, профили `ci`/`default`/`audit` и SARIF precision;
- веб-студия с zoom/pan графом, отчётами и печатным превью;
- конфигурация и стабильный baseline;
- LSP с multi-root workspace, VFS-overlay и кэшем AST;
- VS Code и VSIX-упаковка без Node; VSIX 0.3.0 проверен в реальном окне;
- precision-gate на Solady Yul, OZ ReentrancyGuard/ERC721, Uniswap v4, proxy self-delegate и path hygiene;
- GitHub Action с checksum-загрузкой релиза, SARIF и `fail_on`;
- release workflow на четыре target с `SHA256SUMS`;
- 231 тест, чистые `fmt`/`clippy`, проверенные JS и YAML.

Stage 7.4 закрыт для локальной, GitHub- и live AI-части: precision-gate, CI-зачистка 22→1, release/VSIX 0.3.0, зелёная release-матрица на 4 таргета, Code Scanning, живая проверка VS Code и Gemini live smoke выполнены. Stage 8.4 закрывает v0.4.0: self-scan main зелёный, release `v0.4.0` на 4 таргета, VSIX 0.4.0 проверен live, PR #2 подтвердил `diff_base` (1 новый SOL-115). Единственная оставшаяся high-confidence CI-находка — `SOL-122` в `PermissionedPositionManager._sweep` (намеренно оставлена как реальный пропущенный SafeERC20).

v1.0.6 добавляет мобильный workbench (`scripts/phone_access.py`, PWA, токен, Quick Tunnel) и закрывает Stage 14.1–14.4. Полный прогон: 234 Rust + 53 Python тестов; release `v1.0.6` собирается на 4 таргета с `SHA256SUMS` и VSIX 1.0.6.

---

## Приложение A. Карта репозитория

```text
solguard/
├── action.yml
├── Cargo.toml
├── Cargo.lock
├── README.md
├── SOLGUARD_REPORT.md
├── RELEASE_NOTES_v0.3.0.md
├── RELEASE_NOTES_v0.4.0.md
├── STAGE6_REPORT.md
├── solguard.toml
├── contracts/Safe.sol
├── examples/demo_vulnerable.sol
├── .github/workflows/solguard-action.yml
├── .github/workflows/release.yml
├── editors/vscode/
│   ├── extension.js
│   ├── package.json
│   └── README.md
├── src/
│   ├── main.rs
│   ├── engine.rs
│   ├── workspace.rs
│   ├── source.rs
│   ├── ast.rs
│   ├── sema.rs
│   ├── fuzz.rs
│   ├── upgrade.rs
│   ├── detector.rs
│   ├── config.rs
│   ├── reporter.rs
│   ├── ai.rs
│   ├── onchain.rs
│   ├── server.rs
│   ├── lsp.rs
│   ├── vsix.rs
│   ├── detectors/
│   │   ├── mod.rs
│   │   ├── unchecked_call.rs
│   │   ├── unprotected_call.rs
│   │   ├── reentrancy.rs
│   │   ├── tx_origin.rs
│   │   ├── msg_value_loop.rs
│   │   ├── divide_before_multiply.rs
│   │   ├── unchecked_erc20.rs
│   │   ├── weak_randomness.rs
│   │   ├── donation_attack.rs
│   │   ├── unsafe_ecrecover.rs
│   │   ├── unprotected_initializer.rs
│   │   ├── missing_slippage.rs
│   │   ├── stale_oracle.rs
│   │   ├── arbitrary_from_erc20.rs
│   │   ├── storage_collision_upgradeable.rs
│   │   ├── transient_storage.rs
│   │   └── erc4626_inflation.rs
│   └── ui/
│       ├── index.html
│       ├── styles.css
│       └── app.js
└── tests/
    ├── cli.rs
    ├── ai_cli.rs
    ├── baseline_cli.rs
    ├── config_cli.rs
    ├── lsp_cli.rs
    ├── lsp_workspace.rs
    ├── onchain_cli.rs
    ├── precision_gate.rs
    ├── server_cli.rs
    ├── cases/
    └── fixtures/
        └── precision/
            ├── solady_yul.sol
            ├── oz_reentrancy_guard.sol
            ├── oz_erc721.sol
            ├── uniswap_v4_router.sol
            ├── safe_proxy_delegatecall.sol
            ├── balance_snapshot.sol
            ├── authorized_execute_counter.sol
            ├── intentional_yul_pop.sol
            └── path_hygiene/
```

## Приложение B. Чек-лист Step 5

| Требование | Статус |
| --- | --- |
| Детектор SOL-125: unsafe ecrecover / replay | выполнено |
| Детектор SOL-126: unprotected initializer | выполнено |
| Детектор SOL-127: missing slippage protection | выполнено |
| Автозагрузка `solguard.toml` | выполнено |
| Baseline, устойчивый к сдвигу строк | выполнено |
| Markdown-отчёт для клиента | выполнено |
| Print-ready HTML-превью | выполнено |
| Интерактивный SVG call graph в Studio | выполнено |
| LSP с diagnostics/relatedInformation | выполнено |
| Quick-fix suppression comment | выполнено |
| VS Code extension без npm | выполнено |
| Composite GitHub Action | выполнено |
| Загрузка SARIF в Code Scanning | выполнено |
| Финальные fmt/clippy/test/JS/YAML проверки | выполнено |
