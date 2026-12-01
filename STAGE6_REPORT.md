# SolGuard — полный отчёт по Stage 6

**Проект:** SolGuard — семантический анализатор безопасности Solidity  
**Версия:** 0.2.0  
**Период:** 30 ноября 2026  
**Статус:** Stage 6.1–6.4 завершены; 87 тестов проходят  
**Основные артефакты:** release-бинарники для 4 target, `SHA256SUMS`, `solguard-0.2.0.vsix`

---

## 1. Краткое резюме

Stage 6 превратил SolGuard из локального CLI-анализатора с LSP в полноценный продукт для повседневного использования:

- LSP получил полноценный workspace-режим с VFS, кэшем AST и watched files;
- добавлены пять DeFi-детекторов и поддержка EIP-1153;
- реализованы релизные бинарники, checksum-загрузка в GitHub Action и VSIX без Node.js;
- проведён полевой прогон на 495 файлах из OpenZeppelin, Uniswap и Solady;
- AI-верификация распараллелена и ускорена примерно в 3.4 раза;
- Studio проверена в реальном браузере на графе из 60 узлов.

### Ключевые цифры

| Показатель | Значение |
| --- | ---: |
| Версия | 0.2.0 |
| Детекторов | 17 |
| Тестов | 87 (87 passed, 0 failed) |
| Файлов проекта | 70 (включая этот отчёт) |
| Объём проекта | 0,70 МБ |
| Rust-код | 15 121 строка (13 535 production + 1 586 test) |
| UI (JS/HTML/CSS) | 1 293 строки |
| VS Code extension | 300 строк |
| Release-бинарник | около 6,4 МБ |
| Полевой прогон | 495 файлов, 114 находок, 0 паник |
| False positives | 111 из 114 (97,4%), 3 контекстных |
| AI-ускорение | 2,19 с → 0,64 с на 17 находках (3,4×) |

---

## 2. Stage 6.1 — Workspace-режим LSP

### 2.1 Проблема

До Stage 6.1 LSP анализировал открытый файл изолированно:

- не видел модификаторы и state variables из `lib/openzeppelin-contracts`;
- не разрешал remappings и кросс-файловое наследование;
- не учитывал изменения `solguard.toml` без перезапуска;
- переанализировал только текущий буфер, но не зависимые открытые файлы.

### 2.2 Корень workspace

При `initialize` сервер берёт:

1. первый элемент `workspaceFolders`;
2. либо `rootUri`;
3. либо `rootPath`;
4. либо, при отсутствии корня, вычисляет его из первого открытого файла.

Далее используется тот же `workspace::project_root`, что и в CLI. Он ищет:

- `solguard.toml`;
- `foundry.toml`;
- `remappings.txt`;
- `lib/`;
- `node_modules/`.

Конфигурация загружается через `SolguardConfig`; LSP применяет:

- `min_severity`;
- `disabled_rules`;
- `remappings`.

### 2.3 VFS overlay

В `src/workspace.rs` добавлен тип:

```rust
pub type SourceOverlay = HashMap<PathBuf, String>;
```

Поведение:

- `didOpen` кладёт текст буфера в overlay;
- `didChange` обновляет overlay;
- `didSave` синхронизирует текст;
- `didClose` удаляет overlay и возвращает файл к диску;
- `resolve_import` сначала проверяет overlay, затем `is_file()`;
- `Workspace::discover_for_lsp` читает активный файл из overlay, а импорты — из overlay/диска.

Это позволяет анализировать несохранённые изменения и новые импортируемые файлы, которых ещё нет на диске.

### 2.4 Двухуровневый кэш AST

Добавлен `AstCache`:

- `warm_libraries(root)` один раз парсит все `.sol` под `lib/` и `node_modules/`;
- `load_workspace_file` использует кэш для импортов;
- активный буфер всегда парсится заново из overlay;
- `invalidate(path)` сбрасывает конкретный файл;
- `clear()` сбрасывает весь кэш при изменении конфигурации.

`Workspace::discover_for_lsp` собирает только активный файл и его транзитивные импорты, а не весь проект. Sema перестраивается только для этой цепочки.

### 2.5 Зависимые файлы

`Document` хранит `dependencies: BTreeSet<PathBuf>` — активный файл и все импорты, участвовавшие в последнем анализе.

При изменении файла:

- переанализируется сам файл;
- переанализируются открытые документы, в dependency set которых он входит;
- при `didOpen` импортируемого файла зависимые документы обновляются;
- при `didClose` они переходят на дисковую версию.

### 2.6 Watched files

Обрабатывается `workspace/didChangeWatchedFiles`.

При изменении:

- `solguard.toml` — перезагрузка конфигурации;
- `foundry.toml` — сброс remappings/AST-кэша;
- `remappings.txt` — сброс кэша и повторное разрешение импортов;
- `.sol` — инвалидация файла и переанализ открытых документов.

После сброса библиотеки прогреваются заново, а открытые документы переанализируются без перезапуска сервера.

### 2.7 Инкрементальные изменения и URI

`didChange` поддерживает:

- полную замену текста;
- range-based изменения;
- UTF-16 позиции;
- несколько последовательных content changes.

URI-конвертер поддерживает:

- `file:///C:/...` и `file:///c%3A/...`;
- percent-decoding (`%20`, `%3A`);
- Windows drive letters;
- Unix-пути.

### 2.8 VS Code

В `editors/vscode/extension.js` добавлен file watcher для:

- `solguard.toml`;
- `foundry.toml`;
- `remappings.txt`.

Watcher отправляет `workspace/didChangeWatchedFiles`; сервер перезагружает конфигурацию без restart.

### 2.9 Тесты Stage 6.1

Добавлены 4 интеграционных теста:

- `workspace_context_uses_inherited_modifiers_and_reanalyzes_edits` — наследование `gate()` из `lib/`, затем удаление модификатора в буфере;
- `unsaved_import_overlay_updates_dependent_files` — правка импортируемого `Ownable.sol` через VFS обновляет диагностику `Vault`;
- `watched_config_reloads_disabled_rules_without_restart` — изменение `solguard.toml` включает ранее отключённый `SOL-115`;
- `watched_remappings_rebuilds_import_resolution` — смена `remappings.txt` переключает импорт на другую реализацию базового контракта.

Плюс unit-тесты на `AstCache`, overlay-импорты и инкрементальные изменения.

---

## 3. Stage 6.2 — EIP-1153 и пять DeFi-детекторов

### 3.1 Sema: transient storage

В `src/sema.rs` добавлены:

- `yul_tstore_locs`;
- `yul_tload_locs`;
- `transitive_yul_tstore_locs`;
- `ASSEMBLY_TRANSIENT_MARKER`.

`tstore`/`tload` учитываются в `FunctionSemantics`, `FunctionInfo` и транзитивных writes.

`SOL-107` теперь:

- видит `tstore` как изменение transient-состояния;
- обнаруживает transient-write после внешнего вызова;
- распознаёт lock/unlock-гард:
  `tload(slot) → tstore(slot, 1) → external call → tstore(slot, 0)`;
- не считает такой гард reentrancy-нарушением.

### 3.2 Новые правила

| ID | Правило | Severity | Логика |
| --- | --- | --- | --- |
| **SOL-128** | `stale-oracle-price` | High | `latestRoundData()` без `updatedAt`-freshness, `answer > 0`, `answeredInRound >= roundId`; проверки в обёртке учитываются |
| **SOL-129** | `arbitrary-from-erc20` | Critical | `transferFrom`/`safeTransferFrom` с `from` из параметра, кроме `msg.sender` и явной проверки; поддержаны member/static SafeERC20 |
| **SOL-130** | `storage-collision-upgradeable` | Critical | missing/misordered `__gap`, malformed gap, unprotected UUPS `_authorizeUpgrade`; namespaced storage принимается |
| **SOL-131** | `transient-storage-not-cleared` | High | публичный `tstore` без финального `tstore(slot, 0)`, включая internal-хелперы |
| **SOL-132** | `erc4626-inflation-or-rounding` | High | прямой `balanceOf(address(this))` без virtual offset, floor в `withdraw`, ceil в `redeem` |

### 3.3 Снижение false positives

В ходе Stage 6.2 и 6.4 добавлены исключения:

- SOL-128: проверки в внутренней или вызывающей обёртке; нестандартные имена tuple-переменных;
- SOL-129: `super.transferFrom`, реализации `transferFrom`/`safeTransferFrom`, явный `require(from == msg.sender)`;
- SOL-130: абстрактный `_authorizeUpgrade` без тела, namespaced storage;
- SOL-131: финальный `tstore(slot, 0)`, internal-функции без публичного входа;
- SOL-132: virtual offset, floor-округление в `redeem`.

### 3.4 Тесты Stage 6.2

Добавлены:

- unit-тесты всех пяти детекторов;
- `tests/cases/step62.sol` — 7 находок, все пять новых правил;
- CLI-тест регистрации правил;
- sema-тест `tstore`/`tload`;
- тест transient-guard для SOL-107.

---

## 4. Stage 6.3 — Мгновенный CI, релизы и VSIX

### 4.1 Версия 0.2.0

Обновлены:

- `Cargo.toml`;
- `Cargo.lock`;
- `editors/vscode/package.json`;
- отчёт и README.

### 4.2 Release workflow

`.github/workflows/release.yml` запускается по тегам `v*`.

Собираются:

| Target | Назначение |
| --- | --- |
| `x86_64-unknown-linux-musl` | статический Linux |
| `x86_64-pc-windows-gnu` | Windows GNU |
| `x86_64-apple-darwin` | Intel macOS |
| `aarch64-apple-darwin` | Apple Silicon macOS |

Workflow:

1. проверяет, что тег совпадает с версией `Cargo.toml`;
2. ставит нужный Rust toolchain и target;
3. собирает `--release --locked`;
4. упаковывает `solguard-<version>-<target>.tar.gz`;
5. загружает артефакты;
6. в release-job скачивает их, собирает VSIX;
7. генерирует `SHA256SUMS`;
8. публикует release через `softprops/action-gh-release@v2`.

### 4.3 Action без компиляции

`action.yml` по умолчанию:

1. определяет платформу;
2. скачивает нужный архив из GitHub Releases;
3. проверяет SHA-256 по `SHA256SUMS`;
4. распаковывает `analyzer`;
5. запускает scan.

Входы:

- `path`;
- `min_severity`;
- `fail_on` — `low`/`medium`/`high`/`critical`/`none`, по умолчанию `high`;
- `sarif_file`;
- `version` — тег или `latest`;
- `repository`;
- `build_from_source` — опциональный fallback;
- `args`.

### 4.4 `--fail-on`

CLI:

```powershell
cargo run --quiet -- scan . --fail-on high
cargo run --quiet -- scan . --fail-on critical
cargo run --quiet -- scan . --fail-on none
```

Поведение:

- без флага — exit code 1 на любую находку;
- `high` — только High/Critical;
- `none` — никогда не падать на находках;
- ошибка анализа/AI — exit code 2.

Action:

1. scan с `--format sarif --fail-on`;
2. всегда загружает SARIF в Code Scanning;
3. последним шагом валит job, если exit code 1.

### 4.5 VSIX без Node

Добавлен `src/vsix.rs` и CLI-команда:

```powershell
cargo run --quiet -- package-vsix `
  --source editors/vscode `
  --output solguard-0.2.0.vsix
```

VSIX — обычный ZIP:

- `[Content_Types].xml`;
- `extension.vsixmanifest`;
- `extension/package.json`;
- `extension/extension.js`;
- `extension/README.md`.

ZIP собирается вручную, без `zip`-крейта, npm, Node.js и `@vscode/vsce`.

---

## 5. Stage 6.4 — Полевой прогон, AI и Studio

### 5.1 Полевой стресс-тест

Команда:

```powershell
analyzer scan <repo> --include-libs --format json
```

| Репозиторий | Commit | Файлов | Находок | Время | Паники |
|---|---:|---:|---:|---:|---|
| OpenZeppelin v5 | `dbb6104` | 233 | 30 | 0.32 с | 0 |
| Uniswap v3-periphery | `24ccf01` | 53 | 7 | 0.08 с | 0 |
| Uniswap v4-periphery | `c6e4754` | 69 | 14 | 0.11 с | 0 |
| Solady | `ca783f2` | 140 | 63 | 0.43 с | 0 |
| **Итого** | | **495** | **114** | | **0** |

### 5.2 False positives

Ручной разбор всех 114 находок:

| Репозиторий | Находок | FP | Контекстных | Confirmed |
|---|---:|---:|---:|---:|
| OpenZeppelin v5 | 30 | 28 | 2 | 0 |
| Uniswap v3 | 7 | 7 | 0 | 0 |
| Uniswap v4 | 14 | 14 | 0 | 0 |
| Solady | 63 | 62 | 1 | 0 |
| **Итого** | **114** | **111 (97.4%)** | **3** | **0** |

Контекстные находки:

- OZ `ERC20Wrapper.depositFor` и `ERC4626._deposit` — зависят от доверия к underlying-токену;
- Solady `SafeTransferLib.forceSafeTransferETH` — зависит от сценария forced ETH.

Основные источники FP:

- SOL-107 на view/trusted-вызовах и намеренном сбросе guard-переменных;
- SOL-104 на сознательных `pop(staticcall(...))` в оптимизированных библиотеках;
- SOL-130 на mock/base-контрактах;
- SOL-122 на ERC721/`super.transferFrom`.

### 5.3 Parser compatibility

Изначально OZ и Solady не парсились: `solang-parser` резервирует `instance`, который часто используется как обычный идентификатор.

Добавлен same-length shim:

- `instance` заменяется на `instanc_` перед парсингом;
- длина строки и byte offsets сохраняются;
- все ссылки переименовываются согласованно;
- исходный текст остаётся источником для отчёта и span-ов.

После shim все четыре репозитория сканируются без паник и без правки исходников.

### 5.4 AI-батчинг

`--ai-verify` теперь:

- строит задания для всех находок;
- выполняет запросы через bounded rayon pool;
- по умолчанию 4 потока;
- `SOLGUARD_AI_THREADS` переопределяет число потоков;
- `SOLGUARD_AI_TIMEOUT_SECS` задаёт таймаут (по умолчанию 60 с);
- ретраит HTTP 429 и 5xx;
- учитывает `Retry-After` и backoff;
- сохраняет порядок находок;
- не использует tokio.

Замер на 17 находках с mock-задержкой 120 мс:

| Потоков | Время |
|---:|---:|
| 1 | 2.19 с |
| 2 | 1.13 с |
| 4 | 0.64 с |

Ускорение — около **3.4×**.

Добавлены тесты:

- параллельный verify;
- retry после HTTP 429.

### 5.5 Studio live smoke

Studio запущена из `D:\solguard`:

```powershell
analyzer serve --port 8080
```

Проверено в реальном браузере:

- 60-узловой граф, 59 рёбер;
- wheel zoom;
- drag pan;
- reset;
- переключение Source ↔ Call graph;
- открытие Audit Report;
- `@media print` в HTML-отчёте;
- print-ready модальное окно.

Для проверки zoom/pan использовался сгенерированный контракт с 60 функциями. Transform менялся с `translate(0 0) scale(1)` до `translate(...) scale(1.12)`, reset возвращал исходное состояние.

Нативный диалог печати/сохранения PDF не автоматизировался; проверены CSS, структура и содержимое print-отчёта.

### 5.6 Action live smoke

`action.yml` и `release.yml` проверены YAML-валидацией, локальной release-сборкой и shell-логикой.

Живой тестовый push в GitHub не выполнен: в окружении:

- нет git remote;
- `gh auth status` — not logged in.

Для проверки Security → Code scanning нужен реальный репозиторий с remote и токеном. Это единственный незакрытый пункт Stage 6.4.

---

## 6. Тесты и качество

### 6.1 Разбивка

| Набор | Тестов |
| --- | ---: |
| Unit (`src`) | 60 |
| `ai_cli` | 8 |
| `baseline_cli` | 1 |
| `cli` | 8 |
| `config_cli` | 1 |
| `lsp_cli` | 1 |
| `lsp_workspace` | 4 |
| `onchain_cli` | 2 |
| `server_cli` | 2 |
| **Итого** | **87** |

### 6.2 Проверки

| Проверка | Результат |
| --- | --- |
| `cargo test` | 87 passed, 0 failed |
| `cargo fmt --all -- --check` | pass |
| `cargo clippy --all-targets` | pass, 0 warnings |
| `node --check src/ui/app.js` | pass |
| `node --check editors/vscode/extension.js` | pass |
| YAML `action.yml`, `release.yml` | pass |
| Release build | pass, `analyzer 0.2.0`, ~6,4 МБ |
| VSIX | валидный ZIP, 5 записей |
| `D:\solguard` | 70 файлов (включая этот отчёт), все SHA-256 совпадают |

### 6.3 Метрики на фикстурах

- `tests/fixtures/basic`: 17 находок, 12 правил, `safe.sol` — 0 находок.
- `tests/cases/step62.sol`: 7 находок, все пять новых правил.
- SARIF: регионы и related locations.
- Markdown: executive summary, severity, code context, call graph.
- AI benchmark: 17 находок, 4 потока — 0.64 с.

---

## 7. Хронология Stage 6

| Этап | Результат |
| --- | --- |
| 6.1 | Workspace LSP: root discovery, VFS, AST-кэш, watched files, зависимые документы |
| 6.2 | EIP-1153, SOL-128–132, 17 детекторов |
| 6.3 | Release workflow, checksum-download в Action, `--fail-on`, VSIX без Node |
| 6.4 | 495 файлов real-world, parser shim, AI batching 4 потока, Studio zoom/pan, 87 тестов |

---

## 8. Ограничения и риски

1. **Высокий FP rate на библиотеках.** 97,4% находок на OZ/Uniswap/Solady — FP по выбранной модели угроз. Правила консервативны; для production нужна настройка `disabled_rules`/`exclude_paths` и ручной triage.
2. **FP-разбор ручной.** 111 FP и 3 контекстных находки — результат экспертной классификации, а не формального ground truth.
3. **LSP multi-root.** Поддерживается первый workspace root; multi-root пока не реализован.
4. **Action live push.** Не выполнен из-за отсутствия GitHub auth/remote. Release workflow не запускался в реальном GitHub.
5. **Studio PDF.** Нативный диалог печати не автоматизирован; проверены print CSS и структура отчёта.
6. **AI.** Тесты используют mock HTTP; живой DeepSeek API не вызывался. AI-батчинг ограничен 4 потоками по умолчанию.
7. **Parser shim.** `instance` переименовывается в AST, но offsets и исходный текст сохраняются; это compatibility workaround для solang-parser.
8. **VSIX.** Собран вручную; проверен `zipfile`, но не устанавливался в реальный VS Code в этом окружении.

---

## 9. Как запустить

### CLI

```powershell
cargo run --quiet -- scan . --format pretty
cargo run --quiet -- scan . --format sarif > results.sarif
cargo run --quiet -- scan . --format markdown > audit-report.md
cargo run --quiet -- scan . --fail-on high
```

### LSP

```powershell
cargo run --quiet -- lsp
```

### Studio

```powershell
cargo run --quiet -- serve --port 8080
```

### AI

```powershell
$env:DEEPSEEK_API_KEY = "sk-..."
$env:SOLGUARD_AI_THREADS = "4"
cargo run --quiet -- scan . --ai-verify
```

### VSIX

```powershell
cargo run --quiet -- package-vsix `
  --source editors/vscode `
  --output solguard-0.2.0.vsix
```

### Release

```powershell
git tag v0.2.0
git push origin v0.2.0
```

Release workflow соберёт бинарники, `SHA256SUMS` и VSIX.

---

## 10. Итог

Stage 6 закрыт:

- LSP стал workspace-aware и переживает изменения конфигурации без restart;
- добавлены пять DeFi-правил и EIP-1153;
- релизные бинарники, checksum-download, `--fail-on` и VSIX готовы;
- проведён полевой прогон 495 файлов без паник;
- AI-верификация ускорена в 3.4 раза;
- Studio проверена в браузере на графе из 60 узлов.

Главный вывод полевого теста: детекторы пока консервативны и дают высокий FP rate на оптимизированных библиотеках. Для v0.2.0 это приемлемо как audit-assist, но перед production-использованием нужны профили правил, подавления и ручная валидация.

---

## Приложение A. Ключевые файлы Stage 6

```text
src/workspace.rs        VFS, AstCache, discover_for_lsp
src/lsp.rs              root discovery, diagnostics, watched files
src/engine.rs           detect_context, parser shim
src/sema.rs             tstore/tload, transient writes
src/detectors/
  stale_oracle.rs
  arbitrary_from_erc20.rs
  storage_collision_upgradeable.rs
  transient_storage.rs
  erc4626_inflation.rs
src/ai.rs               parallel verify, retries, timeouts
src/vsix.rs             VSIX ZIP writer
src/main.rs             --fail-on, package-vsix
src/ui/app.js           graph zoom/pan/reset
src/ui/index.html       graph controls
src/ui/styles.css       graph controls
editors/vscode/extension.js  config watcher
action.yml              release download, checksum, fail_on
.github/workflows/release.yml  four targets + VSIX
.github/workflows/solguard-action.yml
tests/lsp_workspace.rs
tests/cases/step62.sol
```

## Приложение B. Матрица проверок Stage 6

| Требование | Статус |
| --- | --- |
| Workspace root из rootUri/workspaceFolders | выполнено |
| VFS overlay для didOpen/didChange | выполнено |
| Кэш библиотечных AST | выполнено |
| Переанализ зависимой цепочки | выполнено |
| didChangeWatchedFiles для конфигурации | выполнено |
| EIP-1153 tstore/tload | выполнено |
| SOL-128–132 | выполнено |
| Release workflow на 4 target | выполнено |
| SHA256SUMS | выполнено |
| Action download + checksum | выполнено |
| `build_from_source` fallback | выполнено |
| `--fail-on` CLI/Action | выполнено |
| VSIX без Node | выполнено |
| Полевой прогон 4 репозиториев | выполнено |
| AI batching | выполнено |
| Studio zoom/pan smoke | выполнено |
| Action live push | заблокировано отсутствием auth/remote |
