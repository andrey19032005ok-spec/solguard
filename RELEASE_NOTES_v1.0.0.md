# SolGuard v1.0.0

**Дата:** 3 декабря 2026
**Тег:** [`v1.0.0`](https://github.com/andrey19032005ok-spec/solguard/releases/tag/v1.0.0)

Первый стабильный релиз SolGuard + Centurion: Rust-анализатор, MCP-сервер,
KB/классификатор, AI-заполнение fork-PoC и судейская калибровка.

---

## Что нового

### Centurion

- **BGE-M3 KB:** 147 карточек, 147 × 1024, lexical Symbol Grounding по
  умолчанию и `semantic: true` для векторного поиска через
  `vuln_db/index/vectors.npz`.
- **MCP `solguard_query_kb`:** поиск по KB, фильтр `vertical`, опциональный
  triage (`VALID`/`INVALID`/`OUT_OF_SCOPE`/`NEEDS_INFO`).
- **Static recon:** `target/release/solguard.exe scan <path> --profile audit
  --format json` + `scan_low_level_traps()`; Slither/Aderyn больше не нужны.
- **AI fork-PoC:** Gemini / DeepSeek / Ollama заполняют только
  `__CENTURION_AI_TODO__`; fork, `vm.label`, capital, flash-loan helpers и
  assertions неизменны. Без ключа остаётся явный маркер, а не пустой `TODO`.
- **Judge calibration:** Immunefi v2.3, Sherlock, Cantina, Guardian, Remedy;
  Code4rena — legacy (closed May 2026) с предупреждением.
- **Полевой прогон:** Uniswap v4-core `bea7f6d`, 46 production-файлов,
  0 находок в `ci`/`default`/`audit` после калибровки; live fork PoolManager
  завершился `inconclusive` без ложного PoC.

### SolGuard

- Версия выровнена: CLI, MCP `serverInfo`, VSIX, `Cargo.toml/Cargo.lock` —
  все `1.0.0`.
- **SOL-139:** обычная функция `initialize` в не-upgradeable контракте больше
  не считается proxy-initializer.
- **SOL-121:** идиома округления вниз `(a / b) * b` больше не считается
  потерей точности.
- **Low-level scanner:** исключены `test/`/`script/`, комментарии,
  ложный L2-триггер по слову `base`, легитимный
  `mstore(0x40, add(...))` и fixed-size `abi.encodePacked`.
- **Centurion stress tests:** требуют deployed code, опциональный fork и
  положительный profit-delta; паттерны без адаптера честно `skipped`.

---

## Проверки

| Набор | Результат |
| --- | --- |
| Rust unit/integration | 234 passed, 0 failed |
| Python pytest | 45 passed |
| `cargo fmt --check` | clean |
| `cargo clippy --all-targets -- -D warnings` | clean |
| Foundry demo `scripts/centurion_demo.py` | `[PASS] test_CenturionAttack()` |
| Uniswap v4-core SolGuard `ci/default/audit` | 0 findings |
| Uniswap v4-core low-level | 15 findings, 0 high |
| Centurion live fork | `inconclusive`, 0 confirmed |

---

## Установка

```powershell
# Windows
solguard-v1.0.0-x86_64-pc-windows-gnu.zip
Expand-Archive .\solguard-v1.0.0-x86_64-pc-windows-gnu.zip -DestinationPath .\solguard
.\solguard\solguard.exe --version
```

```bash
# Linux (static musl)
tar -xzf solguard-v1.0.0-x86_64-unknown-linux-musl.tar.gz
./solguard --version
```

```bash
# macOS
tar -xzf solguard-v1.0.0-x86_64-apple-darwin.tar.gz
tar -xzf solguard-v1.0.0-aarch64-apple-darwin.tar.gz
```

Все архивы и `SHA256SUMS` лежат в GitHub Release. VSIX:

```powershell
code --install-extension solguard-1.0.0.vsix
```

---

## Быстрый старт

```powershell
solguard scan . --profile audit
solguard mcp --root .
solguard init opencode
solguard init antigravity

python -m vuln_forge audit . `
  --target 0x... --rpc-url https://... `
  --ai-provider gemini --contract Vault --function withdraw
```

Offline-демо Centurion:

```powershell
python scripts/centurion_demo.py
```

Ожидаемый результат:

```text
[PASS] test_CenturionAttack()
```

---

## Ограничения

- Live Gemini/DeepSeek требуют `GEMINI_API_KEY`/`DEEPSEEK_API_KEY`; offline
  demo использует детерминированный mock transport.
- Halmos/Medusa не входят в обязательные зависимости; их шаги возвращают
  `skipped`.
- Generic Centurion stress-паттерны требуют протокол-специфичных адаптеров;
  без них live-прогон завершается `inconclusive`, а не ложным PoC.
- Findings и PoC — гипотезы, а не замена ручному аудиту.

---

## Полный отчёт

- `SOLGUARD_REPORT.md` — история разработки и Stage 13.4.
- `CENTURION_REPORT.md` — четыре блока Centurion + полевой прогон.
- `FIELD_AUDIT_2026-12-03_UNISWAP_V4_CORE.md` — детальный разбор v4-core.
- `README.md` — установка, MCP, CLI, GitHub Action.
