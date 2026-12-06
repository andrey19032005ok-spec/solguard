# SolGuard v1.0.1

**Дата:** 6 декабря 2026
**Тег:** [`v1.0.1`](https://github.com/andrey19032005ok-spec/solguard/releases/tag/v1.0.1)

Патч-релиз с локальным Ollama, вторым Centurion fixture и AI compile-repair.

---

## Главное

### Локальный Ollama без API-ключа

- Rust SolGuard при отсутствии `DEEPSEEK_API_KEY`/`GEMINI_API_KEY` сам находит
  запущенный Ollama (`127.0.0.1:11434`), читает `/api/tags` и выбирает
  установленную модель: `centurion-deep` → `centurion-fast` →
  `qwen2.5-coder` → `llama3.1`.
- Python Centurion: `vuln_forge/core/ollama.py`, `AIConfig.from_env("auto")`,
  `python -m vuln_forge ai-check`, workbench `GET /ai/models` и кнопка
  **Check local models**.
- Переменные:
  - `SOLGUARD_AI_PROVIDER=ollama` — форсировать local;
  - `SOLGUARD_OLLAMA_MODEL` — выбрать модель;
  - `SOLGUARD_OLLAMA_BASE_URL` / `OLLAMA_HOST` — другой host;
  - `SOLGUARD_DISABLE_OLLAMA=1` — отключить auto-detect.

Проверено на реальном локальном `centurion-deep:latest`:

```text
CorkHook:      [PASS] attempt 1/5, profit 1 ETH
RoundingVault: [PASS] attempt 1/5, profit 1 ETH

python -m vuln_forge ai-check --prompt "Return exactly CENTURION_OK"
provider=ollama model=centurion-deep:latest reply=CENTURION_OK

solguard scan <fixture> --ai-verify   # auto provider
SOL-134 -> ai_status=filtered with structured reason
```

### Centurion: второй fixture

- `RoundingVault` теперь реально уязвим к donation/share-price инфляции:
  `withdraw` считает выплату от `address(this).balance`.
- `scripts/centurion_demo.py` гоняет `cork`, `rounding` или `both`.
- `--ai-provider auto` использует локальный Ollama; `mock` остаётся
  детерминированным для CI.
- Compact local-fixture prompt и `repair()` по compiler/runtime error.
- `DeFiHackLabsPoCBuilder.repair_with_ai()` сохраняет immutable shell.

### Workbench

- `GET /ai/models` возвращает список локальных моделей и resolved provider/model.
- UI автоматически проверяет Ollama при загрузке и подставляет модель.
- Новый вариант **Auto (local Ollama first)** в AI PoC filler.

---

## Проверки

| Набор | Результат |
| --- | --- |
| Rust unit/integration | 234 passed, 0 failed |
| Python pytest | 47 passed |
| `cargo fmt --check` | clean |
| `cargo clippy --all-targets -- -D warnings` | clean |
| Centurion mock demo | CorkHook PASS, RoundingVault PASS |
| Centurion Ollama demo | CorkHook PASS, RoundingVault PASS |
| Rust Ollama `--ai-verify` | structured filtered verdict |

---

## Установка

```powershell
# Windows
tar -xzf solguard-1.0.1-x86_64-pc-windows-gnu.tar.gz
.\solguard.exe --version   # solguard 1.0.1
```

```bash
# Linux (static musl)
tar -xzf solguard-1.0.1-x86_64-unknown-linux-musl.tar.gz
./solguard --version
```

```bash
# macOS
tar -xzf solguard-1.0.1-x86_64-apple-darwin.tar.gz
tar -xzf solguard-1.0.1-aarch64-apple-darwin.tar.gz
```

VSIX:

```powershell
code --install-extension solguard-1.0.1.vsix
```

---

## Ограничения

- 3B-модели (`centurion-fast`, `qwen2.5-coder:3b`) менее стабильны на длинном
  fork-шаблоне; рекомендуется `centurion-deep` или 7B coder.
- Gemini/DeepSeek по-прежнему требуют API-ключей.
- Halmos/Medusa остаются опциональными и корректно дают `skipped`.
- Generic Centurion stress-паттерны требуют протокол-специфичных адаптеров.

---

## Отчёты

- `SOLGUARD_REPORT.md` — Stage 13.5 и локальный Ollama.
- `CENTURION_REPORT.md` — второй fixture, AI repair, реальный local run.
- `FIELD_AUDIT_2026-12-03_UNISWAP_V4_CORE.md` — полевой прогон v4-core.
- `README.md` — AI providers, `ai-check`, workbench.
