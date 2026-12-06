# SolGuard v1.0.2

**Дата:** 6 декабря 2026
**Тег:** [`v1.0.2`](https://github.com/andrey19032005ok-spec/solguard/releases/tag/v1.0.2)

Релиз Stage 14.1: SolGuard findings автоматически превращаются в исполняемые
Foundry-адаптеры Centurion.

---

## Главное

### Авто-генератор протокол-адаптеров

`python -m vuln_forge audit <path> --ai-provider auto` теперь:

1. Берёт Critical/High findings из SolGuard JSON.
2. Для правил `SOL-133`, `SOL-132`, `SOL-129`, `SOL-107`, `SOL-126`, `SOL-141`
   вызывает `solguard_inspect_function`.
3. Генерирует Foundry-тест под реальный контракт/сигнатуру/параметры:
   - импорт настоящего контракта;
   - развёртывание в `setUp` или live target через fork RPC;
   - rule-specific impact assertion;
   - один AI-маркер для тела атаки.
4. Заполняет тело локальным `centurion-deep` и делает compile-repair через
   `repair_with_ai()` до 3 попыток.
5. При `forge test` PASS пишет:
   - `centurion_output/CenturionAttack.t.sol`;
   - `centurion_output/EXPORTED_REPORT.md`.

`runnable=False` больше не ставится адаптерам, где SolGuard знает контракт и
функцию. Нерабочими остаются только low-level static/invariant гипотезы без
исполняемого контракта.

### Проверено end-to-end

```text
python -m vuln_forge audit <tmp-project> --ai-provider auto --iterations 1
status=confirmed
adapter-SOL-126-VulnerableVault-initialize confirmed (attempt 1)
ai={"provider":"ollama","model":"centurion-deep:latest","filled":true}
CenturionAttack.t.sol + EXPORTED_REPORT.md
```

Адаптеры для `SOL-107`, `SOL-129`, `SOL-132`, `SOL-141` также генерируются и
запускаются; если локальной модели не хватает контекста для сложного сценария,
гипотеза получает `refuted`, а не ложный PASS.

### Ограничения

- Конструкторы с массивами/структурами и view-only callbacks без наблюдаемого
  impact пока помечаются `supported=False` с причиной.
- Протоколы с constructor-зависимостями (токены, оракулы) могут требовать
  ручного adapter-контекста.
- `SOL-132`/`SOL-141` требуют AI body; без модели они корректно `skipped`.
- 3B-модели менее стабильны; рекомендуется `centurion-deep`/7B.

---

## Проверки

| Набор | Результат |
| --- | --- |
| Rust unit/integration | 234 passed, 0 failed |
| Python pytest | 50 passed |
| `cargo fmt --check` | clean |
| `cargo clippy --all-targets -- -D warnings` | clean |
| Centurion mock demo | CorkHook PASS, RoundingVault PASS |
| Centurion Ollama demo | CorkHook PASS, RoundingVault PASS |
| Stage 14.1 E2E | SOL-126 adapter confirmed, local Ollama |

---

## Установка

```powershell
tar -xzf solguard-1.0.2-x86_64-pc-windows-gnu.tar.gz
.\solguard.exe --version   # solguard 1.0.2
```

Linux/macOS archives and `solguard-1.0.2.vsix` are attached to the GitHub
Release with `SHA256SUMS`.
