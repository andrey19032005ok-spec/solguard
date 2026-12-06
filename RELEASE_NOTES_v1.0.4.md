# SolGuard v1.0.4

**Дата:** 6 декабря 2026
**Тег:** [`v1.0.4`](https://github.com/andrey19032005ok-spec/solguard/releases/tag/v1.0.4)

Релиз Stage 14.3: реальный Foundry property fuzzing в Шаге 4 вместо
`assertTrue(true)`.

---

## Главное

### Реальные math properties

Добавлен `vuln_forge/core/math_props.py`:

- `convertToShares`/`convertToAssets`:
  - `convertToAssets(convertToShares(x)) <= x`;
  - монотонность `convertToShares(x1) <= convertToShares(x2)` при `x1 <= x2`.
- `mulDiv(a,b,c)`:
  - `result >= floor(a*b/c)`;
  - `result <= floor(a*b/c) + 1` — нет утечки больше одного wei.
- Один harness содержит:
  - `check_*` — Halmos symbolic entry points;
  - `testFuzz_*` — Foundry fuzzing.

### Автоматический fallback

- Если Halmos установлен, Step 4 запускает Halmos.
- Если Halmos отсутствует, автоматически запускается `forge test` с fuzzing
  (256 runs по умолчанию Foundry).
- Если ни один backend не доступен, шаг честно `skipped`.
- Неподдерживаемые сигнатуры/конструкторы пропускаются, а не маскируются
  фиктивной проверкой.

Проверка на Vault с корректными conversion-функциями:

```text
step4 status=passed runner=forge-fuzz
[PASS] testFuzz_monotonic_Vault_convertToShares (runs: 256)
[PASS] testFuzz_roundtrip_Vault_convertToShares (runs: 256)
```

---

## Проверки

| Набор | Результат |
| --- | --- |
| Rust unit/integration | 234 passed, 0 failed |
| Python pytest | 52 passed |
| `cargo fmt --check` | clean |
| `cargo clippy --all-targets -- -D warnings` | clean |
| Step 4 Forge fuzz | 2 tests × 256 runs passed |
| Exploit corpus | 6/6 confirmed, 0 safe FPs |

---

## Установка

```powershell
tar -xzf solguard-1.0.4-x86_64-pc-windows-gnu.tar.gz
.\solguard.exe --version   # solguard 1.0.4
```

Linux/macOS archives and `solguard-1.0.4.vsix` are attached to the GitHub
Release with `SHA256SUMS`.
