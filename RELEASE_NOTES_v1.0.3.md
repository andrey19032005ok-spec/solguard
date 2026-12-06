# SolGuard v1.0.3

**Дата:** 6 декабря 2026
**Тег:** [`v1.0.3`](https://github.com/andrey19032005ok-spec/solguard/releases/tag/v1.0.3)

Релиз Stage 14.2: реальный корпус эксплойтов и замер Recall / Precision.

---

## Главное

### Корпус `benchmarks/exploits/`

Шесть пар `vuln.sol` / `safe.sol`:

| Case | Motive | Rule |
| --- | --- | --- |
| `01_hook_sender_check` | Uniswap v4-style hook without PoolManager auth | `SOL-133` |
| `02_transfer_from` | arbitrary `transferFrom` drain | `SOL-129` |
| `03_reentrancy` | classic state-after-call reentrancy | `SOL-107` |
| `04_erc4626_donation` | first-depositor donation/share inflation | `SOL-132` |
| `05_rounding` | withdrawal rounding/truncation | `SOL-132` (detector overlap) |
| `06_initializer` | unprotected initializer | `SOL-126` |

### Метрики

`scripts/benchmark_centurion.py` гоняет полный audit на каждом case (vuln и safe)
и считает:

- Static Recall;
- Static False Positive Rate;
- Exploit Confirmation Rate (confirmed adapter + `CenturionAttack.t.sol`);
- Safe false-confirmation.

Последний прогон `--ai-provider auto`:

```text
cases:                        6
static recall:                100.0%
static false positive rate:   0.0%
exploit confirmation rate:    100.0%
safe exploit confirmation:    0.0%
AI-filled PoCs:               0 (deterministic adapters passed first)
```

Per-case JSON: `benchmarks/exploits/results.json`.

### Улучшения адаптеров

- Deterministic body теперь имеет приоритет над локальной моделью: модель не
  может заменить работающий шаблон худшим ответом.
- `SOL-107`: сгенерированный `ReentrancyProbe` с повторным `withdraw` и
  pre-funded target; safe-версия не подтверждается.
- `SOL-129`: правильные `from=VICTIM`, `to=ATTACKER`, mock ERC20 и approve.
- `SOL-132`/`SOL-141`: deterministic donation/rounding сценарии для
  share-price и withdrawal rounding; AI остаётся fallback для нестандартных
  сигнатур.
- `ai_filled` фиксируется отдельно, поэтому benchmark не выдаёт deterministic
  PoC за AI-generated.

---

## Проверки

| Набор | Результат |
| --- | --- |
| Rust unit/integration | 234 passed, 0 failed |
| Python pytest | 50 passed |
| `cargo fmt --check` | clean |
| `cargo clippy --all-targets -- -D warnings` | clean |
| Exploit corpus | 6/6 static recall, 6/6 confirmed, 0 safe FPs |
| Safe corpus | 0 confirmed exploits |

---

## Ограничения

- Корпус намеренно компактный и синтетический; 100% на нём не означает 100% на
  произвольном реальном протоколе.
- `ai_filled=0` в последнем прогоне: rule-specific deterministic adapters
  покрыли все шесть кейсов. Ollama-путь проверяется отдельно в
  `scripts/centurion_demo.py` и в adapter-кейсах без deterministic body.
- Сложные constructor/state-зависимости всё ещё требуют протокол-специфичного
  контекста.

---

## Установка

```powershell
tar -xzf solguard-1.0.3-x86_64-pc-windows-gnu.tar.gz
.\solguard.exe --version   # solguard 1.0.3
```

Linux/macOS archives and `solguard-1.0.3.vsix` are attached to the GitHub
Release with `SHA256SUMS`.
