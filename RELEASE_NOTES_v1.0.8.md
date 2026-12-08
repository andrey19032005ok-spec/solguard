# SolGuard v1.0.8

**Дата:** 8 декабря 2026
**Тема:** Stage 15.2 — Foundry Test-Harvester + precision-фиксы по реальному протоколу.

---

## Что нового

### Foundry Test-Harvester

Centurion теперь переиспользует существующую тестовую инфраструктуру аудируемого
репозитория:

- сканирует `test/**/*.t.sol` и `script/**/*.s.sol`;
- находит `BaseTest`/`Test`/`Script`-контракты с `setUp()`;
- извлекает задеплоенные переменные (`vault`, `pool`, `token`, `alice`, ...);
- сопоставляет целевому контракту из finding;
- генерирует `CenturionAttack`, который наследует фикстуру, вызывает
  `super.setUp()` (если base virtual) и атакует уже задеплоенный экземпляр;
- при отсутствии фикстуры откатывается на standalone-адаптер Stage 14.1.

На реальном lending-протоколе harvester нашёл **130 фикстур** и однозначно
сопоставил **8/8** production-контрактов, предпочтя полный PoC-base для
`LendingCore`, пулов, evaluator, liquidation engine и fee registry.

### Orchestrator Step 1

Step 1 сохраняет:

- `attack_surface` из `solguard surface --format json`;
- `test_fixtures` — количество найденных фикстур;
- `fixture_error`, если разбор тестовой инфраструктуры не удался.

### Precision-фиксы

- `find_project_root` больше не принимает `src/lib/` за Foundry `lib/`;
  это восстанавливает `remappings.txt`, `foundry.toml` и импорты OpenZeppelin.
- Library-вызовы (`ECDSA.recover`, `Math.min`, `SafeCast.toUint128`,
  `CircularBuffer.last`) не считаются external interactions.
- SOL-107 пропускает вызовы protocol-owned state-контрактов, которые нельзя
  заменить неавторизованным сеттером; параметры и attacker-settable state
  по-прежнему репортятся.
- SOL-128 не ругается на адаптер, который возвращает `updatedAt` потребителю.
- SOL-129 понимает ERC-3156 repayment от callback-receiver.
- `surface.unprotected_writer` требует прямой exposed-записи и игнорирует
  initializer-guarded writers.

### Полевой прогон

Реальный lending-протокол: **48 контрактов, 102 файла**.

```text
SOL-107: 12 -> 0
SOL-128:  1 -> 0
SOL-129:  1 -> 0
surface anomalies: 8 -> 4 (review hints, не findings)
```

Это precision-результат, а не доказательство отсутствия уязвимостей: сложная
бизнес-логика остаётся задачей Stage 16.

---

## Проверки

| Проверка | Результат |
| --- | --- |
| Rust unit/integration | **250 passed** |
| Python pytest | **65 passed** |
| `cargo fmt --check` | clean |
| `cargo clippy --all-targets -- -D warnings` | clean |
| Exploit corpus | **6/6 static**, **6/6 confirmed**, **0 safe FP** |
| Test-Harvester fixtures | discovery, PoC preference, virtual/non-virtual setUp, fallback |
| Real protocol | 48 contracts, 102 files, 0 static findings after precision fixes |

---

## Ограничения

- Test-Harvester использует regex/brace-парсер, а не полноценный Solidity
  parser; сложные сгенерированные фикстуры могут требовать AI-fallback.
- Адаптеры с массивами/структурами в сигнатуре по-прежнему возвращают
  `supported=False`; это честный отказ, а не ложный PASS.
- 0 findings на полевом протоколе не означает отсутствие багов: 28 детекторов
  покрывают паттерны, а не бизнес-логику.
- `surface` anomalies — эвристические review hints.

---

## Установка

Linux:

```bash
curl -L -o solguard.tgz \
  https://github.com/andrey19032005ok-spec/solguard/releases/download/v1.0.8/solguard-1.0.8-x86_64-unknown-linux-musl.tar.gz
tar -xzf solguard.tgz
chmod +x solguard
./solguard --version   # solguard 1.0.8
```
