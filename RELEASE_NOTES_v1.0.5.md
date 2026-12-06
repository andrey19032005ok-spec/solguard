# SolGuard v1.0.5

**Дата:** 6 декабря 2026
**Тег:** [`v1.0.5`](https://github.com/andrey19032005ok-spec/solguard/releases/tag/v1.0.5)

Релиз Stage 14.4: one-command live on-chain audit через `--address` + `--chain`.

---

## Главное

### Одна команда

```powershell
python -m vuln_forge audit --address 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2 `
  --chain mainnet --rpc-url https://ethereum-rpc.publicnode.com --ai-provider auto
```

Что происходит:

1. Rust `solguard scan-address` вытягивает verified source из Sourcify v2.
2. Etherscan V2 остаётся fallback при `ETHERSCAN_API_KEY`.
3. Source tree материализуется в стабильный workspace:
   `%TEMP%\solguard-onchain-cache\<chainId>\<address>`.
4. Python добавляет `foundry.toml` и минимальный `forge-std` shim.
5. Centurion классифицирует вертикаль и запускает Step 3 fork-проверки
   против живого адреса.

### Rust изменения

- Sourcify v2 API:
  `GET /server/v2/contract/{chainId}/{address}?fields=all`.
- JSON scan-address теперь содержит поле `workspace`.
- Кэш стабилен по `chainId/address`, без случайного nonce.
- `SOLGUARD_ONCHAIN_CACHE` задаёт базовую директорию кэша.

### Проверка

Mainnet WETH `0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2`:

```text
source=Sourcify v2 (full match)
files=1
workspace=...\solguard-onchain-cache\1\0xc02a...
status=inconclusive
stress tests: 3 noise, 8 skipped, no compiler_error
onchain metadata: address/chain/workspace/source
```

`inconclusive` здесь корректен: WETH не дал Critical/High findings, а fork
stress-тесты не подтвердили эксплойт.

---

## Проверки

| Набор | Результат |
| --- | --- |
| Rust unit/integration | 234 passed, 0 failed |
| Python pytest | 53 passed |
| `cargo fmt --check` | clean |
| `cargo clippy --all-targets -- -D warnings` | clean |
| Sourcify v2 live fetch | full match, 1 source file |
| On-chain fork audit | no compiler errors; inconclusive on WETH |

---

## Установка

```powershell
tar -xzf solguard-1.0.5-x86_64-pc-windows-gnu.tar.gz
.\solguard.exe --version   # solguard 1.0.5
```

Linux/macOS archives and `solguard-1.0.5.vsix` are attached to the GitHub
Release with `SHA256SUMS`.

---

## Ограничения

- Verified source с внешними import’ами требует remappings/зависимостей.
- Proxy-контракты и нестандартные конструкторы могут требовать ручной
  workspace-настройки.
- Для fork-проверок нужен рабочий archive RPC; без него Step 3 не может
  обращаться к deployed code.
