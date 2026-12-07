# SolGuard v1.0.6

**Дата:** 7 декабря 2026
**Тег:** [`v1.0.6`](https://github.com/andrey19032005ok-spec/solguard/releases/tag/v1.0.6)

Финальный релиз Stage 14.1–14.4 + мобильный доступ к Centurion.

---

## Phone access

```powershell
python scripts/phone_access.py
```

Печатает LAN URL с токеном и QR-код. Для доступа вне Wi-Fi:

```powershell
python scripts/phone_access.py --download-tunnel
```

Cloudflare Quick Tunnel запускается с `--protocol http2`; ссылка имеет вид
`https://...trycloudflare.com/?token=...`.

UI:

- PWA manifest + иконка, Add to Home Screen;
- адаптивная вёрстка и touch-размеры;
- поля verified address / chain / RPC;
- запуск полного аудита с телефона, включая on-chain fetch.

Токен обязателен для `/audit`, `/ai/models`, `/last`; `/health` и UI-shell
публичны. Подробности: `PHONE_ACCESS.md`.

## Stage 14.1–14.4

- **14.1** — auto-adapters из SolGuard findings, `CenturionAttack.t.sol`,
  deterministic bodies + local AI repair.
- **14.2** — 6 vuln/safe пар, 100% static recall, 0% FPR, 100% exploit
  confirmation, 0% safe confirmation.
- **14.3** — реальные math properties и Foundry fuzz fallback при отсутствии
  Halmos; 2 fuzz-теста × 256 runs.
- **14.4** — one-command on-chain audit: Sourcify v2, stable workspace,
  Foundry preparation, live address fork checks.

Подробный отчёт: `STAGE14_REPORT.md`.

## Проверки

| Набор | Результат |
| --- | --- |
| Rust unit/integration | 234 passed, 0 failed |
| Python pytest | 53 passed |
| `cargo fmt --check` | clean |
| `cargo clippy --all-targets -- -D warnings` | clean |
| Phone LAN/API | health 200, token 401 without token, 200 with token |
| Cloudflare Quick Tunnel | public `/health` 200, `/ai/models` 200 |
| Exploit corpus | 6/6 confirmed, 0 safe FPs |
| On-chain WETH | Sourcify v2 full match, inconclusive, 0 compiler errors |

## Установка

```powershell
tar -xzf solguard-1.0.6-x86_64-pc-windows-gnu.tar.gz
.\solguard.exe --version   # solguard 1.0.6
```

Linux/macOS archives and `solguard-1.0.6.vsix` are attached to the GitHub
Release with `SHA256SUMS`.

## Ограничения

- Quick Tunnel ephemeral; токен всё равно обязателен.
- Verified source с внешними import’ами требует remappings/зависимостей.
- Proxy/non-standard constructor may need manual workspace setup.
- WETH on-chain smoke не является доказательством отсутствия уязвимостей.
