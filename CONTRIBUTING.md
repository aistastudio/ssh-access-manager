# Contributing

[English overview](README.md) · [Обзор на русском](README.ru.md) · [Report a security issue](SECURITY.md)

Bug reports and pull requests are welcome in English or Russian. For a bug, include the app version, platform, system OpenSSH version, steps to reproduce, expected result and actual result. Use fictional examples such as `alex@host.example`. Remove hostnames, usernames, IP addresses, key material, logs and other identifying details before sharing.

## Development

Follow the [build instructions](README.md#build-and-run). The desktop app uses your local environment. For UI work, `npm run dev` starts the browser demo with fictional profiles. Use a disposable account and a test machine for live SSH work.

| Path | Responsibility |
| --- | --- |
| [src](src) | React views, terminal tabs and local preferences |
| [src/locales](src/locales) | English and Russian UI strings |
| [crates/ssh-access-core](crates/ssh-access-core) | SSH configuration, key handling and validation |
| [src-tauri/src](src-tauri/src) | Native commands, platform integrations and audit collector |
| [tests](tests) | Frontend logic, collector tests and mock desktop scenarios |

Keep changes focused. When editing UI copy, update both dictionaries with the same keys and placeholders. Check the smallest window (720 × 480), both themes and both languages. Avoid translating user input, SSH output, file paths or machine-readable report data.

## Local checks

Run the following from the repository root on macOS with Node.js 24 and Python 3.11 or newer.

```sh
npm ci
npm run build
npm test
cargo test --workspace --locked
python3 -m unittest discover -s tests
```

The Python collector tests use Unix APIs. Some integration tests require isolated Linux or SSH fixtures and are skipped by default. Check the individual test prerequisites before enabling them.

For browser scenarios, install Playwright Core and its Chromium build locally, then run the test harness against the built frontend. The harness mocks Tauri commands and SSH responses.

```sh
npm install --no-save --package-lock=false playwright-core
npx playwright-core install chromium
node tests/ux.cjs
```

Set `CHROMIUM_PATH` to an existing Chromium executable to use that browser instead. Rebuild the frontend after any UI change. For release archives, see [third-party notices](THIRD_PARTY.md).

## Как предложить изменение

Можно писать по-русски. Укажите версию приложения и OpenSSH, ОС, шаги воспроизведения, ожидаемый и фактический результат. Используйте вымышленные адреса и удалите личные данные. Для конфиденциальных сообщений см. [SECURITY.md](SECURITY.md).

Запустите [сборку](README.ru.md#сборка-и-запуск) и проверки из раздела **Local checks**. Для изменений интерфейса обновите оба словаря, сохраните параметры подстановки и проверьте обе темы при размере окна 720 × 480. В описании изменений укажите, какие проверки вы выполнили и что осталось проверить на других платформах.
