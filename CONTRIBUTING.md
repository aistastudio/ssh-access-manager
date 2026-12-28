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

## SSH and vault integration checks

On Linux, run `python3 -I -B tests/test_authorized_keys.py` as a regular user to exercise first-key creation, concurrent edits and interrupted writes. The tests use temporary directories and synthetic keys. The filesystem must support unnamed temporary files and hard links.

On macOS with Docker running, use `bash scripts/test-install-loopback.sh` to install a temporary key, verify sign-in and immediately import the same host. The fixture uses disposable Debian 12 and 13 SSH servers on loopback. It substitutes a refusal for the native dialog response, checks the application history and sshd connection log, and verifies that cancellation leaves the files, accounts and running daemon unchanged. It also checks that a concurrent edit survives rechecking and a forced command receives no preview input. The extra Debian 13 case extends the time OpenSSH retains penalties for repeated connections without authentication. Keep the server protections enabled when investigating a failure.

The same suite checks backup sign-in with disposable profiles. It matches each successful attempt and refusal to the exact key fingerprint in the sshd log. No sign-in check may open a channel. Listing profiles, replaying a request or losing access to the local history must open zero connections. The suite compares server state and the local profiles, config, host pin and receipt vault before and after the checks.

On macOS the suite also starts an isolated system OpenSSH agent and uses a passphrase-protected copy of a fixture key. An unavailable agent, a missing identity and an incorrect choice of signing method must all prevent an SSH connection. A successful agent check must use the selected identity even when a different working key is loaded first. The suite requires a separate history entry and verifies that the protected key and its public sibling remain unchanged.

The fixture captures the Rust data passed to the native confirmation dialog and declines the recheck. It compares the backup alias, account, method, fingerprint and time with the successful direct and agent checks. The disposable agent is stopped before confirmation. A rejected sign-in must produce an unverified status. The sshd log must show no new connections while opening or declining the dialog.

The same loopback test seeds two synthetic receipts in the isolated test vault. After reopening the vault, it compares current file contents with both receipts, simulates a separate edit, and checks that a failed read leaves the vault unchanged. No receipt is created by the application's read commands.

Only the fixture provisions the root-owned marker directory and sample records. It tests an unconfigured source, a missing record, a matching pending operation, inconsistent timestamps and a different operation. The test compares snapshots before and after each read and checks the sshd log for exactly five connections and five successful authentications.

The independent sign-in test compares each attempt with the disposable server's sshd log. It checks the accepted and rejected public key fingerprints, verifies that each action starts one connection, and confirms that no shell or forced command runs. Only the test harness reads the server log.

On macOS, the same test starts a disposable `ssh-agent` on a private temporary socket. It gives the app an encrypted copy of a fixture identity and loads the original into that agent alongside an unrelated key. It checks that an unavailable agent or a missing key stops the check before a connection, and that agent authentication uses exactly the selected identity. The three fixture runs use Ed25519, RSA and ECDSA respectively. The test clears the inherited agent socket and never uses your personal agent.

The [interruption tests](docs/access-change-plans.md#st-31q-восстановление-после-обрыва-ssh) run in the same disposable containers. Use Node.js 24 and run `npm ci` before `bash scripts/test-install-loopback.sh`. For a single Debian 12 run, pass `bookworm`.

The harness disconnects SSH before authorization and after file replacement. Separate attempts kill the fixture controller on either side of marker publication. A new controller checks the journal and file versions. If the marker was already published, the controller can record completion without replacing it. Each observation starts a fresh Rust process that reopens the encrypted receipt store. Node reads the redacted observations over a pipe and runs the same assessment function as the UI. The wrapper checks these results in order on each server.

```text
PASS before incomplete
PASS pending incomplete
PASS after consistent
PASS edited conflict
PASS conflict incomplete
PASS lost incomplete
PASS version incomplete
PASS published consistent
PASS confirmed consistent
PASS copied consistent
PASS substituted conflict
PASS modified conflict
PASS unlogged consistent
```

In `conflict`, the controller detects an in-place edit and leaves the marker pending. In `version`, it rejects a replacement even though the bytes match. The app can only report incomplete evidence in both cases. In `edited`, the marker already records a commit, so the app can identify a conflict.

The [post-publication tests](docs/access-change-plans.md#st-31s-сбой-после-публикации-маркера) distinguish the app's observations from the controller's decision. A byte-identical marker replacement (`copied`) or a missing journal (`unlogged`) still looks consistent over SSH. In both cases the controller must refuse to record completion. A marker bound to a different plan (`substituted`) or an external key file edit (`modified`) also triggers a conflict in the app.

Only the Docker fixture contains the test writer. Run the wrapper from the repository root. The fixture controller expects an isolated Debian system with a disposable account, synthetic SSH keys and its own SSH daemon. The restart test uses a temporary test protector and never requests a personal Keychain item.

Run `bash scripts/test-preview-sheet.sh` from a logged-in macOS desktop to test native confirmation and password prompts. Temporary AppKit windows exercise Return, Escape, both buttons, invalidation and simulated app deactivation. The installer prompt uses a synthetic password. These tests run without starting Tauri or connecting over SSH.

Run `bash scripts/test-access-transaction.sh` for the [single-file transaction lab](docs/access-change-plans.md). It exercises concurrent SSH clients, interrupted replacement and rollback, and independent login checks on Debian 12 and 13. Docker needs network access to build the images. The tests run with networking disabled except for container loopback. The lab has its own disposable keys and no desktop write command.

Use `bash scripts/test-access-recovery.sh` to test encrypted receipt recovery across independent Rust processes. This runs the Debian SSH lab with a synthetic local protector key and checks that recovery cannot resubmit an operation. The desktop preview does not create receipts or start recovery on launch.

Run `bash scripts/test-access-trust.sh` to check refusal before reservation when a second writer may exist. The offline Debian lab also tests a separate registrar against an external version record, interrupted publication and stale disk images. The ledger simulation cannot apply an SSH plan. See [the trust model](docs/access-change-plans.md) for its limits.

Run `bash scripts/test-access-managed.sh` for two competing test clients, a dedicated root-owned path, an independent recovery login and explicit rollback. The fixture uses the Rust application lock with disposable credentials. You can pass `bookworm` or `trixie` to run a single suite.

Run `bash scripts/test-access-typed.sh` to interrupt a managed addition after replacement. A second Rust process unlocks a disposable vault and checks the pending operation without resubmitting it. The test compares application SSH attempts with connection history and rejects stale consent, changed targets and replayed replies.

Run `bash scripts/test-access-coordinated.sh` on macOS with Python 3.9+, OpenSSL, Rust and Docker. Two disposable Rust clients race for one managed addition through an isolated coordinator. The fixture uses temporary certificates and an ephemeral loopback port. It disconnects clients and stops its own coordinator process to check recovery. Pass `bookworm` or `trixie` to select one Debian suite. The Python unit tests also need OpenSSL and permission to bind a loopback socket.

Run `bash scripts/test-access-backups.sh` for the [backup recovery and retention lab](docs/access-change-plans.md). It restores the original file twice, checks independent SSH access, and exercises cleanup of disposable copies in isolated Debian 12 and 13 containers. A simulated clock advances the 30-day retention period. The script also tests investigation holds, file substitution, lost replies and locking the app mid-batch. Use `bookworm` or `trixie` to select one suite.

Run `bash scripts/test-access-reconcile.sh` to check interrupted cleanup after a controller restart. Two clients read their own reports over loopback mTLS. The lab tests lost replies, holds, replaced files, stale database snapshots and rejected retries. It uses the same prerequisites and suite names as the coordinator lab.

Run `bash scripts/test-access-power.sh` on a Docker host with Linux ARM64 support to interrupt an offline QEMU guest after file publication. The runner kills only its own QEMU child and boots the same temporary ext4 disk to verify recovery. Building the images requires network access. Neither lab mounts host SSH files or changes an existing virtual machine.

The hosted [Checks workflow](.github/workflows/checks.yml) runs the production vault with synthetic data, a temporary macOS keychain or Windows DPAPI, and a second process. It checks stale writes, refusal when the key is unavailable, recovery, transcript isolation, encrypted access receipts and cleanup. The macOS step changes the runner's default keychain temporarily. Never run this script against a personal profile.

For manual acceptance, use disposable OS accounts and synthetic reports and recordings. On macOS, allow and deny access in the system prompt on separate attempts. On Windows, try opening the same protected data at the same path under a second user. Check that a refusal leaves the original files unchanged, that the first account can still open them after restarting the app, and that connection history contains no secrets.

## Как предложить изменение

Можно писать по-русски. Укажите версию приложения и OpenSSH, ОС, шаги воспроизведения, ожидаемый и фактический результат. Используйте вымышленные адреса и удалите личные данные. Для конфиденциальных сообщений см. [SECURITY.md](SECURITY.md).

Запустите [сборку](README.ru.md#сборка-и-запуск) и проверки из раздела **Local checks**. Для изменений интерфейса обновите оба словаря, сохраните параметры подстановки и проверьте обе темы при размере окна 720 × 480. В описании изменений укажите, какие проверки вы выполнили и что осталось проверить на других платформах.
