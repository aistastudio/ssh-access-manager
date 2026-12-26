<p align="center">
  <img src="docs/images/mark.svg" width="64" alt="">
</p>
<h1 align="center">SSH Access Manager</h1>
<p align="center">
  <strong>See which key gets you in, open a shell, and check who else has access.</strong>
</p>
<p align="center">
  <strong>English</strong> · <a href="README.ru.md">Русский</a><br>
  <a href="#build-and-run">Build</a> · <a href="#first-connection">First connection</a> · <a href="#read-an-audit">Read an audit</a> · <a href="CONTRIBUTING.md">Contribute</a> · <a href="LICENSE">MIT</a>
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/servers-en-dark.png">
  <img src="docs/images/servers-en-light.png" alt="Five example SSH profiles and the Atlas server card showing the verified host key, device key and last confirmed sign-in" width="100%">
</picture>

SSH Access Manager is a desktop app for people who manage their own servers. It reads your OpenSSH configuration, matches local key pairs and checks access using the system SSH client. Profiles, history and reports stay on your computer. There is no account to create or management service to install.

| What you want to do | Where to start |
| --- | --- |
| Find the right key for a host | **My keys** pairs a private file with its adjacent `.pub` file and flags mismatches. **Servers** imports aliases and `IdentityFile` entries. |
| Connect from your desktop | Open a built-in SSH tab or use an external terminal such as iTerm2 or Windows Terminal. Customize fonts, colors and scrollback. |
| Find where a key is authorized | Search saved reports in **Access** by SHA256 fingerprint. Compare snapshots and export a report as Markdown or JSON. |
| Review a past session | **Connection log** shows attempts and outcomes. Opt in to recording a built-in tab to revisit its visible text after it closes. |

## Build and run

**0.1.0 · Early development** &nbsp; / &nbsp; Tauri 2 · Rust · React · TypeScript · xterm.js

| Desktop | Support | Build requirements |
| --- | --- | --- |
| macOS · Apple Silicon | Primary platform. Includes iTerm2 tabs and optional Touch ID. | Xcode Command Line Tools and system OpenSSH |
| Windows · x64 | Experimental. Some interactive key operations are macOS-only. | MSVC C++ build tools, Windows SDK, WebView2 and OpenSSH Client |

Use **Node.js 24**, **Rust 1.92+** and the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) for your platform. From the repository root, install the Tauri CLI once and start the desktop app.

```sh
cargo install tauri-cli --version "^2" --locked
npm ci
cargo tauri dev
```

For a local release build, run `cargo tauri build --no-bundle -- --locked`. The executable is in `target/release/`. To explore the interface with sample data, run `npm run dev` and open [localhost:1420](http://localhost:1420). The browser preview cannot access SSH or your key files.

## First connection

The app starts in Russian. Open the **⚙ Настройки** menu and choose **English** at the top right. This preference survives restarts.

1. Choose **Connect to a server** or **Servers → Add server**, then **Import from ~/.ssh/config**. Pick a `Host` alias.
2. Check the user, address, port and proposed key. For `work.pem`, the matching public file is `work.pem.pub`.
3. Select **Check host key**. For a new host, compare the SHA256 fingerprint with a value from your provider or administrator. Stop if the fingerprint has changed unexpectedly.
4. Choose **Check sign-in and show plan**. Review the proposed changes before saving. From the server card, choose **Open in app** or **Open in terminal**.

On Windows, the app checks host keys without opening a terminal. You can paste a single line of `ssh-keygen -lf` output from your administrator. If your key needs a passphrase or you use a password, review and save the profile after checking the host key, then sign in through an external terminal.

## Read an audit

On a verified key-based profile, choose **Run security audit → Connect and audit**. The standard check reads the Linux account over a separate SSH connection. It needs non-interactive key authentication and `/usr/bin/python3` on the server. Elevated checks are optional.

The report separates **password sign-in** from **access with the profile key only**. Finding your key in `authorized_keys` confirms its presence. To assess exclusivity, the app also needs effective SSH rules and evidence about other key sources. **Not checked** means evidence is missing. Expand the row to see what to check next.

<details>
<summary><strong>Example report</strong> · A matching key, a permissions warning and an unresolved SSH policy</summary>

![Audit results for an example account grouped by outcome, with separate password and key-only checks](docs/images/audit-en-light.png)

</details>

## Local data

- In a built-in macOS tab, select **Remember for this profile** to reuse an SSH password or key passphrase. The app encrypts it locally with a Keychain-protected key. Forget it from the server card. Verification codes stay manual.
- The connection log includes addresses, usernames and timestamps. Recording terminal text is **off by default**. Visible commands and output may contain secrets.
- The app lock protects access through the interface. External terminal windows and files remain under operating system controls.
- Review exported files before sharing. Even a masked report can describe your infrastructure. See [SECURITY.md](SECURITY.md) for private reporting guidance.

## Documentation

[Contributing and tests](CONTRIBUTING.md) · [Third-party notices](THIRD_PARTY.md) · [MIT license](LICENSE)

Detailed guides in Russian &nbsp; [Importing keys](IMPORT.md) · [Terminals and app lock](TERMINALS.md) · [Audit coverage and limits](AUDIT.md)
