# Third-party notices

SSH Access Manager uses third-party open-source packages for its Rust/Tauri backend, React frontend and terminal rendering. License declarations and upstream notices come from the versions pinned in `Cargo.lock` and `package-lock.json`.

## Release notice file

Run this from the repository root before assembling a release archive:

```sh
python3 scripts/generate-third-party-notices.py --strict
```

The generator requires Python 3.11 or later, Cargo, the installed npm packages matching `package-lock.json`, the archived notices in `scripts/licenses/`, and the corresponding crates.io sources in the Cargo cache (under `CARGO_HOME`, or `~/.cargo` by default). Cargo resolves the dependency trees using `--offline --locked`. For a given lockfile, package cache and target selection, the generated text is deterministic and contains no machine-specific cache paths.

The generated file is `target/third-party/THIRD_PARTY_NOTICES.txt`. Include it as `THIRD_PARTY_NOTICES.txt` beside the application in the release archive. The default output is under the git-ignored `target/` directory. Regenerate it when the dependency lockfiles or release targets change.

The default inventory includes:

- Production npm packages and their installed transitive dependencies.
- Vite and Tailwind CSS, whose runtime polyfill and generated CSS are present in the frontend build.
- The union of the Rust dependency graphs for `aarch64-apple-darwin` and `x86_64-pc-windows-msvc`, with normal and build edges and the Tauri `custom-protocol` feature. Build dependencies and procedural macros are included conservatively, and their resolution can depend on the generation host.
- Standalone license, copyright and notice files found in those packages, including nested files such as ring's third-party licenses and the Unicode notices in Rust crates.
- The archived Apache-2.0 text for the russh workspace packages and delegate when their crate archives omit the standalone license. The generator includes the copyright headers from russh and russh-cryptovec.

Use the repeatable `--target` option to select the actual release targets if they differ from the defaults. For example:

```sh
python3 scripts/generate-third-party-notices.py --target x86_64-pc-windows-msvc
```

The script also accepts `--output FILE` and `--strict`. Strict mode writes the report and returns a nonzero exit status if any selected package lacks both a standalone notice file and an archived upstream supplement.

## Bundled fonts

The application ships variable webfont assets under the SIL Open Font License 1.1:

- Fira Code — `@fontsource-variable/fira-code`; full notice in [`public/licenses/Fira-Code.txt`](public/licenses/Fira-Code.txt).
- JetBrains Mono — `@fontsource-variable/jetbrains-mono`; full notice in [`public/licenses/JetBrains-Mono.txt`](public/licenses/JetBrains-Mono.txt).

These notice files are copied to `dist/licenses/` by Vite. The generator verifies their contents against the installed font packages and includes both in the release notice file.

## Archived upstream notices

The current default inventory is 12 npm packages and 270 Rust crates. Fourteen crates lack standalone license files in their source archives. Their notices are supplemented with the texts stored in [`scripts/licenses/`](scripts/licenses/):

- `alloc-stdlib` 0.3.0 — BSD-3-Clause license from its exact upstream Git revision (`0a81fd6928ea3b33c8cd484aa4575d50ffb98012`).
- `block2`, `dispatch2`, `objc2`, `objc2-app-kit`, `objc2-core-foundation`, `objc2-encode`, `objc2-exception-helper`, `objc2-quartz-core` and `objc2-web-kit` — upstream `LICENSE.md` files obtained at the Git revisions recorded in the source archives. These files identify the declared licenses and discuss the bindings derived from Apple SDKs; they link to the standard license texts. The supplement includes the applicable MIT, Apache-2.0 and Zlib standard texts from the SPDX license-list repository, version `v3.26.0`. The upstream notices do not provide a package-specific copyright line, so the standard text placeholders are preserved.
- `selectors` 0.41.0 — MPL-2.0 notice from the cached `lib.rs` source header and full standard MPL-2.0 text from the cached `cssparser` 0.38.0 license.
- `webview2-com` 0.39.1, `webview2-com-macros` 0.8.1 and `webview2-com-sys` 0.39.1 — MIT license files from the exact upstream Git revisions.

Each package's archived notice directory is keyed by the upstream repository and source revision from its Cargo metadata. The generated report lists the original upstream locations and the local supplemental paths.

## Microsoft WebView2 loader

The cached `webview2-com-sys` 0.39.1 package contains both dynamic and static Microsoft WebView2 loader libraries. The x64 DLL file and product version identify Microsoft WebView2 SDK release **1.0.3800.47**. The official NuGet package's license page supplies the SDK notice ([Microsoft.Web.WebView2 1.0.3800.47](https://www.nuget.org/packages/Microsoft.Web.WebView2/1.0.3800.47/License)). The archived license is stored at `scripts/licenses/microsoft-web-webview2/1.0.3800.47/LICENSE.txt` and included in the generated report along with the cached x64 loader file hashes. The static loader comes from the same crate archive; its bytes have not been compared against the official NuGet package.

## Coverage limits

Strict generation currently resolves notices for all selected packages. The inventory includes package-provided and archived supplemental files. Source-file headers, native binaries and OS-provided libraries require separate review. The archived objc2 notices also describe licensing considerations for bindings derived from Apple SDKs. Those statements are preserved verbatim in the report.
