#!/usr/bin/env python3
"""Generate third-party notices from the locked, locally installed dependencies."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "target/third-party/THIRD_PARTY_NOTICES.txt"
DEFAULT_TARGETS = (
    "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc",
)
# Vite's modulepreload polyfill and Tailwind's generated CSS appear in dist.
FRONTEND_BUILD_OUTPUT = {"vite", "tailwindcss"}
SUPPLEMENTS = ROOT / "scripts/licenses"
NOTICE_NAME = re.compile(
    r"^(?:licen[cs]es?|copying|copyright|notices?|unlicense|ofl|patents|third[-_ ]?party[-_ ](?:licen[cs]es?|notices?))(?:$|[. _-])",
    re.IGNORECASE,
)


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def load_toml(path):
    with path.open("rb") as handle:
        return tomllib.load(handle)


def npm_packages():
    lock = load_json(ROOT / "package-lock.json")
    for key, entry in sorted(lock["packages"].items()):
        if not key:
            continue
        name = key.rsplit("node_modules/", 1)[-1]
        if entry.get("dev") and name not in FRONTEND_BUILD_OUTPUT:
            continue
        location = ROOT / key
        manifest = load_json(location / "package.json")
        if manifest["version"] != entry["version"] or manifest["name"] != name:
            raise RuntimeError(f"Installed npm package does not match the lockfile: {key}")
        yield name, entry["version"], location, manifest, key


def cargo_packages(targets):
    lock = load_toml(ROOT / "Cargo.lock")
    by_id = {(p["name"], p["version"]): p for p in lock["package"]}
    target_packages = {}
    for target in targets:
        command = [
            "cargo", "tree", "--offline", "--locked", "--package", "ssh-access-manager",
            "--target", target, "--edges", "normal,build", "--features", "custom-protocol",
            "--prefix", "none", "--format", "{p}", "--color", "never",
        ]
        result = subprocess.run(command, cwd=ROOT, check=True, text=True, stdout=subprocess.PIPE)
        for line in result.stdout.splitlines():
            match = re.match(r"^([^ ]+) v([^ ]+)(?: |$)", line)
            if not match:
                raise RuntimeError(f"Unexpected cargo tree package entry for target {target}")
            package_id = match.groups()
            entry = by_id[package_id]
            # Workspace members belong to this project and have no source in Cargo.lock.
            if "source" in entry:
                target_packages.setdefault(package_id, set()).add(target)

    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    cache = cargo_home / "registry/src"
    for (name, version), platforms in sorted(target_packages.items()):
        entry = by_id[(name, version)]
        if entry["source"] != "registry+https://github.com/rust-lang/crates.io-index":
            raise RuntimeError(f"Unsupported Cargo dependency source: {name} {version}")
        candidates = sorted(cache.glob(f"index.crates.io-*/{name}-{version}/Cargo.toml"))
        if len(candidates) != 1:
            raise RuntimeError(f"Expected a single cached registry manifest for {name} {version}")
        location = candidates[0].parent
        manifest = load_toml(candidates[0])["package"]
        if (manifest["name"], manifest["version"]) != (name, version):
            raise RuntimeError(f"Cached crate does not match the lockfile: {name} {version}")
        yield name, version, location, manifest, sorted(platforms)


def notice_files(location, manifest):
    files = set()
    for folder, directories, filenames in os.walk(location):
        directories[:] = sorted(d for d in directories if d not in ("node_modules", ".git"))
        for filename in filenames:
            if NOTICE_NAME.match(filename):
                path = Path(folder) / filename
                if path.is_file():
                    files.add(path)
    declared = manifest.get("license-file")
    if declared:
        declared_path = location / declared
        if declared_path.is_file() and declared_path.resolve().is_relative_to(location.resolve()):
            files.add(declared_path)
        else:
            raise RuntimeError(f"Declared license file missing: {manifest['name']} {manifest['version']}")
    return sorted(files, key=lambda p: p.relative_to(location).as_posix())


def append_file(lines, label, file):
    lines.extend([f"--- {label} ---", file.read_text(encoding="utf-8", errors="replace").rstrip(), ""])


def describe(lines, name, version, manifest):
    lines.append(f"{name} {version}")
    lines.append(f"Declared license: {manifest.get('license', 'unspecified')}")
    repository = manifest.get("repository")
    if isinstance(repository, dict):
        repository = repository.get("url")
    if repository:
        lines.append(f"Upstream: {repository}")
    authors = manifest.get("authors")
    if authors:
        lines.append(f"Declared authors: {', '.join(authors)}")


def append_notices(lines, location, manifest, prefix):
    files = notice_files(location, manifest)
    if not files:
        lines.extend(["No standalone license or notice file found in the local package.", ""])
        return False
    for file in files:
        append_file(lines, f"{prefix}/{file.relative_to(location).as_posix()}", file)
    return True


def append_rust_supplement(lines, manifest, revision):
    repository = manifest.get("repository", "")
    match = re.fullmatch(r"https://github.com/([\w.-]+/[\w.-]+)", repository)
    if not match or not revision:
        return False
    repo = match.group(1)
    if repo in ("warp-tech/russh", "kobzol/rust-delegate") and manifest.get("license") in (
        "Apache-2.0", "MIT OR Apache-2.0"
    ):
        # These crates declare Apache-2.0 but ship no standalone license file.
        if manifest["name"] in ("russh", "russh-cryptovec"):
            lines.extend(["Copyright 2016 Pierre-Étienne Meunier (src/lib.rs)", ""])
        lines.extend(["Standard Apache-2.0 license from the archived SPDX license list.", ""])
        path = SUPPLEMENTS / "spdx-license-list-data/v3.26.0/Apache-2.0.txt"
        append_file(lines, path.relative_to(ROOT).as_posix(), path)
        return True
    directory = SUPPLEMENTS / repo / revision
    if not directory.is_dir():
        return False
    files = sorted(file for file in directory.iterdir() if file.is_file())
    expected = {"NOTICE.txt", "MPL-2.0.txt"} if repo == "servo/stylo" else {
        "LICENSE.md" if repo == "madsmtm/objc2" else "LICENSE"
    }
    if not expected.issubset({file.name for file in files}):
        raise RuntimeError(f"Archived notices incomplete for {repo} at {revision}")
    for file in files:
        if repo == "servo/stylo":
            source = ("selectors-0.41.0/lib.rs (header)" if file.name == "NOTICE.txt"
                      else "cssparser-0.38.0/LICENSE (full standard MPL-2.0 text)")
        else:
            source = f"https://raw.githubusercontent.com/{repo}/{revision}/{file.name}"
        lines.extend([f"Supplement source: {source}", ""])
        append_file(lines, file.relative_to(ROOT).as_posix(), file)
    if repo == "madsmtm/objc2":
        lines.extend([
            "The upstream notice links to standard license texts; it does not supply",
            "a crate-specific copyright line. The standard texts below are unmodified",
            "SPDX templates. Copyright placeholders are retained as published.", "",
        ])
        for license_id in ("MIT", "Apache-2.0", "Zlib"):
            if license_id not in manifest.get("license", ""):
                continue
            path = SUPPLEMENTS / "spdx-license-list-data/v3.26.0" / f"{license_id}.txt"
            source = f"https://raw.githubusercontent.com/spdx/license-list-data/v3.26.0/text/{license_id}.txt"
            lines.extend([f"Standard text source: {source}", ""])
            append_file(lines, path.relative_to(ROOT).as_posix(), path)
    return True


def append_webview2_loader(lines, location):
    version = "1.0.3800.47"
    loader = location / "x64/WebView2Loader.dll"
    if version.encode("utf-16-le") not in loader.read_bytes():
        raise RuntimeError("Microsoft WebView2 loader version differs from the archived SDK notice")
    lines.extend([
        "Microsoft WebView2 SDK loader, version " + version,
        "The version is present in the cached x64 loader DLL version resource.",
        "Source: https://www.nuget.org/packages/Microsoft.Web.WebView2/1.0.3800.47/License",
        "Cached x64 loader artifact SHA-256 values:",
    ])
    for binary in sorted((location / "x64").glob("WebView2Loader*")):
        lines.append(f"{binary.name}: {hashlib.sha256(binary.read_bytes()).hexdigest()}")
    lines.extend([
        "The archive's static loader library is from the same crate package. Its",
        "bytes have not been compared against the official NuGet package.", "",
    ])
    license_file = SUPPLEMENTS / "microsoft-web-webview2" / version / "LICENSE.txt"
    append_file(lines, license_file.relative_to(ROOT).as_posix(), license_file)


def generate(output, targets):
    frontend = list(npm_packages())
    rust = list(cargo_packages(targets))
    lines = [
        "SSH Access Manager — Third-party notices",
        "",
        "Sources: package-lock.json and Cargo.lock, with installed npm packages,",
        "the crates.io source cache and archived upstream notice files.",
        "The build graph includes Cargo's normal",
        "and build dependency edges with the custom-protocol release feature.",
        "npm production dependencies, Vite and Tailwind CSS are included.",
        "Cargo targets: " + ", ".join(targets),
        f"Package inventory: {len(frontend)} npm packages, {len(rust)} Rust crates.",
        "An inventory of unresolved license texts is provided at the end.",
        "",
        "=== npm packages ===", "",
    ]
    gaps = []
    for name, version, location, manifest, key in frontend:
        describe(lines, name, version, manifest)
        if not append_notices(lines, location, manifest, key):
            gaps.append(f"npm: {name} {version}")

    lines.extend(["=== Bundled font notices ===", ""])
    for name, package in (("Fira-Code.txt", "fira-code"), ("JetBrains-Mono.txt", "jetbrains-mono")):
        bundled = ROOT / "public/licenses" / name
        installed = ROOT / "node_modules/@fontsource-variable" / package / "LICENSE"
        if bundled.read_bytes() != installed.read_bytes():
            raise RuntimeError(f"Bundled font license differs from the installed package: {name}")
        append_file(lines, f"public/licenses/{name}", bundled)

    lines.extend(["=== Rust crates ===", ""])
    for name, version, location, manifest, platforms in rust:
        describe(lines, name, version, manifest)
        revision = None
        revision_file = location / ".cargo_vcs_info.json"
        if revision_file.is_file():
            revision = load_json(revision_file).get("git", {}).get("sha1")
            if revision:
                lines.append(f"Upstream revision: {revision}")
        lines.extend(["Cargo targets: " + ", ".join(platforms), ""])
        if notice_files(location, manifest):
            append_notices(lines, location, manifest, f"{name}-{version}")
        elif not append_rust_supplement(lines, manifest, revision):
            lines.extend(["No standalone license or notice file found locally.", ""])
            gaps.append(f"Rust: {name} {version} ({manifest.get('license', 'unspecified')})")
        if name == "webview2-com-sys" and any(t.endswith("windows-msvc") for t in platforms):
            if "x86_64-pc-windows-msvc" in platforms:
                append_webview2_loader(lines, location)
            if any(t != "x86_64-pc-windows-msvc" and t.endswith("windows-msvc") for t in platforms):
                gaps.append("Microsoft WebView2 SDK: unverified loader notice for non-x64 Windows target")

    lines.extend(["=== Unresolved notices ===", ""])
    lines.extend(gaps if gaps else ["All selected packages have locally available notices (package files or archived supplements)."])
    lines.extend([
        "", "The archived objc2 upstream notices discuss Apple SDK-derived bindings.",
        "Standard license text templates retain their published placeholders.",
        "The notice inventory covers locally available package files. Source headers,",
        "native binaries and system-library notices require separate review.", "",
    ])
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print(f"Wrote {output} ({len(frontend)} npm packages, {len(rust)} Rust crates)")
    print(f"Unresolved package notices: {len(gaps)}")
    return gaps


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--target", action="append", help="Cargo target (repeat to select multiple targets)")
    parser.add_argument("--strict", action="store_true", help="Fail if a package lacks both package notices and archived supplements")
    args = parser.parse_args()
    targets = sorted(set(args.target or DEFAULT_TARGETS))
    try:
        gaps = generate(args.output, targets)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"Notice generation failed: {error}", file=sys.stderr)
        return 1
    return int(args.strict and bool(gaps))


if __name__ == "__main__":
    sys.exit(main())
