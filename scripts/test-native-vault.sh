#!/usr/bin/env bash
# Only for disposable hosted workers. Never use a developer's login keychain.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
case "${RUNNER_OS:-}" in
    macOS|Windows) ;;
    *) exit 2 ;;
esac

cargo +stable build -p ssh-access-manager --locked --example native-vault
if [[ $RUNNER_OS == macOS ]]; then
    scratch=$(mktemp -d "$RUNNER_TEMP/ssh-access.XXXXXXXX")
    export SSH_ACCESS_TEST_KEYCHAIN="$scratch/fixture.keychain-db"
    original=$(security default-keychain -d user | cut -d '"' -f 2)
    [[ -n $original && -f $original ]]
    search=()
    while IFS= read -r path; do
        [[ -n $path ]] && search+=("$path")
    done < <(security list-keychains -d user | cut -d '"' -f 2)
    [[ ${#search[@]} -gt 0 ]]
    cleanup() {
        security list-keychains -d user -s "${search[@]}"
        security default-keychain -d user -s "$original"
        security delete-keychain "$SSH_ACCESS_TEST_KEYCHAIN"
    }
    SSH_ACCESS_TEST_PASSWORD=$(openssl rand -hex 32)
    export SSH_ACCESS_TEST_PASSWORD
    security create-keychain -p "$SSH_ACCESS_TEST_PASSWORD" "$SSH_ACCESS_TEST_KEYCHAIN"
    trap cleanup EXIT
    security list-keychains -d user -s "$SSH_ACCESS_TEST_KEYCHAIN"
    security default-keychain -d user -s "$SSH_ACCESS_TEST_KEYCHAIN"
    security unlock-keychain -p "$SSH_ACCESS_TEST_PASSWORD" "$SSH_ACCESS_TEST_KEYCHAIN"
fi

SSH_ACCESS_NATIVE_VAULT=1 cargo +stable run -p ssh-access-manager --locked --example native-vault
