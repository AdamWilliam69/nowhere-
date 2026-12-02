#!/usr/bin/env bash
# Shared container runner for the black-box suites.
set -euo pipefail
: "${ADAM_CONTRACT_IMAGE:?set the Debian, Rocky or Alpine image}"
: "${ADAM_CONTRACT_ROOT:?set the directory containing the build and fixtures}"
contract_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/contract" && pwd)"
container=(docker run --rm --network=none
    --mount "type=bind,source=$ADAM_CONTRACT_ROOT/adam-core/adam-core-linux-amd64,target=/adam-core,readonly"
    --mount "type=bind,source=$contract_root,target=/contract,readonly"
    --mount "type=bind,source=$ADAM_CONTRACT_ROOT/cert-fixture,target=/cert-fixture,readonly"
    --mount "type=bind,source=$ADAM_CONTRACT_ROOT/release-proxy,target=/release-proxy,readonly"
    --mount "type=bind,source=$ADAM_CONTRACT_ROOT/adam-transition,target=/transition,readonly"
    --mount "type=bind,source=$ADAM_CONTRACT_ROOT/legacy-installer.sh,target=/v8.9.sh,readonly"
)

run_contract() {
    local name=$1
    shift
    "${container[@]}" "$ADAM_CONTRACT_IMAGE" /bin/sh "/contract/$name.sh" /adam-core "$@"
}

run_tty_contract() {
    local input=$1 name=$2 command
    shift 2
    local argv=("${container[@]}" -it "$ADAM_CONTRACT_IMAGE" /bin/sh "/contract/$name.sh" /adam-core "$@")
    printf -v command '%q ' "${argv[@]}"
    printf '%s\n' "$input" | script -q -e -c "$command" /dev/null
}
