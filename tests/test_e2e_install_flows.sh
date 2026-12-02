#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=tests/contract-runner.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/contract-runner.sh"

run_contract nowhere-repair
run_contract snell-cli /release-proxy
run_contract realm-cli /release-proxy
run_contract xray-forward
run_contract proxy-cli /release-proxy
