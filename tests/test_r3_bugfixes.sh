#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=tests/contract-runner.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/contract-runner.sh"

run_contract tuning /release-proxy
run_contract proxy-updates /release-proxy
run_contract tunnel-repair
run_contract realm-update /release-proxy
