#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=tests/contract-runner.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/contract-runner.sh"

run_contract routing
run_contract maintenance-log
run_contract maintenance-settings
run_contract caddy-repair
