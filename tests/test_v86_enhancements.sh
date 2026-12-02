#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=tests/contract-runner.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/contract-runner.sh"

run_contract transition /release-proxy /transition /v8.9.sh
run_contract client-export
run_tty_contract $'yes\nyes' xray-cli /release-proxy
run_contract maintenance-alerts
