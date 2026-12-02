#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=tests/contract-runner.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/contract-runner.sh"

run_contract certs /cert-fixture
run_contract apply
run_contract apply-live /release-proxy /cert-fixture
run_contract maintenance-timers
run_contract maintenance-daily /cert-fixture
run_contract realm-repair
run_contract snell-update /release-proxy
