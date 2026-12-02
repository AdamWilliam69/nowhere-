#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=tests/contract-runner.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/contract-runner.sh"

run_contract acme-renew /cert-fixture
run_contract fail2ban
run_contract snell-repair
run_contract xray-update /release-proxy
run_tty_contract yes live-restore
