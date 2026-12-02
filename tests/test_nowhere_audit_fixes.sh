#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=tests/contract-runner.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/contract-runner.sh"

run_tty_contract yes nowhere-cli /release-proxy /cert-fixture
