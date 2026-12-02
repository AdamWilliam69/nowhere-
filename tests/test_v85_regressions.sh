#!/usr/bin/env bash
set -euo pipefail
# shellcheck source=tests/contract-runner.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/contract-runner.sh"

run_contract ports --container-live
run_contract maintenance-jobs
run_contract xray-repair /cert-fixture
