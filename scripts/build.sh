#!/usr/bin/env bash
# Verify the frozen v8.9 installer during the transition to adam-core.
set -euo pipefail

case "$#" in
    0) ;;
    1) [ "$1" = --check ] || { echo "Usage: scripts/build.sh [--check]" >&2; exit 1; } ;;
    *) echo "Usage: scripts/build.sh [--check]" >&2; exit 1 ;;
esac

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
# This is the SHA-256 of nowhere-install.sh at 4a29e18 / nowhereV8.9.
EXPECTED=af4c5720cb57fe7ec3913badb509ef34ffa9e429c17b760705788c2fbdaac896
if [ "$(cat nowhere-install.sh.sha256)" != "${EXPECTED}  nowhere-install.sh" ]; then
    echo "ERROR: nowhere-install.sh.sha256 differs from v8.9" >&2
    exit 1
fi
sha256sum -c nowhere-install.sh.sha256
