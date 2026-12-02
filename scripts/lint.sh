#!/usr/bin/env bash
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
unformatted="$(gofmt -l core tests/fixtures/release-proxy.go)"
if [ -n "$unformatted" ]; then
    printf 'Go source needs gofmt:\n%s\n' "$unformatted" >&2
    exit 1
fi
for file in adam-bootstrap.sh scripts/*.sh tests/*.sh tests/contract/*.sh; do
    bash -n "$file"
done
shellcheck -s sh -S warning adam-bootstrap.sh scripts/stage-transition.sh tests/contract/*.sh
shellcheck -x -s bash -S warning scripts/{build-core,lint}.sh tests/*.sh
