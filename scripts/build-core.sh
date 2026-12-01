#!/usr/bin/env bash
# Build the static Linux release binaries without packaging or uploading them.
set -euo pipefail

if [ "$#" -ne 1 ]; then
    echo "Usage: $0 OUTPUT_DIRECTORY" >&2
    exit 2
fi

mkdir -p -- "$1"
out_dir="$(cd -- "$1" && pwd)"
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../core"
export CGO_ENABLED=0 GOOS=linux
for arch in amd64 arm64 386 arm; do
    GOARCH="$arch" GOARM=7 go build -trimpath -ldflags="-s -w" \
        -o "$out_dir/adam-core-linux-$arch" ./cmd/adam
done
