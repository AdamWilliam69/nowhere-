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
ldflags="-s -w"
if [[ -n "${ADAM_BUILD_RELEASE_TAG:-}" ]]; then
    if [[ ! "$ADAM_BUILD_RELEASE_TAG" =~ ^nowhereV[0-9]+(\.[0-9]+){1,3}$ ]]; then
        echo 'Invalid Adam build tag.' >&2
        exit 2
    fi
    ldflags+=" -X github.com/siyep/nowhere-/core/internal/selfupdate.ReleaseTag=$ADAM_BUILD_RELEASE_TAG"
fi
# Adam's HTTPS release and notification endpoints use HTTP/1.1. Omit the
# HTTP/2 implementation and disable inlining to keep each static build small.
for arch in amd64 arm64 386 arm; do
    GOARCH="$arch" GOARM=7 go build -tags=nethttpomithttp2 -gcflags=all=-l -trimpath -ldflags="$ldflags" \
        -o "$out_dir/adam-core-linux-$arch" ./cmd/adam
done
