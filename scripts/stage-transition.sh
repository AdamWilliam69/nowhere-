#!/bin/sh
# Stage an update bridge for the fixed v8.9 raw URL. This command only writes local artifacts.
set -eu
if [ "$#" -ne 2 ]; then
    printf 'Usage: %s nowhereV<VERSION> OUTPUT_DIRECTORY\n' "$0" >&2
    exit 2
fi
tag=$1
printf '%s\n' "$tag" | grep -Eq '^nowhereV[0-9]+(\.[0-9]+){1,3}$' || exit 2
version=${tag#nowhereV}
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
mkdir -p -- "$2"
out=$(CDPATH='' cd -- "$2" && pwd)
if [ "$out" = "$root" ]; then
    echo 'Stage into a directory outside the repository root.' >&2
    exit 2
fi
sed "s/^PINNED_TAG=\"\"$/PINNED_TAG=\"$tag\"/" "$root/adam-bootstrap.sh" > "$out/adam-bootstrap.sh"
sed -e "s/^SCRIPT_VERSION=\"\"$/SCRIPT_VERSION=\"$version\"/" -e 's/^BRIDGE=0$/BRIDGE=1/' \
    "$out/adam-bootstrap.sh" > "$out/nowhere-install.sh"
chmod 755 "$out/adam-bootstrap.sh" "$out/nowhere-install.sh"
(
    cd "$out"
    sha256sum nowhere-install.sh > nowhere-install.sh.sha256
)
