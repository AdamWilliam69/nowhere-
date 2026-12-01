#!/bin/sh
# An isolated certificate audit reports missing files without sending alerts.
set -eu
ADAM=${1:?pass the path to adam-core}
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export ADAM_ROOT_PREFIX="$root" ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent
mkdir -p "$root/etc/adam-xray/nodes"
printf '%s\n' 'N_TYPE="xhttp-tls"' 'N_DOMAIN="xray.test"' > "$root/etc/adam-xray/nodes/test.env"
"$ADAM" maintain cert-check > "$root/output"
grep -q 'Certificate Runtime Copy Missing.*xray:test' "$root/output"
test ! -e "$root/var/log/adam-maintain.log"
printf 'PASS maintenance alerts contract\n'
