#!/bin/sh
# Verify multi-service certificate discovery using generated certificate fixtures.
set -eu
ADAM=${1:?pass the path to adam-core}
fixture=${2:?pass a certificate fixture directory}
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export ADAM_ROOT_PREFIX="$root" ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent ADAM_NOWHERE_DIR="$root/etc/nowhere"
xray="$root/etc/adam-xray"
caddy="$root/var/lib/adam-caddy/certificates/local/site.test"
mkdir -p "$xray/nodes" "$xray/certs/web" "$caddy"
printf '%s\n' 'N_TYPE="xhttp-tls"' 'N_DOMAIN="xray.test"' > "$xray/nodes/web.env"
printf '%s\n' 'N_TYPE="xhttp-cdn"' 'N_ORIGIN="plain"' > "$xray/nodes/plain.env"
cp "$fixture/fullchain.pem" "$xray/certs/web/fullchain.pem"
cp "$fixture/fullchain.pem" "$caddy/site.test.crt"
"$ADAM" certs list --json > "$root/output"
grep -q '"service": "xray:web"' "$root/output"
grep -q '"service": "caddy"' "$root/output"
if grep -q 'xray:plain' "$root/output"; then
    echo 'plain origin appeared in TLS certificate inventory' >&2
    exit 1
fi
"$ADAM" certs check 14 > /dev/null
if "$ADAM" certs check 150 > /dev/null; then
    echo 'certificate expiry threshold was ignored' >&2
    exit 1
fi
rm "$xray/certs/web/fullchain.pem"
if "$ADAM" certs check --json > "$root/output"; then
    echo 'missing Xray certificate was not reported' >&2
    exit 1
fi
grep -q '"sync_state": "runtime-missing"' "$root/output"
printf 'PASS certificate registry contract\n'
