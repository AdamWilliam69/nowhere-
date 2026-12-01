#!/bin/sh
# Run in a disposable container with the certificate fixture mounted read-only.
set -eu
test -e /.dockerenv
ADAM=${1:?pass the path to adam-core}
fixture=${2:?pass a certificate fixture directory}
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent SVC_INIT_OVERRIDE=systemd
unset ADAM_ROOT_PREFIX ADAM_NOWHERE_DIR
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export PATH="$tmp/bin:$PATH" TEST_LOG="$tmp/restarts"
mkdir -p "$tmp/bin" /etc/nowhere/certs
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_LOG"
test "${FAIL_RESTART:-0}" = 0
TOOL
chmod +x "$tmp/bin/systemctl"
printf 'portal\n' > /etc/nowhere/role
cat > /etc/nowhere/nowhere.env <<ENV
DOMAIN_VALUE="portal.example.test"
TLS_MODE_VALUE="2"
CERT_METHOD_VALUE="manual"
CRT_VALUE="$fixture/fullchain.pem"
KEY_PEM_VALUE="$fixture/privkey.pem"
CRT_RUNTIME_VALUE="/etc/nowhere/certs/active/fullchain.pem"
KEY_PEM_RUNTIME_VALUE="/etc/nowhere/certs/active/privkey.pem"
ENV
if FAIL_RESTART=1 "$ADAM" certs sync > "$tmp/out" 2>&1; then
    echo 'certificate sync accepted a failed service restart' >&2
    exit 1
fi
test -f /etc/nowhere/.cert-restart-pending
active=$(readlink /etc/nowhere/certs/active)
test -n "$active"
test "$(stat -c %a /etc/nowhere/certs/active/privkey.pem)" = 640
test "$(cksum < "$fixture/fullchain.pem")" = "$(cksum < /etc/nowhere/certs/active/fullchain.pem)"
"$ADAM" certs sync --json > "$tmp/out"
grep -q '"sync_state": "ok"' "$tmp/out"
test ! -e /etc/nowhere/.cert-restart-pending
test "$active" = "$(readlink /etc/nowhere/certs/active)"
"$ADAM" certs sync > /dev/null
test "$(grep -c '^restart -- nowhere$' "$TEST_LOG")" -eq 2
"$ADAM" cert-status --json | grep -q '"tls_mode": "2"'
echo "PASS certificate contract"
