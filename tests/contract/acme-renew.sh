#!/bin/sh
set -eu
test -e /.dockerenv
ADAM=${1:?pass the path to adam-core}
fixture=${2:?pass the certificate fixture directory}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent SVC_INIT_OVERRIDE=systemd
export ACME_HOME="$tmp/acme" FIXTURE="$fixture" TEST_CALLS="$tmp/calls" TEST_STOP="$tmp/stopped"
export PATH="$tmp/bin:$PATH"
unset ADAM_ROOT_PREFIX ADAM_NOWHERE_DIR
mkdir -p "$tmp/bin" "$ACME_HOME/portal.example.test_ecc" /etc/nowhere/certs /usr/local/bin
printf 'portal\n' > /etc/nowhere/role
printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/nowhere
chmod +x /usr/local/bin/nowhere
cat > "$ACME_HOME/acme.sh" <<'TOOL'
#!/bin/sh
set -eu
printf 'acme %s\n' "$*" >> "$TEST_CALLS"
test "$2" = "$ACME_HOME"
test "$5" = portal.example.test
case "$3" in
    --renew) test "$6" = "--ecc"; exit 2 ;;
    --install-cert) test "${10}" = "--ecc"; cp "$FIXTURE/fullchain.pem" "$7"; cp "$FIXTURE/privkey.pem" "$9" ;;
    *) exit 1 ;;
esac
TOOL
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
case "$*" in
    'is-active --quiet -- nowhere') test ! -e "$TEST_STOP" ;;
    'stop -- nowhere') touch "$TEST_STOP" ;;
    'start -- nowhere'|'restart -- nowhere') rm -f "$TEST_STOP" ;;
esac
TOOL
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
if test "$*" = "-H -tln" && { test ! -e "$TEST_STOP" || test "${OTHER_PORT_80-0}" = 1; }; then
    printf '%s\n' 'LISTEN 0 50 0.0.0.0:80 0.0.0.0:*'
fi
TOOL
cat > "$tmp/bin/certbot" <<'TOOL'
#!/bin/sh
set -eu
printf 'certbot %s\n' "$*" >> "$TEST_CALLS"
test -e "$TEST_STOP"
test -e /run/nowhere-certbot-renewing
test "${FAIL_CERTBOT-0}" != 1
if test "$1" = "certonly"; then
    mkdir -p /etc/letsencrypt/live/portal.example.test
    cp "$FIXTURE/fullchain.pem" "$FIXTURE/privkey.pem" /etc/letsencrypt/live/portal.example.test
fi
TOOL
chmod +x "$tmp/bin/"* "$ACME_HOME/acme.sh"
cat > /etc/nowhere/nowhere.env <<'ENV'
DOMAIN_VALUE="portal.example.test"
PORT_VALUE="80"
NET_VALUE="tcp"
TLS_MODE_VALUE="2"
CERT_METHOD_VALUE="letsencrypt-dns"
CRT_VALUE="/etc/nowhere/certs/portal.example.test/fullchain.pem"
KEY_PEM_VALUE="/etc/nowhere/certs/portal.example.test/privkey.pem"
CRT_RUNTIME_VALUE="/etc/nowhere/certs/active/fullchain.pem"
KEY_PEM_RUNTIME_VALUE="/etc/nowhere/certs/active/privkey.pem"
ENV
"$ADAM" certs renew --json > "$tmp/cert"
grep -Fq '"sync_state": "ok"' "$tmp/cert"
grep -Fq ' --renew -d portal.example.test --ecc' "$TEST_CALLS"
grep -Fq ' --install-cert -d portal.example.test ' "$TEST_CALLS"
test "$(sha256sum < "$fixture/fullchain.pem")" = "$(sha256sum < /etc/nowhere/certs/active/fullchain.pem)"

sed 's/letsencrypt-dns/letsencrypt-http/' /etc/nowhere/nowhere.env > "$tmp/http.env"
mv "$tmp/http.env" /etc/nowhere/nowhere.env
: > "$TEST_CALLS"
if OTHER_PORT_80=1 "$ADAM" certs renew; then exit 1; fi
test ! -e "$TEST_STOP"
test ! -e /run/nowhere-certbot-renewing
if grep -q '^certbot ' "$TEST_CALLS"; then exit 1; fi
grep -Fxq 'stop -- nowhere' "$TEST_CALLS"
grep -Fxq 'start -- nowhere' "$TEST_CALLS"
: > "$TEST_CALLS"
if FAIL_CERTBOT=1 "$ADAM" certs renew; then exit 1; fi
grep -Fxq 'certbot renew --cert-name portal.example.test --non-interactive' "$TEST_CALLS"
test ! -e "$TEST_STOP"
test ! -e /run/nowhere-certbot-renewing
"$ADAM" certs renew
"$ADAM" certs issue letsencrypt-http portal.example.test admin@example.test > "$tmp/issued"
grep -Fxq '/etc/letsencrypt/live/portal.example.test/fullchain.pem' "$tmp/issued"
grep -Fxq 'certbot certonly --non-interactive --agree-tos --email admin@example.test --cert-name portal.example.test -d portal.example.test --standalone --preferred-challenges http' "$TEST_CALLS"
test ! -e "$TEST_STOP"
test ! -e /run/nowhere-certbot-renewing
# The daily job refreshes a due managed source through the same external client.
: > "$TEST_CALLS"
sed 's/letsencrypt-http/letsencrypt-dns/' /etc/nowhere/nowhere.env > "$tmp/dns.env"
mv "$tmp/dns.env" /etc/nowhere/nowhere.env
rm /etc/nowhere/certs/portal.example.test/fullchain.pem
"$ADAM" maintain
grep -Fq ' --renew -d portal.example.test --ecc' "$TEST_CALLS"
test -f /etc/nowhere/certs/portal.example.test/fullchain.pem
printf 'PASS ACME issuance, renewal lease and acme.sh exit 2 contract\n'
