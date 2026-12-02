#!/bin/sh
set -eu
test -e /.dockerenv
ADAM=$1
fixture=$2
pems=$3
tmp=$(mktemp -d)
proxy_pid=
cleanup() {
    if test -n "$proxy_pid"; then kill "$proxy_pid" 2>/dev/null || true; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent SVC_INIT_OVERRIDE=systemd
export TEST_ACTIVE="$tmp/active" TEST_ENABLED="$tmp/enabled" TEST_FAIL="$tmp/fail"
export TEST_CALLS="$tmp/calls" ACME_HOME="$tmp/acme" TEST_PEMS="$pems"
unset ADAM_ROOT_PREFIX GITHUB_TOKEN GH_TOKEN HTTP_PROXY NO_PROXY no_proxy
mkdir -p "$tmp/bin" "$ACME_HOME/portal.example.test_ecc"
export PATH="$tmp/bin:$PATH"
"$fixture" "$tmp" > "$tmp/proxy.log" 2>&1 &
proxy_pid=$!
i=0
until test -s "$tmp/address"; do
    kill -0 "$proxy_pid"
    i=$((i + 1))
    test "$i" -lt 100
    sleep 0.1
done
HTTPS_PROXY="http://$(cat "$tmp/address")"
export HTTPS_PROXY SSL_CERT_FILE="$tmp/ca.pem"
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
case " $* " in
    *' nowhere '*) ;;
    *) exit 0 ;;
esac
case "$1" in
    is-active) test -e "$TEST_ACTIVE" ;;
    is-enabled) test -e "$TEST_ENABLED" ;;
    restart)
        if test -e "$TEST_FAIL"; then
            rm -f "$TEST_FAIL" "$TEST_ACTIVE"
            exit 1
        fi
        touch "$TEST_ACTIVE" ;;
    start) touch "$TEST_ACTIVE" ;;
    stop) rm -f "$TEST_ACTIVE" ;;
    enable) touch "$TEST_ENABLED" ;;
    disable) rm -f "$TEST_ENABLED" "$TEST_ACTIVE" ;;
    show)
        case "$3" in
            MainPID) echo 421 ;;
            InvocationID) echo 112233445566778899aabbccddeeff00 ;;
        esac ;;
esac
TOOL
cat > "$tmp/bin/journalctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
printf '%s\n' 'TLS fingerprint aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
TOOL
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
test -e "$TEST_ACTIVE" || exit 0
test "$(cat /etc/nowhere/role)" = portal || exit 0
case "$2" in
    -tln*) key=TCP_PORT ;;
    -uln*) key=UDP_PORT ;;
    *) exit 0 ;;
esac
port=$(sed -n 's/^'"$key"'_VALUE="\(.*\)"$/\1/p' /etc/nowhere/nowhere.env)
test -n "$port"
printf 'LISTEN 0 100 [::]:%s [::]:* users:(("nowhere",pid=421,fd=4))\n' "$port"
TOOL
cat > "$ACME_HOME/acme.sh" <<'TOOL'
#!/bin/sh
set -eu
printf '%s\n' "$*" >> "$TEST_CALLS"
case "$3" in
    --issue) test "$8" = --dns; test "$9" = dns_cf; exit 2 ;;
    --install-cert)
        test "${10}" = --ecc
        cp "$TEST_PEMS/fullchain.pem" "$7"
        cp "$TEST_PEMS/privkey.pem" "$9" ;;
    *) exit 1 ;;
esac
TOOL
cat > "$tmp/bin/certbot" <<'TOOL'
#!/bin/sh
set -eu
test "$(stat -c %a /etc/cloudflare/credentials.ini)" = 600
if test "${FAIL_CLOUDFLARE-0}" = 1; then exit 1; fi
mkdir -p /etc/letsencrypt/live/portal.example.test
cp "$TEST_PEMS/fullchain.pem" "$TEST_PEMS/privkey.pem" /etc/letsencrypt/live/portal.example.test
TOOL
chmod +x "$tmp/bin/"* "$ACME_HOME/acme.sh"
umask 077
key=1234567890abcdef1234567890abcdef
printf '%s\n' "$key" > "$tmp/key"
run() { "$ADAM" --yes --non-interactive nowhere "$@"; }
nw=/etc/nowhere
run install --host public.example.test --port-mode split --tcp-port 19666 --udp-port 19667 \
    --tcp-family 6 --udp-family 4 --grade core --cipher aes --out egress \
    --egress-carrier udp --egress-dial-mode dual --egress-dial4 192.0.2.9 --key-file "$tmp/key"
test "$(cat "$nw/role")" = portal
test "$(cat "$nw/version.txt")" = v3.5.2
test -e "$TEST_ENABLED"
test -f /etc/systemd/system/adam-maintain.timer
grep -Fqx "NOWHERE_PORTAL=\"portal://$key@*/tcp6:19666/udp4:19667?tls=1&morph=1&grade=core&cipher=aes&out=egress\"" "$nw/nowhere.env"
grep -Fq "/usr/local/bin/nowhere \${NOWHERE_PORTAL}" /etc/systemd/system/nowhere.service
test "$(stat -c %a "$nw/.service.env")" = 600
pin=$(run fingerprint)
test "$pin" = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
grep -Fq '_SYSTEMD_INVOCATION_ID=112233445566778899aabbccddeeff00' "$TEST_CALLS"
run config > "$tmp/links"
grep -Fq 'net=udp&morph=1&grade=core&cipher=aes' "$tmp/links"
grep -Fq "vector://$key@public.example.test/tcp6:19666?" "$tmp/links"
grep -Fq "egress://$key@public.example.test/udp4:19667?" "$tmp/links"
grep -Fq "pin=$pin&dial4=192.0.2.9" "$tmp/links"
NOW_HANDSHAKE_TIMEOUT=auto run probe example.com:443 > "$tmp/probe"
grep -Fq '@[::1]/tcp6:19666?' "$tmp/probe"
grep -Fq 'OK example.com:443' "$tmp/probe"
if grep -Fq "$key" "$tmp/probe"; then exit 1; fi
before=$(sha256sum "$nw/nowhere.env")
touch "$TEST_FAIL"
if run reconfig --morph 0; then exit 1; fi
test -e "$TEST_ACTIVE"
test "$(sha256sum "$nw/nowhere.env")" = "$before"
run migrate-tls2 --domain portal.example.test --cert-method letsencrypt-dns --dns-plugin dns_cf --email admin@example.test
test ! -e "$nw/tls-pin.txt"
grep -Fq 'tls=2&crt=/etc/nowhere/certs/active/fullchain.pem' "$nw/.service.env"
grep -Fq -- '--issue --server letsencrypt' "$TEST_CALLS"
grep -Fq -- '--install-cert -d portal.example.test' "$TEST_CALLS"
run config | grep -Fq 'sni=portal.example.test'
run probe --local example.com:443 > "$tmp/tls-probe"
grep -Fq '@[::1]/tcp6:19666?' "$tmp/tls-probe"
grep -Fq 'sni=portal.example.test' "$tmp/tls-probe"
run probe example.com:443 > "$tmp/tls-nat-probe"
grep -Fq 'TRANSPORT_FAILED' "$tmp/tls-nat-probe"
grep -Fq '@[::1]/tcp6:19666?' "$tmp/tls-nat-probe"
grep -Fq 'sni=portal.example.test' "$tmp/tls-nat-probe"
grep -Fq 'OK example.com:443' "$tmp/tls-nat-probe"
active=$(readlink "$nw/certs/active")
cat "$pems/fullchain.pem" "$pems/fullchain.pem" > "$tmp/new-chain.pem"
touch "$TEST_FAIL"
if run reconfig --cert-method manual --cert "$tmp/new-chain.pem" --cert-key "$pems/privkey.pem"; then exit 1; fi
test "$(readlink "$nw/certs/active")" = "$active"
test -e "$TEST_ACTIVE"
printf 'cloudflare_fixture_token_1\n' > "$tmp/cf"
run reconfig --cert-method cloudflare-dns --email admin@example.test --cloudflare-token-file "$tmp/cf"
test "$(stat -c %a /etc/cloudflare/credentials.ini)" = 600
tokenhash=$(sha256sum /etc/cloudflare/credentials.ini)
printf 'cloudflare_fixture_token_2\n' > "$tmp/cf"
if FAIL_CLOUDFLARE=1 run reconfig --cert-method cloudflare-dns --email admin@example.test --cloudflare-token-file "$tmp/cf"; then exit 1; fi
test "$(sha256sum /etc/cloudflare/credentials.ini)" = "$tokenhash"
if grep -Fq 'cloudflare_fixture_token' "$nw/nowhere.env"; then exit 1; fi
printf 'MORPH="1"\nMORPH_GRADE="core"\nMORPH_CIPHER="aes"\n' > "$nw/.install-draft.env"
run install --resume
test ! -e "$nw/.install-draft.env"
run select-version --tag v3.5.2
test -x /usr/local/bin/nowhere.previous
run rollback | grep -Fx v3.5.2
grep '^egress://' "$tmp/links" > "$tmp/egress"
install_old_nowhere() {
    cat > /usr/local/bin/nowhere <<'TOOL'
#!/bin/sh
printf 'nowhere 3.4.0\n'
TOOL
    printf 'v3.4.0\n' > "$nw/version.txt"
}
install_old_nowhere
run select-version --tag v3.5.2 2> "$tmp/upgrade-notes" | grep -Fx v3.5.2
grep -Fq 'both ends' "$tmp/upgrade-notes"
grep -Fq 'no negotiation, no fallback' "$tmp/upgrade-notes"
if grep -Fq 'QUIC flow-control change' "$tmp/upgrade-notes"; then exit 1; fi
install_old_nowhere
run install-egress --url-file "$tmp/egress" --prelude low7 --handshake-timeout 11s
test "$(cat "$nw/role")" = egress
test "$(cat "$nw/version.txt")" = v3.5.2
test "$(cat "$nw/version.previous.txt")" = v3.4.0
grep -Fq 'morph=1&grade=core&cipher=aes' "$nw/.service.env"
if run rollback; then exit 1; fi
test "$(cat "$nw/version.txt")" = v3.5.2
grep -Fx 'NOW_HANDSHAKE_TIMEOUT="11s"' "$nw/.service.env"
grep -Fx 'NOW_MORPH_UDP_PRELUDE="low7"' "$nw/.service.env"
run config | grep -Fq '/udp4:19667?'
run reconfig --handshake-timeout 17s
test "$(cat "$nw/role")" = egress
grep -Fx 'NOW_MORPH_UDP_PRELUDE="low7"' "$nw/.service.env"
grep -Fx 'NOW_HANDSHAKE_TIMEOUT="17s"' "$nw/.service.env"
if run uninstall --purge; then exit 1; fi
test -e "$nw/egress.env"
test -x /usr/local/bin/nowhere
test -e "$TEST_ACTIVE"
"$ADAM" nowhere uninstall --purge
test ! -e "$nw"
test ! -e /usr/local/bin/nowhere
test ! -e "$TEST_ACTIVE"
printf 'PASS Nowhere Portal, Egress, NW3 Morph, ACME exit 2, local probe and state rollback contract\n'
