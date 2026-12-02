#!/bin/sh
set -eu
test -e /.dockerenv
ADAM=${1:?pass the path to adam-core}
fixture=${2:?pass the release proxy fixture}
tmp=$(mktemp -d)
proxy_pid=
cleanup() {
    if test -n "$proxy_pid"; then kill "$proxy_pid" 2>/dev/null || true; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent SVC_INIT_OVERRIDE=systemd
unset ADAM_ROOT_PREFIX GITHUB_TOKEN HTTP_PROXY NO_PROXY no_proxy
mkdir -p "$tmp/bin" /usr/local/bin /etc/adam /etc/adam-realm/rules
export PATH="$tmp/bin:$PATH" TEST_CALLS="$tmp/calls"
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
printf 'MAINT_REALM_AUTO="1"\n' > /etc/adam/maintain.env
printf 'v2.7.0\n' > /etc/adam-realm/version.txt
cat > /etc/adam-realm/rules/a.env <<'ENV'
RULE_ENABLED="1"
RULE_LIP="::"
RULE_LPORT="19084"
RULE_PROTO="tcp"
RULE_RHOST="target.example.test"
RULE_RPORT="8443"
ENV
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
case "$*" in
    'restart -- adam-realm')
        if test "${FAIL_NEW_REALM-0}" = 1 && /usr/local/bin/realm --version | grep -Fq '2.99.7'; then exit 1; fi ;;
esac
TOOL
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
printf '%s\n' 'LISTEN 0 50 [::]:19084 [::]:*'
TOOL
chmod +x "$tmp/bin/"*
printf '#!/bin/sh\necho "realm 2.7.0"\n' > /usr/local/bin/realm
chmod +x /usr/local/bin/realm
FAIL_NEW_REALM=1 "$ADAM" maintain
test "$(/usr/local/bin/realm --version)" = 'realm 2.7.0'
test "$(cat /etc/adam-realm/version.txt)" = v2.7.0
grep -Fq 'Realm update: rolled back to the previous binary' /var/log/adam-maintain.log
test "$(grep -c '^restart -- adam-realm$' "$TEST_CALLS")" = 2
"$ADAM" maintain
test "$(/usr/local/bin/realm --version)" = 'realm 2.99.7'
test "$(/usr/local/bin/realm.previous --version)" = 'realm 2.7.0'
test "$(cat /etc/adam-realm/version.txt)" = v2.99.7
grep -Fq 'Realm updated to v2.99.7' /var/log/adam-maintain.log
printf 'PASS scheduled Realm updates and digest fallback contract\n'
