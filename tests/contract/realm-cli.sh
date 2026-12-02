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
mkdir -p "$tmp/bin" /usr/local/bin /etc/systemd/system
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

printf 'adam-realm:x:28770:\n' >> /etc/group
printf 'adam-realm:x:28770:28770:Realm:/nonexistent:/bin/false\n' >> /etc/passwd
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
if test "$*" = "restart -- adam-realm" && grep -Fq 'reject.example.test' /etc/adam-realm/config.toml; then
    exit 1
fi
TOOL
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
case "$*" in
    '-H -tln'|'-H -uln')
        for port in 19100 19101 19102 19103; do
            printf 'LISTEN 0 50 0.0.0.0:%s 0.0.0.0:*\n' "$port"
        done ;;
esac
TOOL
chmod +x "$tmp/bin/"*
"$ADAM" --non-interactive realm install
test "$(/usr/local/bin/realm --version)" = 'realm 2.99.7'
test "$(cat /etc/adam-realm/version.txt)" = v2.99.7
"$ADAM" pf add --listen 0.0.0.0:19100 --remote target.example.test:8443 --protocol tcp --send-proxy
cfg=/etc/adam-realm/config.toml
grep -Fxq 'remote = "target.example.test:8443"' "$cfg"
grep -Fxq 'network = { no_tcp = false, use_udp = false, send_proxy = true, send_proxy_version = 2 }' "$cfg"
if "$ADAM" pf add --listen 0.0.0.0:19100 --remote collision.example.test:8443 --protocol tcp; then exit 1; fi
if "$ADAM" realm edit r01 --remote reject.example.test:8443; then exit 1; fi
grep -Fxq 'remote = "target.example.test:8443"' "$cfg"
test ! -e /etc/adam-realm/run-as-root
"$ADAM" realm edit r01 --remote changed.example.test:8443
grep -Fxq 'remote = "changed.example.test:8443"' "$cfg"
"$ADAM" realm batch --ports 19101-19102 --remote target.example.test
grep -Fxq 'remote = "target.example.test:19101"' "$cfg"
grep -Fxq 'remote = "target.example.test:19102"' "$cfg"
"$ADAM" realm batch --ports 19103 --remote target.example.test:8433
grep -Fxq 'remote = "target.example.test:8433"' "$cfg"
"$ADAM" realm tune --dns-mode ipv6_first >/dev/null 2>&1 && exit 1
"$ADAM" realm tune --dns-mode ipv6_then_ipv4 --tcp-timeout 10
grep -Fxq 'mode = "ipv6_then_ipv4"' "$cfg"
grep -Fxq 'tcp_timeout = 10' "$cfg"
"$ADAM" realm export "$tmp/realm.tgz"
test "$(stat -c %a "$tmp/realm.tgz")" = 600
"$ADAM" realm toggle r01
if grep -Fq 'changed.example.test' "$cfg"; then exit 1; fi
"$ADAM" realm delete r01
if test -e /etc/adam-realm/rules/r01.env; then exit 1; fi
"$ADAM" realm import "$tmp/realm.tgz"
grep -Fxq 'remote = "changed.example.test:8443"' "$cfg"
"$ADAM" realm list --json | grep -Fq '"id":"r01"'
if "$ADAM" --yes realm uninstall; then exit 1; fi
test -x /usr/local/bin/realm
printf 'PASS Realm CLI install, rule transactions, batch, tuning and archives\n'
