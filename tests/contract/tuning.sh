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
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent SVC_INIT_OVERRIDE=none
unset ADAM_ROOT_PREFIX GITHUB_TOKEN HTTP_PROXY NO_PROXY no_proxy
mkdir -p "$tmp/bin" "$tmp/kernel" /usr/local/bin
export PATH="$tmp/bin:$PATH" TEST_CALLS="$tmp/calls" TEST_KERNEL="$tmp/kernel"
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
cat > "$tmp/bin/sysctl" <<'TOOL'
#!/bin/sh
case "$1" in
    -n)
        case "$2" in
            net.ipv6.bindv6only) echo 0 ;;
            net.ipv6.conf.*.disable_ipv6) cat "$TEST_KERNEL/$2" ;;
            *) echo fixture ;;
        esac ;;
    -w)
        key=${2%%=*}
        value=${2#*=}
        if test "${FAIL_SYSCTL-0}:$key:$value" = '1:net.ipv6.conf.default.disable_ipv6:0'; then exit 1; fi
        printf '%s\n' "$value" > "$TEST_KERNEL/$key" ;;
esac
TOOL
cat > "$tmp/bin/ip" <<'TOOL'
#!/bin/sh
if test "$1" = -4; then
    printf 'default via 192.0.2.1 dev eth0\n'
else
    printf 'default via 2001:db8::1 dev eth1\n'
fi
TOOL
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
TOOL
cat > "$tmp/bin/resolvectl" <<'TOOL'
#!/bin/sh
printf 'resolvectl %s\n' "$*" >> "$TEST_CALLS"
TOOL
cat > "$tmp/bin/bash" <<'TOOL'
#!/bin/sh
shift 2
test "$1" = -n
shift 2
exec /bin/sh -n "$@"
TOOL
chmod +x "$tmp/bin/"*
for target in all default lo; do
    printf '1\n' > "$TEST_KERNEL/net.ipv6.conf.$target.disable_ipv6"
done
cp /etc/resolv.conf "$tmp/resolv"
"$ADAM" tune dns set 1.1.1.1 8.8.8.8 9.9.9.9 4.2.2.2
grep -Fxq 'nameserver 1.1.1.1' /etc/resolv.conf
test "$(grep -c '^nameserver ' /etc/resolv.conf)" = 3
"$ADAM" tune dns restore
test "$(sha256sum < /etc/resolv.conf)" = "$(sha256sum < "$tmp/resolv")"
printf 'nameserver 127.0.0.53\n' > /etc/resolv.conf
SVC_INIT_OVERRIDE=systemd "$ADAM" tune dns set --dot 8.8.8.8 2001:4860:4860::8888
grep -Fxq 'DNSOverTLS=opportunistic' /etc/systemd/resolved.conf.d/90-adam-dns.conf
grep -Fxq 'resolvectl dns eth0 8.8.8.8' "$TEST_CALLS"
grep -Fxq 'resolvectl dns eth1 8.8.8.8' "$TEST_CALLS"
SVC_INIT_OVERRIDE=systemd "$ADAM" tune dns restore
test ! -e /etc/systemd/resolved.conf.d/90-adam-dns.conf
cat "$tmp/resolv" > /etc/resolv.conf
printf 'label ::1/128 0\nprecedence ::/0 40' > /etc/gai.conf
"$ADAM" tune prefer ipv4
grep -Fxq 'label ::1/128 0' /etc/gai.conf
grep -Fxq 'precedence ::ffff:0:0/96 100' /etc/gai.conf
"$ADAM" tune prefer ipv6
grep -Fxq 'precedence ::/0 100' /etc/gai.conf
"$ADAM" tune prefer restore
test "$(cat /etc/gai.conf)" = "$(printf 'label ::1/128 0\nprecedence ::/0 40')"
if "$ADAM" --yes tune ipv6 off; then exit 1; fi
if FAIL_SYSCTL=1 "$ADAM" tune ipv6 on; then exit 1; fi
test "$(cat "$TEST_KERNEL/net.ipv6.conf.all.disable_ipv6")" = 1

mkdir -p /etc/snell /etc/adam-realm/rules /etc/adam-xray/conf.d /etc/adam-xray/forward /opt/adam-xray
printf '#!/bin/sh\nexit 0\n' > "$tmp/entry"
cp "$tmp/entry" /usr/local/bin/snell-server
cp "$tmp/entry" /usr/local/bin/realm
cp "$tmp/entry" /opt/adam-xray/xray
chmod +x /usr/local/bin/snell-server /usr/local/bin/realm /opt/adam-xray/xray
printf 'snell:x:28759:\nadam-realm:x:28760:\nadam-xray:x:28761:\n' >> /etc/group
printf 'snell:x:28759:28759:Snell:/nonexistent:/bin/false\nadam-realm:x:28760:28760:Realm:/nonexistent:/bin/false\nadam-xray:x:28761:28761:Xray:/nonexistent:/bin/false\n' >> /etc/passwd
printf '[snell-server]\nlisten = 0.0.0.0:19900\npsk = safe_fixture_key\n' > /etc/snell/snell-server.conf
cat > /etc/adam-realm/rules/r01.env <<'ENV'
RULE_ENABLED="1"
RULE_LIP="0.0.0.0"
RULE_LPORT="19901"
RULE_PROTO="tcp"
RULE_RHOST="upstream.example.test"
RULE_RPORT="8080"
ENV
cat > /etc/adam-xray/forward/f01.env <<'ENV'
FWD_ID="f01"
FWD_ENABLED="1"
FWD_LIP="0.0.0.0"
FWD_LPORT="19902"
FWD_RHOST="upstream.example.test"
FWD_RPORT="8080"
ENV
printf '{"inbounds":[{"listen":"0.0.0.0"}]}\n' > /etc/adam-xray/conf.d/10-in-a.json
"$ADAM" tune ipv6 on
grep -Fxq 'listen = 0.0.0.0:19900,[::]:19900' /etc/snell/snell-server.conf
grep -Fxq 'RULE_LIP="::"' /etc/adam-realm/rules/r01.env
grep -Fxq 'FWD_LIP="::"' /etc/adam-xray/forward/f01.env
grep -Fq '"listen": "::"' /etc/adam-xray/conf.d/10-in-a.json
"$ADAM" --yes tune tcpfit-update
"$ADAM" tune tcp status | grep -Fxq 'status'
if "$ADAM" --yes tune xanmod; then exit 1; fi
printf 'PASS native host tuning with IPv6 rollback and managed listener adaptation\n'
