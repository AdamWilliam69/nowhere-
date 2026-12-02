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
export ADAM_LANG=en SVC_INIT_OVERRIDE=systemd ADAM_LEGACY_SCRIPT=/nonexistent
if test -f /etc/alpine-release; then
    export SVC_INIT_OVERRIDE=openrc
    mkdir -p /etc/crontabs
fi
export TEST_CALLS="$tmp/calls" TEST_STATUS="$tmp" TEST_PEMS="$pems"
unset ADAM_ROOT_PREFIX GITHUB_TOKEN GH_TOKEN HTTP_PROXY NO_PROXY no_proxy
mkdir -p "$tmp/bin" /etc/adam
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
printf 'systemctl %s\n' "$*" >> "$TEST_CALLS"
unit=
for unit in "$@"; do :; done
case "$1" in
    is-active) test -f "$TEST_STATUS/$unit.active" ;;
    is-enabled) test -f "$TEST_STATUS/$unit.enabled" ;;
    restart)
        if test "$unit" = nowhere && test -f "$TEST_STATUS/fail"; then
            rm -f "$TEST_STATUS/fail" "$TEST_STATUS/$unit.active"
            exit 1
        fi
        touch "$TEST_STATUS/$unit.active" ;;
    enable) touch "$TEST_STATUS/$unit.enabled" ;;
    disable) rm -f "$TEST_STATUS/$unit.enabled" "$TEST_STATUS/$unit.active" ;;
esac
TOOL
cat > "$tmp/bin/rc-service" <<'TOOL'
#!/bin/sh
printf 'rc-service %s\n' "$*" >> "$TEST_CALLS"
unit=$1
case "$2" in
    status) test -f "$TEST_STATUS/$unit.active" ;;
    restart)
        if test "$unit" = nowhere && test -f "$TEST_STATUS/fail"; then
            rm -f "$TEST_STATUS/fail" "$TEST_STATUS/$unit.active"
            exit 1
        fi
        touch "$TEST_STATUS/$unit.active" ;;
    start) touch "$TEST_STATUS/$unit.active" ;;
    stop) rm -f "$TEST_STATUS/$unit.active" ;;
esac
TOOL
cat > "$tmp/bin/rc-update" <<'TOOL'
#!/bin/sh
printf 'rc-update %s\n' "$*" >> "$TEST_CALLS"
case "$1" in
    add) touch "$TEST_STATUS/$2.enabled" ;;
    del) rm -f "$TEST_STATUS/$2.enabled" ;;
    show)
        for file in "$TEST_STATUS"/*.enabled; do
            if test -f "$file"; then
                name=${file##*/}
                printf ' %s | default\n' "${name%.enabled}"
            fi
        done ;;
esac
TOOL
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
if test -f "$TEST_STATUS/nowhere.active"; then
    port=$(sed -n 's/^PORT_VALUE="\(.*\)"$/\1/p' /etc/nowhere/nowhere.env)
    printf 'LISTEN 0 128 127.0.0.1:%s 0.0.0.0:* users:(("nowhere",pid=12,fd=4))\n' "$port"
fi
if test -f "$TEST_STATUS/snell.active"; then
    port=$(sed -n 's/^listen = 0.0.0.0:\([0-9]*\).*$/\1/p' /etc/snell/snell-server.conf)
    printf 'LISTEN 0 128 127.0.0.1:%s 0.0.0.0:* users:(("snell-server",pid=13,fd=4))\n' "$port"
fi
TOOL
cat > "$tmp/bin/ufw" <<'TOOL'
#!/bin/sh
printf 'ufw %s\n' "$*" >> "$TEST_CALLS"
case "$*" in
    status) printf '%s\n' 'Status: active' ;;
    'show added') printf '%s\n' 'ufw allow 22/tcp' ;;
esac
TOOL
cat > "$tmp/bin/certbot" <<'TOOL'
#!/bin/sh
set -eu
printf 'certbot %s\n' "$*" >> "$TEST_CALLS"
test -f /run/nowhere-certbot-renewing
grep -Fqx 'ufw allow 80/tcp' "$TEST_CALLS"
mkdir -p /etc/letsencrypt/live/portal.example.test
cp "$TEST_PEMS/fullchain.pem" "$TEST_PEMS/privkey.pem" /etc/letsencrypt/live/portal.example.test
TOOL
chmod +x "$tmp/bin/"*
printf 'MAINT_NOWHERE_AUTO="1"\n' > /etc/adam/maintain.env
cat > "$tmp/profile" <<'PROFILE'
APPLY_LANG=en
APPLY_NOWHERE_ENABLE=1
APPLY_NOWHERE_DOMAIN=portal.example.test
APPLY_NOWHERE_PORT=19666
APPLY_NOWHERE_NET=tcp
APPLY_NOWHERE_TLS_MODE=2
APPLY_NOWHERE_CERT_METHOD=letsencrypt-http
APPLY_NOWHERE_EMAIL=admin@example.test
APPLY_NOWHERE_MORPH_GRADE=core
APPLY_NOWHERE_MORPH_CIPHER=aes
APPLY_SNELL_ENABLE=1
APPLY_SNELL_PORT=19667
APPLY_SNELL_MODE=unshaped
APPLY_SNELL_DNS_PREF=prefer-ipv4
APPLY_MAINT_WATCHDOG=0
APPLY_MAINT_DAILY_RESTART=1
APPLY_FIREWALL_SYNC=1
PROFILE
"$ADAM" --non-interactive apply "$tmp/profile" --dry-run
test ! -e /usr/local/bin/nowhere
test ! -e "$TEST_CALLS"
"$ADAM" --non-interactive apply "$tmp/profile"
test -f "$tmp/nowhere.active"
test -f "$tmp/snell.active"
test -f "$tmp/nowhere.enabled"
test -f "$tmp/snell.enabled"
if test "$SVC_INIT_OVERRIDE" = openrc; then
    test -x /etc/init.d/nowhere
    test -x /etc/init.d/snell
    grep -Fq 'maintain' /etc/crontabs/root
else
    test -f /etc/systemd/system/adam-maintain.timer
fi
test "$(cat /etc/adam/lang)" = en
grep -Fqx 'MAINT_NOWHERE_AUTO="1"' /etc/adam/maintain.env
grep -Fqx 'MAINT_WATCHDOG="0"' /etc/adam/maintain.env
grep -Fqx 'MAINT_DAILY_RESTART="1"' /etc/adam/maintain.env
grep -Fq 'tls=2&crt=/etc/nowhere/certs/active/fullchain.pem' /etc/nowhere/.service.env
grep -Fq 'morph=1&grade=core&cipher=aes' /etc/nowhere/.service.env
grep -Fqx 'dns-ip-preference = prefer-ipv4' /etc/snell/snell-server.conf
grep -Fq 'certbot certonly --non-interactive' "$TEST_CALLS"
grep -Fqx 'ufw --force delete allow 80/tcp' "$TEST_CALLS"
grep -Fqx 'ufw allow 19666/tcp' "$TEST_CALLS"
grep -Fqx 'ufw allow 19667/tcp' "$TEST_CALLS"
if grep -Fqx 'ufw allow 22/tcp' "$TEST_CALLS"; then exit 1; fi
key=$(grep '^SHARED_KEY_VALUE=' /etc/nowhere/nowhere.env)
psk=$(grep '^psk = ' /etc/snell/snell-server.conf)
"$ADAM" --non-interactive apply "$tmp/profile"
test "$key" = "$(grep '^SHARED_KEY_VALUE=' /etc/nowhere/nowhere.env)"
test "$psk" = "$(grep '^psk = ' /etc/snell/snell-server.conf)"
before=$(sha256sum /etc/nowhere/nowhere.env)
touch "$tmp/fail"
sed 's/APPLY_NOWHERE_PORT=19666/APPLY_NOWHERE_PORT=19668/' "$tmp/profile" > "$tmp/failure"
if "$ADAM" --non-interactive apply "$tmp/failure"; then exit 1; fi
test "$before" = "$(sha256sum /etc/nowhere/nowhere.env)"
test -f "$tmp/nowhere.active"
APPLY_LANG=zh "$ADAM" --non-interactive apply --env
test "$(cat /etc/adam/lang)" = zh
printf 'PASS production apply provisions services, issues TLS, syncs firewall and restores failed activation\n'
