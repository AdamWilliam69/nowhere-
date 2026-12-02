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
mkdir -p "$tmp/bin" /opt/adam-xray /etc/adam /etc/adam-xray/nodes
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
xr=/etc/adam-xray
bin=/opt/adam-xray/xray
cat > "$bin" <<'TOOL'
#!/bin/sh
case "$1" in
    version) printf '%s\n' 'Xray 26.51.7' ;;
    run) test "$(cat /opt/adam-xray/geoip.dat)" = 'old geo data' ;;
esac
TOOL
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
case "$*" in
    'restart -- adam-xray')
        if test "${FAIL_NEW_XRAY-0}" = 1 && /opt/adam-xray/xray version | grep -Fq '26.52.2'; then exit 1; fi ;;
esac
TOOL
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
printf '%s\n' 'LISTEN 0 50 0.0.0.0:19444 0.0.0.0:*'
TOOL
chmod +x "$bin" "$tmp/bin/"*
printf 'old geo data' > /opt/adam-xray/geoip.dat
printf 'retained geosite data' > /opt/adam-xray/geosite.dat
printf 'N_TYPE="ss2022"\nN_PORT="19444"\n' > "$xr/nodes/ss.env"
printf 'XRAY_AUTO_UPDATE="1"\nXRAY_CHANNEL="stable"\n' > "$xr/adam-xray.env"
"$ADAM" maintain
test "$("$bin" version)" = 'Xray 26.51.7'
printf 'XRAY_AUTO_UPDATE="1"\nXRAY_CHANNEL="prerelease"\n' > "$xr/adam-xray.env"
FAIL_XRAY_VALIDATE=1 "$ADAM" maintain
test "$("$bin" version)" = 'Xray 26.51.7'
test ! -e "$bin.previous"
grep -Fq 'Xray configuration validation failed' /var/log/adam-maintain.log
FAIL_NEW_XRAY=1 "$ADAM" maintain
test "$("$bin" version)" = 'Xray 26.51.7'
test "$(cat /opt/adam-xray/geoip.dat)" = 'old geo data'
grep -Fq 'Xray update: rolled back to the previous binary' /var/log/adam-maintain.log
test "$(grep -c '^restart -- adam-xray$' "$TEST_CALLS")" = 2
"$ADAM" maintain
test "$("$bin" version)" = 'Xray 26.52.2'
test "$(cat /opt/adam-xray/geoip.dat)" = 'new geo data'
test "$(cat /opt/adam-xray/geosite.dat)" = 'retained geosite data'
test "$(cat /opt/adam-xray/geoip.dat.previous)" = 'old geo data'
grep -Fq 'Xray updated to v26.52.2' /var/log/adam-maintain.log
printf 'PASS Xray update channel, staged configuration and geographic data rollback contract\n'
