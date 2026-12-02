#!/bin/sh
set -eu
test -e /.dockerenv
ADAM=${1:?pass the path to adam-core}
fixture=${2:?pass the certificate fixture directory}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent SVC_INIT_OVERRIDE=systemd TEST_CALLS="$tmp/calls"
unset ADAM_ROOT_PREFIX
xr=/etc/adam-xray
mkdir -p "$tmp/bin" "$xr/nodes" "$xr/forward" "$xr/conf.d" /opt/adam-xray /etc/systemd/system
export PATH="$tmp/bin:$PATH"
printf 'adam-xray:x:28776:\n' >> /etc/group
printf 'adam-xray:x:28776:28776:Xray:/nonexistent:/bin/false\n' >> /etc/passwd
printf 'XRAY_CN_BLOCK="0"\n' > "$xr/adam-xray.env"
cat > /opt/adam-xray/xray <<'TOOL'
#!/bin/sh
set -eu
test "$XRAY_LOCATION_ASSET" = /opt/adam-xray
printf 'xray %s\n' "$*" >> "$TEST_CALLS"
test "$*" = 'run -test -confdir /etc/adam-xray/conf.d'
test "${XRAY_TEST_REJECT-}" != 1
TOOL
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
test "${XRAY_TEST_RESTART-}:${1}" != 1:restart
TOOL
cat > "$tmp/bin/timedatectl" <<'TOOL'
#!/bin/sh
printf 'time %s\n' "$*" >> "$TEST_CALLS"
test "$1" != show || printf 'no\n'
TOOL
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
printf '%s\n' 'LISTEN 0 50 0.0.0.0:18443 0.0.0.0:*' 'LISTEN 0 50 0.0.0.0:18444 0.0.0.0:*' 'LISTEN 0 50 0.0.0.0:18445 0.0.0.0:*' 'UNCONN 0 0 [::]:19001 [::]:*' 'LISTEN 0 50 [::]:19001 [::]:*'
TOOL
chmod +x /opt/adam-xray/xray "$tmp/bin/"*
cat > "$xr/forward/f01.env" <<'ENV'
FWD_ID="f01"
FWD_ENABLED="1"
FWD_LIP="::"
FWD_LPORT="19001"
FWD_RHOST="[2001:db8::2]"
FWD_RPORT="9043"
FWD_FOLLOW="1"
ENV
printf 'FWD_ID="off"\nFWD_ENABLED="0"\n' > "$xr/forward/off.env"
printf 'FWD_ID="bad"\nFWD_ENABLED="1"\nFWD_LPORT="99999"\n' > "$xr/forward/bad.env"
printf 'N_TYPE="vision"\nN_PORT="18443"\nN_SNI="current.example.test"\n' > "$xr/nodes/vision.env"
cat > "$xr/conf.d/10-in-vision.json" <<'JSON'
{"inbounds":[{"streamSettings":{"realitySettings":{"serverNames":["stale.example.test"],"maxTimeDiff":60000,"privateKey":"test"},"network":"tcp"}}]}
JSON
cat > "$xr/nodes/origin.env" <<'ENV'
N_TYPE="xhttp-cdn"
N_ORIGIN="tls"
N_PORT="18444"
N_DOMAIN="origin.example.test"
ENV
printf 'N_TYPE="xhttp-tls"\nN_PORT="18445"\nN_CERT_SRC="%s/fullchain.pem"\nN_KEY_SRC="%s/privkey.pem"\n' "$fixture" "$fixture" > "$xr/nodes/external.env"
"$ADAM" xray repair
base="$xr/conf.d/00-base.json"
fwd="$xr/conf.d/20-forward.json"
vision="$xr/conf.d/10-in-vision.json"
grep -Fq '"fwd-f01"' "$base"
grep -Fq '"127.0.0.0/8"' "$base"
grep -Fq '"fc00::/7"' "$base"
if grep -Fq '"::ffff:0:0/96"' "$base"; then exit 1; fi
grep -Fq '"address": "2001:db8::2"' "$fwd"
grep -Fq '"port": 19001' "$fwd"
grep -Fq '"network": "tcp,udp"' "$fwd"
grep -Fq '"followRedirect": true' "$fwd"
if grep -qE 'fwd-(off|bad)' "$fwd"; then exit 1; fi
grep -Fq '"current.example.test"' "$vision"
grep -Fq '"maxTimeDiff": 60000' "$vision"
test "$(stat -c '%u:%g:%a' "$vision")" = '0:28776:640'
grep -Fxq 'Environment="XRAY_LOCATION_ASSET=/opt/adam-xray"' /etc/systemd/system/adam-xray.service
grep -Fxq 'time set-ntp true' "$TEST_CALLS"
grep -Fxq 'xray run -test -confdir /etc/adam-xray/conf.d' "$TEST_CALLS"
grep -Fxq 'restart -- adam-xray' "$TEST_CALLS"
grep -Fxq 'enable -- adam-xray' "$TEST_CALLS"
test "$(stat -c '%u:%g:%a' "$xr/certs/origin/privkey.pem")" = '0:28776:640'
grep -Fq "BEGIN CERTIFICATE" "$xr/certs/origin/fullchain.pem"
test "$(sha256sum < "$fixture/fullchain.pem")" = "$(sha256sum < "$xr/certs/external/fullchain.pem")"
rm -f "$xr/certs/external/fullchain.pem"
"$ADAM" certs sync --json > "$tmp/cert-sync"
grep -Fq '"service": "xray:external"' "$tmp/cert-sync"
test "$(sha256sum < "$fixture/fullchain.pem")" = "$(sha256sum < "$xr/certs/external/fullchain.pem")"
cp "$vision" "$tmp/vision"
cp "$fwd" "$tmp/forward"
printf 'N_TYPE="vision"\nN_PORT="18443"\nN_SNI="daily.example.test"\n' > "$xr/nodes/vision.env"
printf 'FWD_ENABLED="0"\n' > "$xr/forward/f01.env"
: > "$TEST_CALLS"
if XRAY_TEST_REJECT=1 "$ADAM" xray repair; then exit 1; fi
test "$(sha256sum < "$tmp/vision")" = "$(sha256sum < "$vision")"
test "$(sha256sum < "$tmp/forward")" = "$(sha256sum < "$fwd")"
if grep -Fxq 'restart -- adam-xray' "$TEST_CALLS"; then exit 1; fi
if XRAY_TEST_RESTART=1 "$ADAM" xray repair; then exit 1; fi
test "$(sha256sum < "$tmp/vision")" = "$(sha256sum < "$vision")"
test "$(sha256sum < "$tmp/forward")" = "$(sha256sum < "$fwd")"
: > "$TEST_CALLS"
"$ADAM" maintain
grep -Fq '"daily.example.test"' "$vision"
grep -Fxq 'restart -- adam-xray' "$TEST_CALLS"
: > "$TEST_CALLS"
"$ADAM" maintain
if grep -Fxq 'restart -- adam-xray' "$TEST_CALLS"; then exit 1; fi
for tool in rc-service rc-update; do
    cat > "$tmp/bin/$tool" <<'TOOL'
#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TEST_CALLS"
TOOL
    chmod +x "$tmp/bin/$tool"
done
SVC_INIT_OVERRIDE=openrc "$ADAM" xray repair
test ! -e "$fwd"
grep -Fxq 'command_user="adam-xray:adam-xray"' /etc/init.d/adam-xray
grep -Fxq 'rc-service adam-xray restart' "$TEST_CALLS"
grep -Fxq 'rc-update add adam-xray default' "$TEST_CALLS"
printf 'PASS Xray repair and daily reconciliation contract\n'
