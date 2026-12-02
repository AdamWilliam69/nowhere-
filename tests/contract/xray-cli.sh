#!/bin/sh
set -eu
test -e /.dockerenv
ADAM=$1
fixture=$2
tmp=$(mktemp -d)
proxy_pid=
cleanup() {
    if test -n "$proxy_pid"; then kill "$proxy_pid" 2>/dev/null || true; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent SVC_INIT_OVERRIDE=none
unset ADAM_ROOT_PREFIX GITHUB_TOKEN GH_TOKEN HTTP_PROXY NO_PROXY no_proxy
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
file_hash() { sha256sum "$1" | cut -d' ' -f1; }
run() { "$ADAM" --non-interactive xray "$@"; }
run install --tag 26.52.2 --host server.example.com --auto on
grep -Fx 'XRAY_AUTO_UPDATE="0"' "$xr/adam-xray.env"
test -x /opt/adam-xray/xray
grep -Fq '"100.64.0.0/10"' "$xr/conf.d/00-base.json"
if grep -Fq '"::ffff:0:0/96"' "$xr/conf.d/00-base.json"; then exit 1; fi
run add --tag vision --type vision --sni one.example.com --port 19443
run add --tag enc --type venc --port 19444 --name 'Node & A' --path /special
run add --tag ss --type ss2022 --port 19445 --method 2022-blake3-aes-256-gcm
run add --tag cdn --type xhttp-cdn --port 19446 --client-port 8443 --domain cdn.example.com
run add --tag cdnplain --type xhttp-cdn --port 19447 --domain plain.example.com --origin plain --encryption x25519
run add --tag real --type xhttp-reality --port 19448 --sni two.example.com
run add --tag tls --type xhttp-tls --port 19449 --domain cdn.example.com \
    --cert "$xr/certs/cdn/fullchain.pem" --key "$xr/certs/cdn/privkey.pem"
test "$(stat -c %a "$xr/nodes/vision.env")" = 600
test "$(stat -c %a "$xr/conf.d/10-in-vision.json")" = 640
test "$(stat -c %a "$xr/certs/cdn/privkey.pem")" = 640
grep -Eq '"privateKey": "[A-Za-z0-9_-]{43}"' "$xr/conf.d/10-in-vision.json"
grep -Fq '"maxTimeDiff": 60000' "$xr/conf.d/10-in-vision.json"
grep -Fq '"mldsa65Seed"' "$xr/conf.d/10-in-vision.json"
test "$(run list --json | grep -o '"tag":' | wc -l)" = 7
run links vision | grep -Eq '^vless://.*@server.example.com:19443.*security=reality.*sid='
run links enc | grep -Fq 'encryption=mlkem768x25519plus.native.0rtt.public'
run links enc | grep -Fq '#Node%20&%20A'
run links ss | grep -Eq '^ss://[^@]+@server.example.com:19445#ss'
run links cdn | grep -Fq '@cdn.example.com:8443?'
run links tls | grep -Fq '@server.example.com:19449?'
grep -Fq '"security": "none"' "$xr/conf.d/10-in-cdnplain.json"
grep -Fq 'native.600s.xsecret' "$xr/conf.d/10-in-cdnplain.json"
cp "$xr/conf.d/10-in-vision.json" "$tmp/vision-before.json"
cp "$xr/nodes/vision.env" "$tmp/vision-before.env"
if FAIL_XRAY_VALIDATE=1 run edit vision --sni fail.example.com; then exit 1; fi
test "$(file_hash "$tmp/vision-before.json")" = "$(file_hash "$xr/conf.d/10-in-vision.json")"
test "$(file_hash "$tmp/vision-before.env")" = "$(file_hash "$xr/nodes/vision.env")"
run edit vision --sni renamed.example.com --port 19450 --rotate-short-ids --rotate-pq
run edit real --rotate-xhttp --fp firefox
run links vision | grep -Fq 'sni=renamed.example.com'
run links real | grep -Fq 'fp=firefox'
test "$(file_hash "$tmp/vision-before.env")" != "$(file_hash "$xr/nodes/vision.env")"
if run add --type vision --tag taken --port 19450 --sni example.com; then exit 1; fi
test ! -e "$xr/nodes/taken.env"
if run add --type vision --tag ../escape --port 19457 --sni example.com; then exit 1; fi
run set-host 2001:db8::1
run links vision | grep -Fq '@[2001:db8::1]:19450?'
run cnblock off
test "$(run cnblock)" = false
run health
run delete tls
test ! -e "$xr/certs/tls/privkey.pem"
run del vision
test ! -e "$xr/nodes/vision.env"
test ! -e "$xr/conf.d/10-in-vision.json"
if "$ADAM" --yes --non-interactive xray uninstall; then exit 1; fi
test -x /opt/adam-xray/xray
"$ADAM" xray uninstall
test ! -e /opt/adam-xray/xray
test -f "$xr/nodes/real.env"
run install --tag 26.52.2 --host server.example.com
run links real | grep -Fq '@server.example.com:19448?'
if "$ADAM" --yes --non-interactive xray uninstall --purge; then exit 1; fi
test -x /opt/adam-xray/xray
"$ADAM" xray uninstall --purge
test ! -e "$xr"
printf 'PASS Xray native install, six node types, links, edit rollback and uninstall contract\n'
