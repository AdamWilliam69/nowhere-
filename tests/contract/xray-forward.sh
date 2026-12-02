#!/bin/sh
set -eu
test -e /.dockerenv
ADAM=$1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" /opt/adam-xray /etc/adam-xray/forward /etc/adam-xray/conf.d /etc/systemd/system
export PATH="$tmp/bin:$PATH" TEST_ACTIVE="$tmp/active" TEST_ENABLED="$tmp/enabled" TEST_FAIL="$tmp/fail"
export ADAM_LEGACY_SCRIPT=/nonexistent SVC_INIT_OVERRIDE=systemd ADAM_LANG=en
unset ADAM_ROOT_PREFIX
cat > /opt/adam-xray/xray <<'TOOL'
#!/bin/sh
case "$1" in
    version) echo 'Xray 26.52.2' ;;
    run) test -f /etc/adam-xray/conf.d/00-base.json ;;
esac
TOOL
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
case "$1" in
    is-active) test -e "$TEST_ACTIVE" ;;
    is-enabled) test -e "$TEST_ENABLED" ;;
    restart)
        if test -f "$TEST_FAIL"; then
            rm -f "$TEST_FAIL" "$TEST_ACTIVE"
            exit 1
        fi
        touch "$TEST_ACTIVE" ;;
    start) touch "$TEST_ACTIVE" ;;
    stop) rm -f "$TEST_ACTIVE" ;;
    enable) touch "$TEST_ENABLED" ;;
    disable) rm -f "$TEST_ENABLED" "$TEST_ACTIVE" ;;
esac
TOOL
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
test -e "$TEST_ACTIVE" || exit 0
for rule in /etc/adam-xray/forward/*.env; do
    test -f "$rule" || continue
    grep -Fqx 'FWD_ENABLED="1"' "$rule" || continue
    proto=$(sed -n 's/^FWD_PROTO="\(.*\)"$/\1/p' "$rule")
    case "$2:$proto" in
        -tln:udp|-uln:tcp) continue ;;
    esac
    port=$(sed -n 's/^FWD_LPORT="\(.*\)"$/\1/p' "$rule")
    if test -n "$port"; then
        printf 'LISTEN 0 100 0.0.0.0:%s 0.0.0.0:*\n' "$port"
    fi
done
TOOL
chmod +x /opt/adam-xray/xray "$tmp/bin/"*
xr=/etc/adam-xray
run() { "$ADAM" --non-interactive xray fwd "$@"; }
id=$(run add --listen 127.0.0.1 --port 19451 --target localhost --target-port 19666 --remark 'local test' --follow-redirect)
test "$id" = f01
test -e "$TEST_ACTIVE"
test -e "$TEST_ENABLED"
test "$(stat -c %a "$xr/forward/f01.env")" = 600
grep -Fq '"protocol": "dokodemo-door"' "$xr/conf.d/20-forward.json"
grep -Fq '"followRedirect": true' "$xr/conf.d/20-forward.json"
grep -Fq '"network": "tcp,udp"' "$xr/conf.d/20-forward.json"
grep -Fq '"fwd-f01"' "$xr/conf.d/00-base.json"
run list --json | grep -Fq '"remark":"local test"'
probe=$(run test f01)
printf '%s\n' "$probe" | grep -Fq 'localhost:19666'
run add --proto udp --port 19452 --target '[2001:db8::5]' --target-port 443
probe=$(run test f02)
printf '%s\n' "$probe" | grep -Fq 'UDP only'
run toggle f02
grep -Fx 'FWD_ENABLED="0"' "$xr/forward/f02.env"
test "$(grep -c '"tag":' "$xr/conf.d/20-forward.json")" = 1
run toggle f02
grep -Fx 'FWD_ENABLED="1"' "$xr/forward/f02.env"
if run add --id duplicate --proto udp --port 19452 --target localhost --target-port 19666; then exit 1; fi
test ! -e "$xr/forward/duplicate.env"
before=$(sha256sum "$xr/conf.d/20-forward.json")
touch "$TEST_FAIL"
if run delete f01; then exit 1; fi
test -e "$TEST_ACTIVE"
test -e "$TEST_ENABLED"
test -f "$xr/forward/f01.env"
test "$(sha256sum "$xr/conf.d/20-forward.json")" = "$before"
run delete f01
run delete f02
test ! -e "$xr/conf.d/20-forward.json"
test ! -e "$TEST_ACTIVE"
test ! -e "$TEST_ENABLED"
test "$(run list --json)" = '[]'
printf 'PASS Xray forwarding rule lifecycle, activation rollback and last-listener cleanup contract\n'
