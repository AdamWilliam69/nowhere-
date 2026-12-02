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
mkdir -p "$tmp/bin" /usr/local/bin /etc/adam /etc/nowhere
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
bin=/usr/local/bin/nowhere
cat > "$bin" <<'TOOL'
#!/bin/sh
printf 'nowhere 3.5.0\n'
TOOL
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
case "$*" in
    'restart -- nowhere')
        if test "${FAIL_NEW_NOWHERE-0}" = 1 && /usr/local/bin/nowhere --version | grep -Fq '3.5.2'; then exit 1; fi ;;
esac
TOOL
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
printf '%s\n' 'LISTEN 0 50 0.0.0.0:19666 0.0.0.0:*'
TOOL
chmod +x "$bin" "$tmp/bin/"*
printf 'existing restore point\n' > "$bin.previous"
printf 'v3.4.1\n' > /etc/nowhere/version.previous.txt
printf 'portal\n' > /etc/nowhere/role
printf 'PORT_VALUE="19666"\nNET_VALUE="tcp"\nMORPH_VALUE="1"\nMORPH_GRADE_VALUE="core"\n' > /etc/nowhere/nowhere.env
printf 'MAINT_NOWHERE_AUTO="1"\n' > /etc/adam/maintain.env
printf 'v3.1.9\n' > /etc/nowhere/version.txt
"$ADAM" maintain
test "$(cat /etc/nowhere/version.txt)" = v3.1.9
grep -q 'require upgrading its peers first' /var/log/adam-maintain.log
if test -e "$TEST_CALLS" && grep -q '^restart -- nowhere$' "$TEST_CALLS"; then exit 1; fi
printf 'v3.5.0\n' > /etc/nowhere/version.txt
FAIL_NEW_NOWHERE=1 "$ADAM" maintain
test "$("$bin" --version)" = 'nowhere 3.5.0'
test "$(cat /etc/nowhere/version.txt)" = v3.5.0
test "$(cat /etc/nowhere/version.previous.txt)" = v3.4.1
test "$(cat "$bin.previous")" = 'existing restore point'
test "$(grep -c '^restart -- nowhere$' "$TEST_CALLS")" = 2
grep -Fq 'Nowhere update: rolled back to the previous binary' /var/log/adam-maintain.log
"$ADAM" maintain
test "$("$bin" --version)" = 'nowhere 3.5.2'
test "$("$bin.previous" --version)" = 'nowhere 3.5.0'
test "$(cat /etc/nowhere/version.txt)" = v3.5.2
test "$(cat /etc/nowhere/version.previous.txt)" = v3.5.0
grep -Fq 'Nowhere updated to v3.5.2' /var/log/adam-maintain.log
printf 'PASS scheduled Nowhere update and rollback history contract\n'
