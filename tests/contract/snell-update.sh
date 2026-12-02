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
mkdir -p "$tmp/bin" /usr/local/bin /etc/snell/ports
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
bin=/usr/local/bin/snell-server
cat > "$bin" <<'TOOL'
#!/bin/sh
printf 'Snell Server v6.0.0b1\n' >&2
exit 1
TOOL
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
case "$*" in
    'restart -- snell-port@19551')
        if test "${FAIL_NEW_SNELL-0}" = 1 && /usr/local/bin/snell-server -v 2>&1 | grep -Fq 'v6.0.0b2'; then exit 1; fi ;;
esac
TOOL
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
printf '%s\n' 'LISTEN 0 50 0.0.0.0:19550 0.0.0.0:*' 'LISTEN 0 50 0.0.0.0:19551 0.0.0.0:*'
TOOL
chmod +x "$bin" "$tmp/bin/"*
printf 'v6.0.0b1\n' > /etc/snell/version.txt
printf '[snell-server]\nlisten = 0.0.0.0:19550\n' > /etc/snell/snell-server.conf
printf '[snell-server]\nlisten = 0.0.0.0:19551\n' > /etc/snell/ports/19551.conf
printf 'SNELL_AUTO_UPDATE="1"\nSNELL_CHANNEL="stable"\n' > /etc/snell/adam-snell.env
"$ADAM" maintain
test "$(cat /etc/snell/version.txt)" = v6.0.0b1
test ! -e "$bin.previous"
printf 'SNELL_AUTO_UPDATE="1"\nSNELL_CHANNEL="beta"\n' > /etc/snell/adam-snell.env
FAIL_NEW_SNELL=1 "$ADAM" maintain
test "$("$bin" -v 2>&1 || true)" = 'Snell Server v6.0.0b1'
test "$(cat /etc/snell/version.txt)" = v6.0.0b1
test "$(grep -c '^restart -- snell-port@19551$' "$TEST_CALLS")" = 2
grep -Fq 'Snell update: rolled back to the previous binary' /var/log/adam-maintain.log
"$ADAM" maintain
test "$("$bin" -v 2>&1 || true)" = 'Snell Server v6.0.0b2'
test "$(cat /etc/snell/version.txt)" = v6.0.0b2
grep -Fq 'Snell updated to v6.0.0b2' /var/log/adam-maintain.log
printf 'PASS Snell concurrent release probing and scheduled update contract\n'
