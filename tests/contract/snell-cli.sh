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

printf 'snell:x:28778:\n' >> /etc/group
printf 'snell:x:28778:28778:Snell:/nonexistent:/bin/false\n' >> /etc/passwd
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
if test "$*" = "restart -- snell" && grep -Fq ":19203" /etc/snell/snell-server.conf; then
    exit 1
fi
TOOL
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
if test "$*" = "-H -tln"; then
    printf '%s\n' 'LISTEN 0 50 0.0.0.0:19200 0.0.0.0:*' \
        'LISTEN 0 50 0.0.0.0:19201 0.0.0.0:*' 'LISTEN 0 50 0.0.0.0:19203 0.0.0.0:*'
fi
TOOL
chmod +x "$tmp/bin/"*
cfg=/etc/snell/snell-server.conf
"$ADAM" snell install --tag v6.0.0b2 --port 19200 --name Fixture --public-host snell.example.test
test "$(cat /etc/snell/version.txt)" = v6.0.0b2
grep -Eq '^psk = [A-Za-z0-9][A-Za-z0-9_-]{30,46}[A-Za-z0-9]$' "$cfg"
test "$(stat -c '%u:%g:%a' "$cfg")" = 0:28778:640
"$ADAM" snell config | grep -Fq 'Fixture = snell, snell.example.test, 19200'
printf 'Independent_test_key\n' > "$tmp/psk"
"$ADAM" snell add-port --port 19201 --mode unshaped --psk-file "$tmp/psk"
grep -Fxq 'psk = Independent_test_key' /etc/snell/ports/19201.conf
"$ADAM" snell ports | grep -Fq '19201'
"$ADAM" snell health
if "$ADAM" snell reconfig --port 19203 --name Rejected; then exit 1; fi
grep -Fq ':19200' "$cfg"
grep -Fxq 'SNELL_NODE_NAME="Fixture"' /etc/snell/adam-snell.env
"$ADAM" --yes snell del-port 19200
grep -Fq ':19201' "$cfg"
grep -Fxq 'psk = Independent_test_key' "$cfg"
test ! -e /etc/snell/ports/19201.conf
grep -Fxq 'disable --now -- snell-port@19201' "$TEST_CALLS"
"$ADAM" snell auto stable
grep -Fxq 'SNELL_CHANNEL="stable"' /etc/snell/adam-snell.env
"$ADAM" snell auto on
grep -Fxq 'SNELL_AUTO_UPDATE="1"' /etc/snell/adam-snell.env
if "$ADAM" --yes snell uninstall; then exit 1; fi
test -x /usr/local/bin/snell-server
printf 'PASS Snell CLI install, configuration rollback and listener promotion\n'
