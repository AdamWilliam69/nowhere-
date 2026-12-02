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

printf 'adam-caddy:x:28781:\nadam-cloudflared:x:28782:\n' >> /etc/group
printf 'adam-caddy:x:28781:28781:Caddy:/nonexistent:/bin/false\nadam-cloudflared:x:28782:28782:Tunnel:/nonexistent:/bin/false\n' >> /etc/passwd
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
case "$*" in
  'restart -- adam-caddy')
    if grep -Fq 'reject.example.test' /etc/adam-caddy/sites/*.caddy; then exit 1; fi ;;
  'restart -- adam-cloudflared')
    if grep -Fq 'Reject_bad_token' /etc/adam-cloudflared/tunnel.env; then exit 1; fi ;;
esac
TOOL
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
case "$*" in
  '-H -tln'|'-H -uln')
    for port in 80 443 19300; do printf 'LISTEN 0 50 0.0.0.0:%s 0.0.0.0:*\n' "$port"; done ;;
esac
TOOL
chmod +x "$tmp/bin/"*
"$ADAM" proxy install --email admin@example.test
test "$(/usr/local/bin/caddy version)" = v2.99.88
grep -Fxq 'CADDY_EMAIL="admin@example.test"' /etc/adam-caddy/adam-caddy.env
"$ADAM" caddy add --domain edge.example.test --mode http --port 19300 --upstream '127.0.0.1:8080'
"$ADAM" proxy config | grep -Fq 'http://edge.example.test:19300 {'
if "$ADAM" caddy add --domain edge.example.test --mode http --port 19300 --upstream '127.0.0.1:8081'; then exit 1; fi
if "$ADAM" proxy edit s01 --upstream 'https://reject.example.test'; then exit 1; fi
grep -Fq 'reverse_proxy 127.0.0.1:8080' /etc/adam-caddy/sites/s01.caddy
"$ADAM" proxy add --domain remote.example.test --mode remote --upstream 'https://upstream.example.test'
"$ADAM" ports list | grep -Eq '^caddy +443/udp$'
"$ADAM" proxy list --json | grep -Fq '"id":"s02"'
"$ADAM" proxy toggle s01
test ! -e /etc/adam-caddy/sites/s01.caddy
"$ADAM" --yes proxy delete s01
test ! -e /etc/adam-caddy/sites/s01.env

"$ADAM" proxy tunnel install
test "$(/usr/local/bin/cloudflared --version)" = 'cloudflared version 2026.88.1'
printf 'sudo cloudflared service install Fixture_token_value\n' > "$tmp/token"
"$ADAM" tunnel token --file "$tmp/token"
env=/etc/adam-cloudflared/tunnel.env
grep -Fxq 'TUNNEL_TOKEN="Fixture_token_value"' "$env"
test "$(stat -c %a "$env")" = 600
if grep -Fq Fixture_token_value /etc/systemd/system/adam-cloudflared.service "$TEST_CALLS"; then exit 1; fi
printf 'Reject_bad_token\n' > "$tmp/token"
if "$ADAM" tunnel token --file "$tmp/token"; then exit 1; fi
grep -Fxq 'TUNNEL_TOKEN="Fixture_token_value"' "$env"
"$ADAM" proxy tunnel quick 19300 | grep -Fxq -- '--no-autoupdate tunnel --url http://127.0.0.1:19300'
if "$ADAM" --yes proxy uninstall; then exit 1; fi
printf 'PASS Caddy and Cloudflare Tunnel CLI transactions\n'
