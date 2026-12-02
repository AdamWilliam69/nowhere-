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
mkdir -p "$tmp/bin" /usr/local/bin /etc/adam /etc/adam-caddy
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
printf 'MAINT_CADDY_AUTO="1"\nMAINT_CF_TUNNEL_AUTO="1"\n' > /etc/adam/maintain.env
printf ':8080 { respond "fixture" }\n' > /etc/adam-caddy/Caddyfile
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
case "$*" in
    'restart -- adam-cloudflared')
        if test "${FAIL_NEW_TUNNEL-0}" = 1 && /usr/local/bin/cloudflared --version | grep -Fq '2026.88.1'; then exit 1; fi ;;
esac
TOOL
chmod +x "$tmp/bin/systemctl"
printf '#!/bin/sh\necho v2.9.0\n' > /usr/local/bin/caddy
printf '#!/bin/sh\necho "cloudflared version 2025.1.0"\n' > /usr/local/bin/cloudflared
chmod +x /usr/local/bin/caddy /usr/local/bin/cloudflared
FAIL_NEW_TUNNEL=1 "$ADAM" maintain
test "$(/usr/local/bin/caddy version)" = v2.99.88
test "$(/usr/local/bin/caddy.previous version)" = v2.9.0
test "$(/usr/local/bin/cloudflared --version)" = 'cloudflared version 2025.1.0'
grep -Fq 'Cloudflare Tunnel update: rolled back to the previous binary' /var/log/adam-maintain.log
test "$(grep -c '^restart -- adam-cloudflared$' "$TEST_CALLS")" = 2
"$ADAM" maintain
test "$(/usr/local/bin/cloudflared --version)" = 'cloudflared version 2026.88.1'
test "$(/usr/local/bin/cloudflared.previous --version)" = 'cloudflared version 2025.1.0'
grep -Fq 'Cloudflare Tunnel updated to 2026.88.1' /var/log/adam-maintain.log
printf 'PASS Caddy and Cloudflare Tunnel scheduled updates contract\n'
