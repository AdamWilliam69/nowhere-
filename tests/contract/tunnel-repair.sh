#!/bin/sh
# Exercise Cloudflare Tunnel configuration without connecting to an endpoint.
set -eu
test -e /.dockerenv
ADAM=${1:?pass the path to adam-core}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent SVC_INIT_OVERRIDE=systemd TEST_CALLS="$tmp/calls"
unset ADAM_ROOT_PREFIX
mkdir -p "$tmp/bin" /usr/local/bin /etc/systemd/system /etc/adam-cloudflared /etc/init.d
export PATH="$tmp/bin:$PATH"
printf 'adam-cloudflared:x:28769:\n' >> /etc/group
printf 'adam-cloudflared:x:28769:28769:Cloudflared:/nonexistent:/bin/false\n' >> /etc/passwd
printf 'TUNNEL_TOKEN="example-test-token"\n' > /etc/adam-cloudflared/tunnel.env
chmod 0644 /etc/adam-cloudflared/tunnel.env
cat > /usr/local/bin/cloudflared <<'TOOL'
#!/bin/sh
test "$*" = '--no-autoupdate tunnel run'
test "$TUNNEL_TOKEN" = example-test-token
printf '%s:configured\n' "$(id -u)"
TOOL
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
if [ "$*" = 'restart -- adam-cloudflared' ]; then
    grep -Fxq 'User=root' /etc/systemd/system/adam-cloudflared.service
fi
TOOL
chmod +x "$tmp/bin/systemctl" /usr/local/bin/cloudflared
"$ADAM" tunnel repair
grep -Fxq 'User=root' /etc/systemd/system/adam-cloudflared.service
test -f /etc/adam-cloudflared/run-as-root
test "$(grep -c '^restart -- adam-cloudflared$' "$TEST_CALLS")" -eq 2
test "$(stat -c %a /etc/adam-cloudflared/tunnel.env)" = 600
if grep -q 'example-test-token' /etc/systemd/system/adam-cloudflared.service; then
    echo 'unit file included a plaintext token' >&2
    exit 1
fi
rm /etc/adam-cloudflared/run-as-root
export SVC_INIT_OVERRIDE=openrc
if [ ! -d /etc/crontabs ]; then mkdir -p /etc/cron.d; fi
cat > "$tmp/bin/rc-service" <<'TOOL'
#!/bin/sh
exit 0
TOOL
cp "$tmp/bin/rc-service" "$tmp/bin/rc-update"
chmod +x "$tmp/bin/rc-service" "$tmp/bin/rc-update"
"$ADAM" tunnel repair
grep -q 'run-tunnel adam-cloudflared' /etc/init.d/adam-cloudflared
test "$("$ADAM" run-tunnel adam-cloudflared)" = '28769:configured'
printf 'PASS Cloudflare Tunnel repair contract\n'
