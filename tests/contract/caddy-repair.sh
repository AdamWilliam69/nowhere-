#!/bin/sh
set -eu
test -e /.dockerenv
ADAM=${1:?pass the path to adam-core}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent SVC_INIT_OVERRIDE=systemd TEST_CALLS="$tmp/calls"
unset ADAM_ROOT_PREFIX
mkdir -p "$tmp/bin" /usr/local/bin /etc/systemd/system /etc/adam-caddy/sites /var/lib/adam-caddy
export PATH="$tmp/bin:$PATH"
printf 'adam-caddy:x:28771:\n' >> /etc/group
printf 'adam-caddy:x:28771:28771:Caddy:/nonexistent:/bin/false\n' >> /etc/passwd
cat > /usr/local/bin/caddy <<'TOOL'
#!/bin/sh
printf 'caddy %s\n' "$*" >> "$TEST_CALLS"
test "$1" = validate
test "$2" = --config
grep -Fq 'reverse_proxy https://origin.example.test:8443' "$3"
TOOL
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf 'systemctl %s\n' "$*" >> "$TEST_CALLS"
TOOL
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
printf '%s\n' 'LISTEN 0 50 0.0.0.0:80 0.0.0.0:*' 'LISTEN 0 50 0.0.0.0:443 0.0.0.0:*'
TOOL
chmod +x /usr/local/bin/caddy "$tmp/bin/"*
cat > /etc/adam-caddy/sites/example.env <<'ENV'
SITE_ENABLED="1"
SITE_DOMAIN="site.example.test"
SITE_UPSTREAM="https://origin.example.test:8443"
SITE_MODE="remote"
SITE_INSECURE="1"
ENV
printf 'CADDY_EMAIL="ops@example.test"\n' > /etc/adam-caddy/adam-caddy.env
touch /etc/adam-caddy/sites/stale.caddy
"$ADAM" caddy repair
grep -q 'email ops@example.test' /etc/adam-caddy/Caddyfile
grep -Fq 'header_up Host {upstream_hostport}' /etc/adam-caddy/sites/example.caddy
grep -q 'tls_insecure_skip_verify' /etc/adam-caddy/sites/example.caddy
grep -Fxq 'Environment="XDG_DATA_HOME=/var/lib/adam-caddy"' /etc/systemd/system/adam-caddy.service
test ! -e /etc/adam-caddy/sites/stale.caddy
test "$(stat -c '%u:%g:%a' /etc/adam-caddy/sites/example.caddy)" = '0:28771:640'
test "$(stat -c '%g:%a' /var/lib/adam-caddy)" = '28771:700'
before=$(cksum < /etc/adam-caddy/sites/example.caddy)
: > "$TEST_CALLS"
cat > /etc/adam-caddy/sites/example.env <<'ENV'
SITE_ENABLED="1"
SITE_DOMAIN="site.example.test"
SITE_UPSTREAM="https://example.test/unsupported"
ENV
if "$ADAM" caddy repair > "$tmp/out" 2>&1; then
    echo 'Caddy repaired an invalid upstream' >&2
    exit 1
fi
test "$before" = "$(cksum < /etc/adam-caddy/sites/example.caddy)"
if grep -q 'restart -- adam-caddy' "$TEST_CALLS"; then
    echo 'Caddy restarted after invalid configuration' >&2
    exit 1
fi
printf 'PASS Caddy repair contract\n'
