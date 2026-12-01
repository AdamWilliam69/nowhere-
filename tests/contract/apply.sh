#!/bin/sh
# Exercise live read-only apply using replaceable listener metadata.
set -eu
test -e /.dockerenv
ADAM=${1:?pass the path to adam-core}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent TEST_LISTENERS="$tmp/listeners"
unset ADAM_ROOT_PREFIX SSH_CONNECTION
mkdir -p "$tmp/bin" /etc/nowhere /etc/systemd/system
touch /etc/systemd/system/nowhere.service
export PATH="$tmp/bin:$PATH"
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
cat "$TEST_LISTENERS"
TOOL
cat > "$tmp/bin/pgrep" <<'TOOL'
#!/bin/sh
test "$*" = '-x nowhere'
TOOL
chmod +x "$tmp/bin/"*
printf 'portal\n' > /etc/nowhere/role
cat > /etc/nowhere/nowhere.env <<'ENV'
PORT_VALUE="7443"
NET_VALUE="tcp"
ENV
cat > "$tmp/profile" <<'PROFILE'
APPLY_LANG=en
APPLY_NOWHERE_ENABLE=1
APPLY_NOWHERE_PUBLIC_HOST=portal.example.test
APPLY_NOWHERE_PORT=7443
APPLY_NOWHERE_NET=tcp
APPLY_NOWHERE_MORPH=1
APPLY_NOWHERE_MORPH_GRADE=core
APPLY_NOWHERE_MORPH_CIPHER=aes
PROFILE
before=$(cksum < /etc/nowhere/nowhere.env)
printf 'LISTEN 0 128 0.0.0.0:7443 0.0.0.0:*\n' > "$TEST_LISTENERS"
"$ADAM" apply "$tmp/profile" --dry-run > "$tmp/out"
grep -q 'grade=core cipher=aes' "$tmp/out"
grep -q 'no changes made' "$tmp/out"
test "$before" = "$(cksum < /etc/nowhere/nowhere.env)"
test ! -e /etc/adam/lang

printf 'LISTEN 0 128 0.0.0.0:7443 0.0.0.0:* users:(("nowhere",pid=12,fd=3),("elsewhere",pid=18,fd=4))\n' > "$TEST_LISTENERS"
if "$ADAM" apply "$tmp/profile" --dry-run > "$tmp/out" 2>&1; then
    echo 'apply accepted a listener also owned by another process' >&2
    exit 1
fi
grep -q '7443/tcp already listening' "$tmp/out"

: > "$TEST_LISTENERS"
cat >> "$tmp/profile" <<'PROFILE'
APPLY_NOWHERE_TLS_MODE=2
APPLY_NOWHERE_CERT_METHOD=letsencrypt-dns
APPLY_NOWHERE_DOMAIN=portal.example.test
APPLY_NOWHERE_EMAIL=ops@portal.example.test
PROFILE
if "$ADAM" apply "$tmp/profile" --dry-run > "$tmp/out" 2>&1; then
    echo 'apply accepted a DNS profile without a provider' >&2
    exit 1
fi
grep -q 'APPLY_NOWHERE_DNS_API is required' "$tmp/out"
printf 'APPLY_NOWHERE_DNS_API=dns_cf\n' >> "$tmp/profile"
"$ADAM" apply "$tmp/profile" --dry-run > "$tmp/out"
grep -q 'tls=2' "$tmp/out"
test "$before" = "$(cksum < /etc/nowhere/nowhere.env)"
echo 'PASS live apply dry-run contract'
