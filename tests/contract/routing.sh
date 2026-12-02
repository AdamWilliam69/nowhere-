#!/bin/sh
set -eu
test -e /.dockerenv
ADAM=$1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ADAM_LANG=en SVC_INIT_OVERRIDE=none ADAM_LEGACY_SCRIPT="$tmp/legacy"
unset ADAM_ROOT_PREFIX
cat > "$tmp/legacy" <<'TOOL'
#!/bin/sh
echo 'legacy execution'
exit 8
TOOL
chmod +x "$tmp/legacy"
install -m 755 "$ADAM" "$tmp/adam-core"
"$tmp/adam-core" shortcuts
for name in adam zt pz cxpz cq; do
    test "$(readlink "$tmp/$name")" = adam-core
done
"$tmp/adam" --version | grep -Fx 'adam-core 8.9-core'
printf '1\n0\n3\n0\n6\n0\n0\n' | "$tmp/adam" menu > "$tmp/menu"
grep -Fq 'Adam Nowhere' "$tmp/menu"
grep -Fq 'install-egress' "$tmp/menu"
grep -Fq 'cnblock' "$tmp/menu"
grep -Fq 'unban-all' "$tmp/menu"
"$tmp/adam" --non-interactive f2b menu | grep -Fq 'bantime'
"$tmp/adam" --non-interactive xray fwd menu | grep -Fq 'toggle'
mkdir -p /etc/nowhere /usr/local/bin
cat > /usr/local/bin/nowhere <<'TOOL'
#!/bin/sh
case "$1" in
    --version) printf '%s\n' 'Nowhere v3.5.0' ;;
    fingerprint) printf '%s\n' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' ;;
esac
TOOL
chmod +x /usr/local/bin/nowhere
printf 'portal\n' > /etc/nowhere/role
cat > /etc/nowhere/nowhere.env <<'ENV'
PUBLIC_HOST_VALUE="portal.example.test"
PORT_VALUE="7443"
NET_VALUE="tcp"
TLS_MODE_VALUE="1"
SHARED_KEY_VALUE="1234567890abcdef1234567890abcdef"
ENV
"$tmp/zt" | grep -Fx 'Nowhere v3.5.0 (portal)'
"$tmp/pz" | grep -Fq '@portal.example.test:7443?'
"$tmp/adam" version | grep -Fx 'v3.5.0'
if "$tmp/adam" invalid-command > "$tmp/unknown" 2>&1; then exit 1; fi
grep -Fq 'unknown Adam command' "$tmp/unknown"
if grep -Fq 'legacy execution' "$tmp/unknown"; then exit 1; fi
printf 'PASS top-level Go menu, aliases and native command errors\n'
