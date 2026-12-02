#!/bin/sh
# Test daily maintenance and the handoff for opt-in upstream updates.
set -eu
test -e /.dockerenv
ADAM=${1:?pass the path to adam-core}
fixture=${2:?pass a certificate fixture directory}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT="$tmp/legacy" SVC_INIT_OVERRIDE=systemd TEST_CALLS="$tmp/calls"
unset ADAM_ROOT_PREFIX
mkdir -p "$tmp/bin" /etc/nowhere/certs/active /etc/systemd/system /etc/adam
export PATH="$tmp/bin:$PATH"
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
TOOL
cat > "$ADAM_LEGACY_SCRIPT" <<'TOOL'
#!/bin/sh
printf 'legacy %s\n' "$*" >> "$TEST_CALLS"
TOOL
chmod +x "$tmp/bin/systemctl" "$ADAM_LEGACY_SCRIPT"
touch /etc/systemd/system/nowhere.service
printf 'portal\n' > /etc/nowhere/role
cat > /etc/nowhere/nowhere.env <<ENV
TLS_MODE_VALUE="2"
DOMAIN_VALUE="portal.example.test"
PORT_VALUE="7443"
NET_VALUE="tcp"
CRT_VALUE="$fixture/fullchain.pem"
KEY_PEM_VALUE="$fixture/privkey.pem"
CRT_RUNTIME_VALUE="/etc/nowhere/certs/active/fullchain.pem"
KEY_PEM_RUNTIME_VALUE="/etc/nowhere/certs/active/privkey.pem"
ENV
"$ADAM" maintain
test -f /etc/nowhere/certs/active/fullchain.pem
test ! -L /etc/nowhere/certs/active
grep -q '7443' /etc/sysctl.d/99-adam-reserved-ports.conf
test "$(grep -c '^restart -- nowhere$' "$TEST_CALLS")" -eq 1
: > "$TEST_CALLS"
printf 'MAINT_DAILY_RESTART="1"\n' > /etc/adam/maintain.env
"$ADAM" maintain
test "$(grep -c '^restart -- nowhere$' "$TEST_CALLS")" -eq 1
: > "$TEST_CALLS"
printf 'MAINT_SCRIPT_AUTO="1"\nMAINT_DAILY_RESTART="1"\n' > /etc/adam/maintain.env
"$ADAM" maintain
test "$(grep -c '^restart -- nowhere$' "$TEST_CALLS")" -eq 1
if grep -q '^legacy ' "$TEST_CALLS"; then exit 1; fi
printf 'PASS daily maintenance contract\n'
