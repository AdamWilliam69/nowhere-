#!/bin/sh
# Stub init and protocol entrypoints in a disposable container.
set -eu
test -e /.dockerenv
ADAM=${1:?pass the path to adam-core}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent SVC_INIT_OVERRIDE=systemd
unset ADAM_ROOT_PREFIX
export TEST_CALLS="$tmp/actions" TEST_ACTIVE="$tmp/active"
export TEST_PIN=ba614f4ed68baa2f1abc1dff21335bb71274b834e111548dc30d1aa5c2e7af4e
mkdir -p "$tmp/bin" /etc/nowhere /etc/adam /run /etc/systemd/system /usr/local/bin
printf 'nowhere:x:28772:\n' >> /etc/group
printf 'nowhere:x:28772:28772:Nowhere:/nonexistent:/bin/false\n' >> /etc/passwd
printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/nowhere
chmod +x /usr/local/bin/nowhere
export PATH="$tmp/bin:$PATH"
: > "$TEST_CALLS"
touch /etc/systemd/system/nowhere.service
printf 'portal\n' > /etc/nowhere/role
cat > /etc/nowhere/nowhere.env <<'ENV'
PORT_VALUE="7443"
NET_VALUE="tcp"
TLS_MODE_VALUE="1"
SHARED_KEY_VALUE="00112233445566778899aabbccddeeff"
ENV
printf 'MAINT_WATCHDOG="1"\n' > /etc/adam/maintain.env
printf 'NOTIFY_ENABLED="0"\n' > /etc/adam/notify.env
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf 'systemctl %s\n' "$*" >> "$TEST_CALLS"
case "$*" in
    'is-enabled --quiet -- nowhere') exit 0 ;;
    'is-enabled --quiet -- '*) exit 1 ;;
    'is-active --quiet -- nowhere') test -e "$TEST_ACTIVE" ;;
    'restart -- nowhere') touch "$TEST_ACTIVE" ;;
    'show -p MainPID --value nowhere') printf '4321\n' ;;
    'show -p InvocationID --value nowhere') printf '0123456789abcdef0123456789abcdef\n' ;;
esac
TOOL
cat > "$tmp/bin/journalctl" <<'TOOL'
#!/bin/sh
printf 'journalctl %s\n' "$*" >> "$TEST_CALLS"
case " $* " in
    *' _PID=4321 _SYSTEMD_INVOCATION_ID=0123456789abcdef0123456789abcdef '*) printf 'Current fingerprint %s\n' "$TEST_PIN" ;;
esac
TOOL
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
if [ -e "$TEST_ACTIVE" ]; then
    echo 'LISTEN 0 128 0.0.0.0:7443 0.0.0.0:*'
fi
TOOL
chmod +x "$tmp/bin/"*

touch /run/nowhere-certbot-renewing
"$ADAM" watchdog
if grep -q 'restart -- nowhere' "$TEST_CALLS"; then
    echo 'watchdog restarted during an ACME renewal' >&2
    exit 1
fi
rm /run/nowhere-certbot-renewing
"$ADAM" watchdog
grep -q '^systemctl restart -- nowhere$' "$TEST_CALLS"
grep -qx "fingerprint=$TEST_PIN" /etc/nowhere/tls-pin.txt
test "$(stat -c %a /etc/nowhere/tls-pin.txt)" = 600

rm "$TEST_ACTIVE"
now=$(date +%s)
printf '%s\n%s\n%s\n' "$now" "$now" "$now" > /run/adam-wd-heal.r1.nowhere
: > "$TEST_CALLS"
"$ADAM" watchdog > "$tmp/recovery"
grep -q 'attempting component repair' "$tmp/recovery"
grep -q 'recovered after component repair' "$tmp/recovery"
test "$(grep -c '^systemctl restart -- nowhere$' "$TEST_CALLS")" -eq 1
rm "$TEST_ACTIVE"
: > "$TEST_CALLS"
"$ADAM" watchdog
if grep -q 'restart -- nowhere' "$TEST_CALLS"; then
    echo 'watchdog ignored its repair cooldown' >&2
    exit 1
fi

chmod 0644 /etc/adam/maintain.env /etc/adam/notify.env
"$ADAM" repair
test "$(stat -c %a /etc/adam/maintain.env)" = 600
test "$(stat -c %a /etc/adam/notify.env)" = 600
grep -q '7443' /etc/sysctl.d/99-adam-reserved-ports.conf
printf 'PASS maintenance jobs contract\n'
