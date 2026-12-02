#!/bin/sh
# Run in a disposable container. Systemd calls are logged by a stub.
set -eu
test -e /.dockerenv
ADAM=${1:?pass the path to adam-core}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent SYSTEMD_CALLS="$tmp/calls"
unset ADAM_ROOT_PREFIX
mkdir -p "$tmp/bin" /etc/adam /etc/systemd/system
export PATH="$tmp/bin:$PATH" SVC_INIT_OVERRIDE=systemd
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$SYSTEMD_CALLS"
if test "$*" = 'show --property=LoadState --value -- adam-snell-update.timer'; then
    printf '%s\n' "${LEGACY_TIMER_STATE:-not-found}"
fi
TOOL
chmod +x "$tmp/bin/systemctl"
printf 'MAINT_WATCHDOG="0"\n' > /etc/adam/maintain.env
"$ADAM" maintain timers install
grep -Fxq "ExecStart=\"$ADAM\" watchdog" /etc/systemd/system/adam-watchdog.service
grep -Fxq 'OnCalendar=*-*-* 04:00:00' /etc/systemd/system/adam-maintain.timer
grep -Fxq 'enable --now -- adam-maintain.timer' "$SYSTEMD_CALLS"
grep -Fxq 'disable --now -- adam-watchdog.timer' "$SYSTEMD_CALLS"
if grep -Fxq 'disable --now -- adam-snell-update.timer' "$SYSTEMD_CALLS"; then exit 1; fi
LEGACY_TIMER_STATE=loaded "$ADAM" maintain timers install
grep -Fxq 'disable --now -- adam-snell-update.timer' "$SYSTEMD_CALLS"
"$ADAM" maintain timers remove
test ! -e /etc/systemd/system/adam-maintain.timer
test ! -e /etc/systemd/system/adam-watchdog.service

printf 'MAINT_WATCHDOG="1"\n' > /etc/adam/maintain.env
export SVC_INIT_OVERRIDE=none
if [ -d /etc/crontabs ]; then
    file=/etc/crontabs/root
    printf '10 1 * * * /bin/true\n' > "$file"
else
    mkdir -p /etc/cron.d
    file=/etc/cron.d/adam-maintain
fi
"$ADAM" maintain timers install
"$ADAM" maintain timers install
test "$(grep -c 'watchdog >/dev/null' "$file")" -eq 1
grep -q 'maintain >/dev/null' "$file"
"$ADAM" maintain timers remove
if [ "$file" = /etc/crontabs/root ]; then
    test "$(cat "$file")" = '10 1 * * * /bin/true'
else
    test ! -e "$file"
fi
printf 'PASS maintenance timers contract\n'
