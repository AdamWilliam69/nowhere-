#!/bin/sh
set -eu
test -e /.dockerenv
ADAM=${1:?pass the path to adam-core}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent SVC_INIT_OVERRIDE=systemd
export PATH="$tmp/bin:$PATH" TEST_CALLS="$tmp/calls"
unset ADAM_ROOT_PREFIX GITHUB_TOKEN
mkdir -p "$tmp/bin" /etc/adam /etc/snell /etc/systemd/system /usr/local/bin
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
case "$*" in
    'enable --now -- adam-maintain.timer') test "${REJECT_TIMERS-0}" != 1 ;;
esac
TOOL
chmod +x "$tmp/bin/systemctl"
state=/etc/adam/maintain.env
notify=/etc/adam/notify.env
printf 'GITHUB_TOKEN="test_fixture_token"\nUNRECOGNIZED_KEY="retained"\n' > "$state"
test "$("$ADAM" maintain setting watchdog)" = on
test "$("$ADAM" maintain setting strict-sha)" = on
"$ADAM" maintain setting watchdog off
grep -Fxq 'MAINT_WATCHDOG="0"' "$state"
grep -Fxq 'disable --now -- adam-watchdog.timer' "$TEST_CALLS"
grep -Fxq 'UNRECOGNIZED_KEY="retained"' "$state"
test "$(stat -c %a "$state")" = 600
if REJECT_TIMERS=1 "$ADAM" maintain setting restart on; then exit 1; fi
test "$("$ADAM" maintain setting restart)" = off
: > "$TEST_CALLS"
"$ADAM" maintain setting strict-sha off
test ! -s "$TEST_CALLS"
if "$ADAM" maintain setting snell on; then exit 1; fi
printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/snell-server
chmod +x /usr/local/bin/snell-server
printf 'SNELL_CHANNEL="beta"\nSNELL_MAJOR="5"\n' > /etc/snell/adam-snell.env
"$ADAM" maintain setting snell on
grep -Fxq 'SNELL_AUTO_UPDATE="1"' /etc/snell/adam-snell.env
grep -Fxq 'SNELL_CHANNEL="beta"' /etc/snell/adam-snell.env
test "$("$ADAM" maintain github-token status)" = saved
test "$(GITHUB_TOKEN=environment_test_token "$ADAM" maintain github-token status)" = environment
grep -Fxq 'GITHUB_TOKEN="test_fixture_token"' "$state"
"$ADAM" maintain github-token clear
test "$("$ADAM" maintain github-token status)" = unset
if grep -q '^GITHUB_TOKEN=' "$state"; then exit 1; fi
printf 'NOTIFY_TYPE="webhook"\nNOTIFY_ENABLED="1"\nNOTIFY_WEBHOOK_URL="https://alerts.example.test/configured"\n' > "$notify"
"$ADAM" maintain notify status | grep -Fx 'on webhook'
"$ADAM" maintain notify toggle
"$ADAM" maintain notify status | grep -Fx 'off webhook'
grep -Fxq 'NOTIFY_WEBHOOK_URL="https://alerts.example.test/configured"' "$notify"
test "$(stat -c %a "$notify")" = 600
printf 'PASS maintenance settings contract\n'
