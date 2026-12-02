#!/bin/sh
# Run with stdin on a terminal and send yes to the live restore prompt.
set -eu
test -e /.dockerenv
test -t 0
ADAM=${1:?pass the path to adam-core}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent SVC_INIT_OVERRIDE=systemd
unset ADAM_ROOT_PREFIX ADAM_BACKUP_PASSPHRASE
export TEST_CALLS="$tmp/calls" TEST_STOPPED="$tmp/stopped" PATH="$tmp/bin:$PATH"
mkdir -p "$tmp/bin" "$tmp/archive/etc/snell" /etc/snell /usr/local/bin /etc/systemd/system
printf 'snell:x:28779:\n' >> /etc/group
printf 'snell:x:28779:28779:Snell:/nonexistent:/bin/false\n' >> /etc/passwd
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
case "$*" in
    'is-active --quiet -- snell') test ! -e "$TEST_STOPPED" ;;
    'stop -- snell') touch "$TEST_STOPPED" ;;
    'restart -- snell'|'start -- snell') rm -f "$TEST_STOPPED" ;;
esac
TOOL
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
printf '%s\n' 'LISTEN 0 50 0.0.0.0:19443 0.0.0.0:*'
TOOL
printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/snell-server
chmod +x /usr/local/bin/snell-server "$tmp/bin/"*
printf '[Service]\n' > /etc/systemd/system/snell.service
printf '[snell-server]\nlisten = 0.0.0.0:18443\npsk = original\n' > /etc/snell/snell-server.conf
printf '[snell-server]\nlisten = 0.0.0.0:19443\npsk = restored\n' > "$tmp/archive/etc/snell/snell-server.conf"
tar -C "$tmp/archive" -czf "$tmp/restore.tgz" etc/snell
"$ADAM" --non-interactive restore "$tmp/restore.tgz"
grep -Fxq 'psk = original' /etc/snell/snell-server.conf
test ! -e "$TEST_CALLS"
"$ADAM" restore "$tmp/restore.tgz"
grep -Fxq 'psk = restored' /etc/snell/snell-server.conf
test "$(stat -c '%u:%g:%a' /etc/snell/snell-server.conf)" = 0:28779:640
grep -Fxq 'stop -- snell' "$TEST_CALLS"
grep -Fxq 'restart -- snell' "$TEST_CALLS"
test ! -e "$TEST_STOPPED"
printf 'PASS live restore contract\n'
