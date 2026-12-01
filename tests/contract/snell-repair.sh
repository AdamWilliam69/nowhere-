#!/bin/sh
# Test group ownership, instantiated services and listener checks in a fresh container.
set -eu
test -e /.dockerenv
ADAM=${1:?pass the path to adam-core}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent SVC_INIT_OVERRIDE=systemd TEST_CALLS="$tmp/calls"
unset ADAM_ROOT_PREFIX
mkdir -p "$tmp/bin" /usr/local/bin /etc/systemd/system /etc/snell/ports
export PATH="$tmp/bin:$PATH"
printf 'snell:x:28768:\n' >> /etc/group
printf 'snell:x:28768:28768:Snell:/nonexistent:/bin/false\n' >> /etc/passwd
printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/snell-server
chmod 755 /usr/local/bin/snell-server
printf 'listen = 0.0.0.0:18000,[::]:18000\npsk = fixture-passphrase\n' > /etc/snell/snell-server.conf
printf 'listen = [::]:18001\npsk = fixture-extra\n' > /etc/snell/ports/18001.conf
chmod 0644 /etc/snell/snell-server.conf /etc/snell/ports/18001.conf
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
case "$*" in
    'list-units --all --plain snell-port@*.service --no-legend')
        echo 'snell-port@19000.service loaded active running'
        echo 'snell-port@18000.service loaded active running'
        echo 'snell-port@18001.service loaded active running'
        ;;
esac
TOOL
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
printf '%s\n' 'LISTEN 0 50 0.0.0.0:18000 0.0.0.0:*' 'LISTEN 0 50 [::]:18001 [::]:*'
TOOL
chmod +x "$tmp/bin/"*
"$ADAM" snell repair
grep -Fxq 'restart -- snell' "$TEST_CALLS"
grep -Fxq 'restart -- snell-port@18001' "$TEST_CALLS"
grep -Fxq 'disable --now -- snell-port@19000.service' "$TEST_CALLS"
grep -Fxq 'disable --now -- snell-port@18000.service' "$TEST_CALLS"
if grep -Fxq 'disable --now -- snell-port@18001.service' "$TEST_CALLS"; then
    echo 'Snell disabled an active configured extra listener' >&2
    exit 1
fi
grep -q '^ExecStart=.*/ports/%i.conf$' /etc/systemd/system/snell-port@.service
grep -q '^User=snell$' /etc/systemd/system/snell.service
test "$(stat -c '%u:%g:%a' /etc/snell/snell-server.conf)" = '0:28768:640'
test "$(stat -c '%u:%g:%a' /etc/snell/ports/18001.conf)" = '0:28768:640'

cat > "$tmp/bin/rc-service" <<'TOOL'
#!/bin/sh
printf 'openrc %s\n' "$*" >> "$TEST_CALLS"
TOOL
cp "$tmp/bin/rc-service" "$tmp/bin/rc-update"
chmod +x "$tmp/bin/rc-service" "$tmp/bin/rc-update"
export SVC_INIT_OVERRIDE=openrc
mkdir -p /etc/init.d
if [ ! -d /etc/crontabs ]; then mkdir -p /etc/cron.d; fi
"$ADAM" snell repair
grep -Fxq 'openrc snell restart' "$TEST_CALLS"
grep -Fxq 'openrc snell-port@18001 restart' "$TEST_CALLS"
grep -Fxq 'capabilities="cap_net_bind_service"' /etc/init.d/snell
printf 'PASS Snell repair contract\n'
