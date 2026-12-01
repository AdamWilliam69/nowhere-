#!/bin/sh
set -eu
test -e /.dockerenv
ADAM=${1:?pass the path to adam-core}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent SVC_INIT_OVERRIDE=systemd TEST_CALLS="$tmp/calls"
unset ADAM_ROOT_PREFIX
mkdir -p "$tmp/bin" /usr/local/bin /etc/adam-realm/rules /etc/adam-realm/conf.d /etc/systemd/system
export PATH="$tmp/bin:$PATH"
printf 'adam-realm:x:28770:\n' >> /etc/group
printf 'adam-realm:x:28770:28770:Realm:/nonexistent:/bin/false\n' >> /etc/passwd
printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/realm
chmod +x /usr/local/bin/realm
cat > /etc/adam-realm/rules/a.env <<'ENV'
RULE_ENABLED="1"
RULE_LIP="::"
RULE_LPORT="19080"
RULE_PROTO="tcp"
RULE_RHOST="target.example.test"
RULE_RPORT="8443"
RULE_LTRANS="ws;host=transport.example.test;path=/edge"
RULE_EXTRA_REMOTES="[2001:db8::1]:9443,backup.example.test:8443"
RULE_BALANCE="roundrobin"
RULE_SEND_PROXY="1"
ENV
printf 'RULE_ENABLED="1"\nRULE_RPORT="invalid"\n' > /etc/adam-realm/rules/bad.env
printf 'RULE_ENABLED="0"\n' > /etc/adam-realm/rules/off.env
touch /etc/adam-realm/conf.d/rule-stale.toml /etc/adam-realm/conf.d/rule-off.toml
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
TOOL
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
printf '%s\n' 'LISTEN 0 50 [::]:19080 [::]:*'
TOOL
chmod +x "$tmp/bin/"*
"$ADAM" realm repair
cfg=/etc/adam-realm/config.toml
grep -Fxq 'listen = "[::]:19080"' "$cfg"
grep -Fxq 'remote = "target.example.test:8443"' "$cfg"
grep -Fxq 'extra_remotes = ["[2001:db8::1]:9443", "backup.example.test:8443"]' "$cfg"
grep -Fxq 'listen_transport = "ws;host=transport.example.test;path=/edge"' "$cfg"
grep -Fxq 'network = { no_tcp = false, use_udp = false, send_proxy = true, send_proxy_version = 2 }' "$cfg"
test "$(stat -c '%u:%g:%a' "$cfg")" = '0:28770:640'
test ! -e /etc/adam-realm/conf.d/rule-bad.toml
test ! -e /etc/adam-realm/conf.d/rule-off.toml
test ! -e /etc/adam-realm/conf.d/rule-stale.toml
grep -Fxq 'AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW' /etc/systemd/system/adam-realm.service
grep -Fxq 'restart -- adam-realm' "$TEST_CALLS"
printf 'RULE_ENABLED="0"\n' > /etc/adam-realm/rules/a.env
"$ADAM" realm repair
grep -Fxq 'endpoints = []' "$cfg"
grep -Fxq 'disable --now -- adam-realm' "$TEST_CALLS"
printf 'PASS Realm repair contract\n'
