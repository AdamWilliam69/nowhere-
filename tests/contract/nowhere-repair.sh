#!/bin/sh
set -eu
test -e /.dockerenv
ADAM=${1:?pass the path to adam-core}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent SVC_INIT_OVERRIDE=systemd TEST_CALLS="$tmp/calls"
unset ADAM_ROOT_PREFIX
mkdir -p "$tmp/bin" /usr/local/bin /etc/nowhere /etc/systemd/system
export PATH="$tmp/bin:$PATH"
printf 'nowhere:x:28772:\n' >> /etc/group
printf 'nowhere:x:28772:28772:Nowhere:/nonexistent:/bin/false\n' >> /etc/passwd
printf '#!/bin/sh\nexit 0\n' > /usr/local/bin/nowhere
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
case "$*" in
    'show -p MainPID --value nowhere') printf '4077\n' ;;
esac
TOOL
cat > "$tmp/bin/journalctl" <<'TOOL'
#!/bin/sh
case " $* " in
    *' _PID=4077 '*) printf 'fingerprint 22223333444455556666777788889999aaaaBBBBccccDDDDeeeeFFFF00001111\n' ;;
esac
TOOL
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
printf '%s\n' 'LISTEN 0 50 0.0.0.0:17443 0.0.0.0:*' 'UNCONN 0 0 [::]:17444 [::]:*'
TOOL
chmod +x /usr/local/bin/nowhere "$tmp/bin/"*
printf 'portal\n' > /etc/nowhere/role
cat > /etc/nowhere/nowhere.env <<'ENV'
PORT_VALUE="17443"
PORT_MODE_VALUE="split"
TCP_PORT_VALUE="17443"
UDP_PORT_VALUE="17444"
TCP_FAMILY_VALUE="4"
UDP_FAMILY_VALUE="6"
NET_VALUE="tcp"
TLS_MODE_VALUE="1"
SHARED_KEY_VALUE="00112233445566778899aabbccddeeff"
MORPH_VALUE="1"
MORPH_GRADE_VALUE="core"
MORPH_CIPHER_VALUE="aes"
HANDSHAKE_TIMEOUT_VALUE="3s"
OUT_TYPE_VALUE="egress"
ENV
"$ADAM" nowhere-repair
grep -Fq '@*/tcp4:17443/udp6:17444?tls=1&morph=1&grade=core&cipher=aes&out=egress' /etc/nowhere/nowhere.env
grep -Fxq 'NOW_HANDSHAKE_TIMEOUT="3s"' /etc/nowhere/.service.env
grep -Fxq 'ExecStart=/usr/local/bin/nowhere ${NOWHERE_PORTAL}' /etc/systemd/system/nowhere.service
grep -Fxq 'User=nowhere' /etc/systemd/system/nowhere.service
test "$(stat -c %a /etc/nowhere/.service.env)" = 600
grep -q '^fingerprint=' /etc/nowhere/tls-pin.txt
grep -Fxq 'restart -- nowhere' "$TEST_CALLS"
grep -q '17443,17444' /etc/sysctl.d/99-adam-reserved-ports.conf

printf 'egress\n' > /etc/nowhere/role
printf '%s\n' 'NOWHERE_EGRESS="egress://00112233445566778899aabbccddeeff@edge.example.test/tcp:443"' 'EGRESS_PRELUDE="low7"' > /etc/nowhere/egress.env
"$ADAM" nowhere-repair
grep -Fxq 'ExecStart=/usr/local/bin/nowhere ${NOWHERE_EGRESS}' /etc/systemd/system/nowhere.service
grep -Fxq 'NOW_MORPH_TCP_PRELUDE="low7"' /etc/nowhere/.service.env
test ! -e /etc/sysctl.d/99-adam-reserved-ports.conf
printf 'PASS Nowhere Portal and Egress repair contract\n'
