#!/bin/sh
# Black-box contract for the Go port registry. The live mode runs only in a disposable CI container.
set -eu

ADAM=${1:?pass the path to adam-core}
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent
export PORT_REG_FW_BACKEND=firewalld
unset ADAM_NOWHERE_DIR ADAM_SNELL_DIR SSH_CONNECTION
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
root="$tmp/root"
if [ "${2:-}" = "--container-live" ]; then
    test -e /.dockerenv
    root=
else
    export ADAM_ROOT_PREFIX="$root"
fi
mkdir -p "$root/etc/systemd/system" "$root/etc/nowhere" "$root/etc/snell/ports" \
    "$root/etc/adam-xray/nodes" "$root/etc/adam-xray/forward" "$root/etc/adam-realm/rules" \
    "$root/etc/adam-caddy/sites" "$root/etc/ssh/sshd_config.d" "$root/etc/letsencrypt/renewal"
for unit in nowhere snell adam-xray adam-realm adam-caddy; do
    touch "$root/etc/systemd/system/$unit.service"
done
printf 'Port 2022\n' > "$root/etc/ssh/sshd_config.d/adam-test.conf"
cat > "$root/etc/nowhere/nowhere.env" <<'ENV'
PORT_VALUE="7000"
PORT_MODE_VALUE="split"
TCP_PORT_VALUE="7443"
UDP_PORT_VALUE="7444"
NET_VALUE="mix"
ENV
printf '[snell]\nlisten = [::]:28000\n' > "$root/etc/snell/snell-server.conf"
printf '[snell]\nlisten = 0.0.0.0:28001\n' > "$root/etc/snell/ports/28001.conf"
cat > "$root/etc/adam-xray/nodes/n01.env" <<'ENV'
N_PORT="8443"
N_TYPE="ss2022"
N_CERT_SRC="/etc/letsencrypt/live/site.example.com/fullchain.pem"
ENV
printf 'authenticator = standalone\n' > "$root/etc/letsencrypt/renewal/site.example.com.conf"
printf 'FWD_ENABLED="1"\nFWD_LPORT="12000"\nFWD_PROTO="udp"\n' > "$root/etc/adam-xray/forward/f01.env"
printf 'RULE_ENABLED="1"\nRULE_LPORT="9000"\nRULE_PROTO="both"\n' > "$root/etc/adam-realm/rules/r01.env"
printf 'RULE_ENABLED="0"\nRULE_LPORT="9001"\n' > "$root/etc/adam-realm/rules/r02.env"
printf 'SITE_ENABLED="1"\nSITE_MODE="https"\n' > "$root/etc/adam-caddy/sites/s01.env"
printf 'SITE_ENABLED="1"\nSITE_MODE="http"\nSITE_PORT="8080"\n' > "$root/etc/adam-caddy/sites/s02.env"

"$ADAM" ports list | awk 'NR > 1 { print $1, $2 }' > "$tmp/list"
for expected in 'ssh 2022/tcp' 'nowhere 7443/tcp' 'nowhere 7444/udp' 'snell 28000/tcp' \
    'snell 28001/tcp' 'xray 8443/tcp' 'xray 8443/udp' 'xray 12000/udp' 'xray 80/tcp' \
    'realm 9000/tcp' 'realm 9000/udp' 'caddy 80/tcp' 'caddy 443/tcp' 'caddy 443/udp' 'caddy 8080/tcp'; do
    grep -Fxq "$expected" "$tmp/list"
done
if grep -Eq '9001|nowhere 7000' "$tmp/list"; then
    echo 'unexpected disabled or superseded port' >&2
    exit 1
fi
if "$ADAM" ports check 9000/udp > "$tmp/check" 2>&1; then
    echo 'expected managed port conflict' >&2
    exit 1
fi
grep -q 'owned by realm' "$tmp/check"
if "$ADAM" ports check 123abc > "$tmp/check" 2>&1; then
    echo 'accepted malformed port' >&2
    exit 1
fi
"$ADAM" ports check 65534/tcp
"$ADAM" ports sync --dry-run > "$tmp/plan"
grep -Eq '^firewall-cmd --permanent --add-port=[0-9]+/tcp$' "$tmp/plan"
test "$(tail -n 1 "$tmp/plan")" = 'firewall-cmd --reload'
test "$(grep -c -e '--add-port=80/tcp$' "$tmp/plan")" -eq 1
if ! grep -n -e '--add-port=2022/tcp$' -e '--add-port=80/tcp$' "$tmp/plan" | head -n 1 | grep -q '2022/tcp$'; then
    echo 'SSH port is ordered after a managed listener' >&2
    exit 1
fi

printf 'egress\n' > "$root/etc/nowhere/role"
rm "$root/etc/systemd/system/adam-realm.service"
if "$ADAM" ports list | grep -Eq '^(nowhere|realm) '; then
    echo 'egress or uninstalled service reserved an inbound port' >&2
    exit 1
fi

if [ -n "$root" ]; then
    mkdir -p "$root/proc/net"
    cat > "$root/proc/net/tcp6" <<'PROC'
  sl  local_address remote_address st
   0: 00000000000000000000000000000000:4268 00000000000000000000000000000000:0000 0A
PROC
    if "$ADAM" ports check 17000/tcp > "$tmp/check" 2>&1; then
        echo 'missed socket with unavailable process details' >&2
        exit 1
    fi
    grep -q 'already listening' "$tmp/check"
    echo "PASS ports contract (sandbox)"
    exit 0
fi

# Fake firewall tools log calls in the container. No firewall tool is installed or invoked.
mkdir -p "$tmp/bin"
export PATH="$tmp/bin:$PATH" TEST_LOG="$tmp/firewall.log"
cat > "$tmp/bin/firewall-cmd" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_LOG"
if [ "${FAIL_SSH:-0}" = 1 ]; then
    case "$*" in *--add-port=2022/tcp*) exit 3 ;; esac
fi
TOOL
cat > "$tmp/bin/ufw" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_LOG"
if [ "$*" = 'show added' ]; then
    cat <<'RULES'
Added user rules (see 'ufw status' for running firewall):
ufw limit log 2022/tcp comment 'operator's primary SSH port'
ufw allow 'Nginx Full'
ufw allow in on lo to any port 8080 proto tcp
ufw allow from 192.0.2.10 to any port 28000 proto tcp
ufw allow from any port 4567 to any port 28001 proto tcp
ufw allow out 8443
ufw allow in log from any to any port 12000,14000:14999 proto udp comment 'UDP service'
RULES
fi
TOOL
chmod +x "$tmp/bin/firewall-cmd" "$tmp/bin/ufw"
"$ADAM" ports sync
grep -q '^--permanent --add-port=2022/tcp$' "$TEST_LOG"
test "$(tail -n 1 "$TEST_LOG")" = '--reload'
grep -q '^net.ipv4.ip_local_reserved_ports = 80,443,8080,8443,12000,28000,28001$' \
    /etc/sysctl.d/99-adam-reserved-ports.conf
: > "$TEST_LOG"
export FAIL_SSH=1
if "$ADAM" ports sync > "$tmp/check" 2>&1; then
    echo 'synchronized firewall after SSH failure' >&2
    exit 1
fi
if grep -Eq '8080|reload' "$TEST_LOG"; then
    echo 'firewall changed managed ports after SSH failure' >&2
    exit 1
fi
: > "$TEST_LOG"
export PORT_REG_FW_BACKEND=ufw
"$ADAM" ports sync
for expected in 'show added' 'allow 8080/tcp' 'allow 28000/tcp' 'allow 28001/tcp' 'allow 443/udp' 'allow 8443/tcp'; do
    grep -Fxq "$expected" "$TEST_LOG"
done
if grep -Eq '^allow (2022/tcp|80/tcp|443/tcp|12000/udp)$' "$TEST_LOG"; then
    echo 'existing global UFW rule was duplicated' >&2
    exit 1
fi
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
# The kernel can report a listening socket without exposing the process.
case "$*" in
    '-H -uln') printf '%s\n' 'UNCONN 0 0 0.0.0.0:19689 0.0.0.0:*' 'UNCONN 0 0 0.0.0.0:12000 0.0.0.0:*' ;;
    '-H -tln') printf '%s\n' 'LISTEN 0 64 0.0.0.0:8443 0.0.0.0:*' ;;
esac
TOOL
chmod +x "$tmp/bin/ss"
if "$ADAM" ports check 19689/udp > "$tmp/check" 2>&1; then
    echo 'missed a live UDP listener with its process details hidden' >&2
    exit 1
fi
grep -q '19689/udp is already listening' "$tmp/check"
"$ADAM" doctor > "$tmp/doctor"
grep -Eq 'xray +8443/tcp$' "$tmp/doctor"
grep -Eq 'xray +12000/udp$' "$tmp/doctor"
if grep -Eq '19689/udp|xray +80/tcp' "$tmp/doctor"; then exit 1; fi
echo "PASS ports contract (sandbox and live with mock firewall)"
