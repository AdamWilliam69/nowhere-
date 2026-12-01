#!/usr/bin/env bash
# v8.8 Phase 2 E2E test suite: Unified Cert Registry, Unified Service Lifecycle,
# Unified Port Registry, Multi-Distro/OpenRC/firewalld/EPEL, and Declarative adam apply
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="${REPO_ROOT}/nowhere-install.sh"

TMP="$(mktemp -d /tmp/adam-v90-test.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

awk '
    /^\[ "\$EUID" -ne 0 \]/ { next }
    /^case "\$ACTION" in/ { exit }
    { print }
' "$SCRIPT" > "$TMP/lib.sh"

PASS=0
FAIL=0
ok()   { PASS=$((PASS + 1)); echo "  PASS: $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  FAIL: $1" >&2; }

echo "=== v8.8 Shared Subsystems, Multi-Distro & adam apply E2E Suite ==="

# ── T1: Unified Cert Registry (Port-80 coordinator, atomic sync, deploy hook, mock-ACME) ──
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    T="'"$TMP/t1"'"
    mkdir -p "$T/run" "$T/hooks" "$T/src" "$T/dst" "$T/le/live/app.example.com" "$T/acme/app.example.com_ecc"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/src/k1.pem" -out "$T/src/c1.pem" -days 60 -subj "/CN=app.example.com" >/dev/null 2>&1
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/src/k2.pem" -out "$T/src/c2.pem" -days 5 -subj "/CN=app.example.com" >/dev/null 2>&1

    CERT_REG_LOCK="$T/run/port80.lock"
    CERT_REG_SENTINEL="$T/run/nowhere-certbot-renewing"
    CERT_REG_HOOK_DIR="$T/hooks"
    CONFIG_FILE="$T/nowhere.env"
    printf "PORT_VALUE=\"80\"\n" > "$CONFIG_FILE"

    # Mock service occupying port 80 -> acquire pauses it & writes sentinel -> release restarts it
    PAUSED_LOG="$T/svc.log"
    _nw_active=1
    svc_control() {
        printf "%s %s\n" "$1" "$2" >> "$PAUSED_LOG"
        case "$1:$2" in
            is-active:nowhere) [ "$_nw_active" = "1" ] ;;
            stop:nowhere)      _nw_active=0; return 0 ;;
            start:nowhere)     _nw_active=1; return 0 ;;
            *) return 1 ;;
        esac
    }
    tcp_port_conflict() { [ "$1" = "80" ] && [ "$_nw_active" = "1" ]; }
    cert_reg_acquire_port80 "nowhere" 2
    [ -f "$CERT_REG_SENTINEL" ]
    [ "$_nw_active" = "0" ]
    cert_reg_release_port80
    [ ! -f "$CERT_REG_SENTINEL" ]
    [ "$_nw_active" = "1" ]
    grep -q "stop nowhere" "$PAUSED_LOG"
    grep -q "start nowhere" "$PAUSED_LOG"

    # Atomic sync copy + mismatch protection
    chown() { return 0; }
    cert_reg_sync_copy "$T/src/c1.pem" "$T/src/k1.pem" "$T/dst/fullchain.pem" "$T/dst/privkey.pem" "root"
    cmp -s "$T/src/c1.pem" "$T/dst/fullchain.pem"
    [ "$(stat -c %a "$T/dst/privkey.pem")" = "640" ]
    ! cert_reg_sync_copy "$T/src/c2.pem" "$T/src/k1.pem" "$T/dst/fullchain.pem" "$T/dst/privkey.pem" "root" >/dev/null 2>&1
    cmp -s "$T/src/c1.pem" "$T/dst/fullchain.pem"

    # Run the generated hook against a fixture systemd runtime on every host.
    cert_reg_install_hook "nowhere" "app.example.com" "$T/src/c2.pem" "$T/src/k2.pem" "$T/dst/fullchain.pem" "$T/dst/privkey.pem" "nowhere" "root"
    hook="$T/hooks/adam-sync-nowhere.sh"
    [ -x "$hook" ]
    mkdir -p "$T/run/systemd/system"
    sed -i "s|/run/systemd/system|$T/run/systemd/system|" "$hook"
    export HOOK_RESTART_LOG="$T/hook-restarts.log"
    systemctl() {
        if [ "$#" -ne 2 ] || [ "$1" != restart ] || [ "$2" != nowhere ]; then return 99; fi
        printf "%s %s\n" "$1" "$2" >> "$HOOK_RESTART_LOG" || return 1
        return "${HOOK_RESTART_RC:-0}"
    }
    export -f chown systemctl

    RENEWED_LINEAGE="/etc/letsencrypt/live/other.example.com" bash "$hook"
    cmp -s "$T/src/c1.pem" "$T/dst/fullchain.pem"
    [ ! -e "$HOOK_RESTART_LOG" ]
    RENEWED_LINEAGE="/etc/letsencrypt/live/app.example.com" bash "$hook"
    cmp -s "$T/src/c2.pem" "$T/dst/fullchain.pem"
    cmp -s "$T/src/k2.pem" "$T/dst/privkey.pem"
    [ "$(cat "$HOOK_RESTART_LOG")" = "restart nowhere" ]

    rc=0
    HOOK_RESTART_RC=37 RENEWED_LINEAGE="/etc/letsencrypt/live/app.example.com" bash "$hook" || rc=$?
    [ "$rc" -eq 37 ]
    [ "$(wc -l < "$HOOK_RESTART_LOG")" -eq 2 ]

    # Mock acme.sh exit code 2 (not due) + --ecc handling in cert_reg_issue
    ACME_HOME="$T/acme"
    cat > "$ACME_HOME/acme.sh" << EOF
#!/usr/bin/env bash
printf "%s\n" "\$*" >> "$T/acme_calls.log"
case "\$*" in
    *--renew*) exit 2 ;;
    *--install-cert*)
        while [ \$# -gt 0 ]; do
            case "\$1" in
                --fullchain-file) cp "$T/src/c1.pem" "\$2"; shift 2 ;;
                --key-file)       cp "$T/src/k1.pem" "\$2"; shift 2 ;;
                *) shift ;;
            esac
        done
        exit 0 ;;
esac
EOF
    chmod 755 "$ACME_HOME/acme.sh"
    cert_reg_issue "nowhere" "letsencrypt-dns" "app.example.com" "ops@example.com" "$T/dst/acme-crt.pem" "$T/dst/acme-key.pem"
    grep -q -- "--ecc" "$T/acme_calls.log"
    cmp -s "$T/src/c1.pem" "$T/dst/acme-crt.pem"
'; then ok "T1: Unified Cert Registry (port-80 lease, atomic sync, scoped hook, mock-ACME exit 2 + --ecc)"; else fail "T1"; fi

# ── T2: Unified Service Lifecycle Manager + Multi-Distro / OpenRC / EPEL / Rollback ──
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    T="'"$TMP/t2"'"
    mkdir -p "$T/systemd" "$T/openrc" "$T/bin" "$T/adam"
    SVC_SYSTEMD_DIR="$T/systemd"
    SVC_OPENRC_DIR="$T/openrc"
    MAINT_DIR="$T/adam"

    # Distro detection: Debian, Rocky/RHEL, Alpine
    printf "ID=rocky\nID_LIKE=\"rhel centos fedora\"\n" > "$T/os-rhel"
    SVC_OS_RELEASE_FILE="$T/os-rhel"
    [ "$(svc_distro_family)" = "rhel" ]
    ! svc_require_capability xanmod >/dev/null 2>&1

    printf "ID=alpine\n" > "$T/os-alpine"
    SVC_OS_RELEASE_FILE="$T/os-alpine"
    [ "$(svc_distro_family)" = "alpine" ]
    ! svc_require_capability xanmod >/dev/null 2>&1

    # EPEL bootstrap on RHEL
    SVC_OS_RELEASE_FILE="$T/os-rhel"
    _pkg_mgr() { printf "dnf"; }
    rpm() { return 1; }
    dnf() { printf "dnf %s\n" "$*" >> "$T/dnf.log"; return 0; }
    svc_ensure_epel >/dev/null 2>&1
    grep -q "install -y -q epel-release" "$T/dnf.log"

    # Systemd unit generation with unified minimal sandbox profile
    SVC_INIT_OVERRIDE="systemd"
    systemctl() { printf "systemctl %s\n" "$*" >> "$T/ctl.log"; return 0; }
    svc_install_unit "demo" "Demo Service" "/usr/local/bin/demo --run" "root" "root" "/etc/demo" "net_bind"
    grep -q "^NoNewPrivileges=true$" "$T/systemd/demo.service"
    grep -q "^ProtectSystem=strict$" "$T/systemd/demo.service"
    grep -q "^RestrictSUIDSGID=true$" "$T/systemd/demo.service"
    grep -q "^AmbientCapabilities=CAP_NET_BIND_SERVICE$" "$T/systemd/demo.service"

    # OpenRC init script generation & rc-service / rc-update control
    SVC_INIT_OVERRIDE="openrc"
    rc-service() { printf "rc-service %s\n" "$*" >> "$T/openrc.log"; return 0; }
    rc-update()  { printf "rc-update %s\n" "$*" >> "$T/openrc.log"; return 0; }
    svc_install_unit "demo" "Demo Service" "/usr/local/bin/demo --run" "root" "root" "/etc/demo" "strict"
    head -n 1 "$T/openrc/demo" | grep -qx "#!/sbin/openrc-run"
    [ -x "$T/openrc/demo" ]
    svc_control enable demo
    svc_control restart demo
    grep -q "rc-update add demo default" "$T/openrc.log"
    grep -q "rc-service demo restart" "$T/openrc.log"

    # Init-less container mode records manifest cleanly without set -e crash
    SVC_INIT_OVERRIDE="none"
    svc_install_unit "demo" "Demo Service" "/usr/local/bin/demo --run" "root" "root" "/etc/demo" "strict"
    [ -f "$MAINT_DIR/services/demo.env" ]
    ! svc_require_capability init >/dev/null 2>&1

    # Upgrade + automatic rollback on unhealthy restart
    SVC_INIT_OVERRIDE="systemd"
    printf "#!/usr/bin/env bash\necho GOOD_V1\n" > "$T/bin/app"
    printf "#!/usr/bin/env bash\necho BAD_V2\n"  > "$T/bin/app.new"
    chmod 755 "$T/bin/app" "$T/bin/app.new"
    sleep() { return 0; }
    _mock_health() {
        "$T/bin/app" | grep -q "GOOD_V1"
    }
    ! svc_upgrade_binary "demo" "$T/bin/app" "$T/bin/app.new" "$T/bin/app.previous" _mock_health 1 >/dev/null 2>&1
    "$T/bin/app" | grep -qx "GOOD_V1"
'; then ok "T2: Unified Service Lifecycle (Debian/RHEL/Alpine, EPEL, systemd sandbox, OpenRC, container, upgrade rollback)"; else fail "T2"; fi

# ── T3: Unified Port Registry (conflict detection, UFW + firewalld sync, SSH guard, reserved ports) ──
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    T="'"$TMP/t3"'"
    mkdir -p "$T/sysctl.d" "$T/snell/ports" "$T/etc/nowhere"
    RESERVED_PORTS_FILE="$T/sysctl.d/99-adam-reserved-ports.conf"
    BIN_PATH="/bin/true"; SERVICE_FILE="/nonexistent"
    SNELL_BIN="/bin/true"; SNELL_SERVICE="/nonexistent"
    SNELL_CONF="$T/snell/snell.conf"; SNELL_PORTS_DIR="$T/snell/ports"
    XRAY_BIN="/nonexistent"; XRAY_SERVICE="/nonexistent"
    REALM_BIN="/nonexistent"; REALM_SERVICE="/nonexistent"
    CADDY_BIN="/nonexistent"; CADDY_SERVICE="/nonexistent"
    detect_ssh_ports() { printf "22"; }
    nowhere_ports() { printf "443/tcp\n443/udp\n"; }
    snell_all_ports() { printf "28000\n"; }
    tcp_port_conflict() { return 1; }
    udp_listening() { return 1; }

    # Single source of truth list & conflict check
    plist="$(port_reg_list_all)"
    grep -q "^ssh 22/tcp$" <<< "$plist"
    grep -q "^nowhere 443/tcp$" <<< "$plist"
    grep -q "^snell 28000/tcp$" <<< "$plist"
    port_reg_check_conflict 443 tcp "snell" >/dev/null 2>&1
    ! port_reg_check_conflict 443 tcp "nowhere" >/dev/null 2>&1
    ! port_reg_check_conflict 19999 tcp >/dev/null 2>&1

    # firewalld backend sync + SSH lockout guard
    PORT_REG_FW_BACKEND="firewalld"
    firewall-cmd() { printf "firewall-cmd %s\n" "$*" >> "$T/fwd.log"; return 0; }
    reserved_ports_writable() { return 1; }
    port_reg_sync >/dev/null 2>&1
    grep -q -- "--permanent --add-port=22/tcp" "$T/fwd.log"
    grep -q -- "--permanent --add-port=443/tcp" "$T/fwd.log"
    grep -q -- "--permanent --add-port=28000/tcp" "$T/fwd.log"
    grep -q -- "--reload" "$T/fwd.log"
    grep -q "net.ipv4.ip_local_reserved_ports = 443,28000" "$RESERVED_PORTS_FILE"

    # SSH lockout guard under firewalld: if SSH allow fails, abort before opening other ports
    firewall-cmd() {
        case "$*" in *22/tcp*) return 1 ;; *) printf "BAD_CALL %s\n" "$*" >> "$T/fwd_bad.log"; return 0 ;; esac
    }
    ! port_reg_allow "9443/tcp" >/dev/null 2>&1
    [ ! -f "$T/fwd_bad.log" ]

    # port_reg_deny refuses SSH deletion and preserves ports still owned by another service
    ! port_reg_deny "22/tcp" >/dev/null 2>&1
    port_reg_deny "443/tcp" "snell" >/dev/null 2>&1
'; then ok "T3: Unified Port Registry (truth table, conflict check, firewalld sync, SSH lockout guard, ip_local_reserved_ports)"; else fail "T3"; fi

# ── T4: Declarative / Headless adam apply + lang switch + mock-ACME tls=2 + do_restore E2E ──
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    T="'"$TMP/t4"'"
    mkdir -p "$T/etc/nowhere/certs" "$T/etc/snell/ports" "$T/etc/adam" "$T/systemd" "$T/sysctl.d" "$T/src" "$T/hooks"
    CONFIG_DIR="$T/etc/nowhere"; CONFIG_FILE="$CONFIG_DIR/nowhere.env"; ROLE_FILE="$CONFIG_DIR/role"
    TLS_PIN_FILE="$CONFIG_DIR/tls-pin.txt"; VERSION_FILE="$CONFIG_DIR/version.txt"
    BIN_PATH="/bin/true"; SERVICE_FILE="$T/systemd/nowhere.service"
    SNELL_BIN="/bin/true"; SNELL_DIR="$T/etc/snell"; SNELL_CONF="$SNELL_DIR/snell-server.conf"; SNELL_PORTS_DIR="$SNELL_DIR/ports"; SNELL_SERVICE="$T/systemd/snell.service"
    XRAY_BIN="/nonexistent"; XRAY_SERVICE="/nonexistent"
    REALM_BIN="/nonexistent"; REALM_SERVICE="/nonexistent"
    CADDY_BIN="/nonexistent"; CADDY_SERVICE="/nonexistent"
    MAINT_DIR="$T/etc/adam"; LANG_FILE="$MAINT_DIR/lang"; MAINT_ENV="$MAINT_DIR/maintain.env"
    SVC_SYSTEMD_DIR="$T/systemd"; SVC_INIT_OVERRIDE="systemd"
    CERT_REG_HOOK_DIR="$T/hooks"; RESERVED_PORTS_FILE="$T/sysctl.d/99-adam-reserved-ports.conf"
    PORT_REG_FW_BACKEND="firewalld"
    MAINT_LOCK="$T/maint.lock"
    _systemd_available() { return 0; }
    nowhere_binary_version() { echo v3.5.0; }
    nowhere_configure_renewal() { return 0; }
    setup_nowhere_user() { NOWHERE_USER=root; }
    tcp_listening() { return 0; }
    sleep() { :; }
    firewall-cmd() { printf "firewall-cmd %s\n" "$*" >> "$T/fwd.log"; return 0; }
    systemctl() { return 0; }
    chown() { return 0; }
    detect_ssh_ports() { printf "22"; }
    tcp_port_conflict() { return 1; }
    udp_listening() { return 0; }
    check_port_occupied_by_other() { :; }
    reserved_ports_writable() { return 1; }
    maint_install_timers() { return 0; }

    # 1) Reject shell-injection profile
    cat > "$T/bad.env" << "EOF"
APPLY_LANG="en"
APPLY_NOWHERE_DOMAIN="$(touch /tmp/pwn_apply)"
EOF
    ! do_apply "$T/bad.env" --dry-run >/dev/null 2>&1

    # 2) Reject internal port conflict (Nowhere & Snell sharing port 443)
    cat > "$T/conflict.env" << "EOF"
APPLY_NOWHERE_ENABLE="1"
APPLY_NOWHERE_PORT="443"
APPLY_SNELL_ENABLE="1"
APPLY_SNELL_PORT="443"
EOF
    ! do_apply "$T/conflict.env" --dry-run >/dev/null 2>&1

    # 3) --dry-run succeeds without touching disk
    cat > "$T/tls1.env" << "EOF"
APPLY_LANG="en"
APPLY_NOWHERE_ENABLE="1"
APPLY_NOWHERE_ROLE="portal"
APPLY_NOWHERE_TLS_MODE="1"
APPLY_NOWHERE_PUBLIC_HOST="203.0.113.55"
APPLY_NOWHERE_PORT="443"
APPLY_NOWHERE_NET="mix"
APPLY_NOWHERE_KEY="0123456789abcdef0123456789abcdef"
APPLY_SNELL_ENABLE="1"
APPLY_SNELL_PORT="34567"
APPLY_SNELL_MODE="default"
APPLY_MAINT_WATCHDOG="1"
APPLY_FIREWALL_SYNC="1"
EOF
    do_apply "$T/tls1.env" --dry-run >/dev/null 2>&1
    [ ! -f "$CONFIG_FILE" ]

    # 4) Live apply tls=1 + Snell + en lang + firewalld sync
    do_apply "$T/tls1.env" >/dev/null 2>&1
    [ "$(cat "$LANG_FILE")" = "en" ]
    [ "$ADAM_LANG" = "en" ]
    grep -q "^TLS_MODE_VALUE=\"1\"$" "$CONFIG_FILE"
    grep -q "^PORT_VALUE=\"443\"$" "$CONFIG_FILE"
    grep -q "listen = 0.0.0.0:34567" "$SNELL_CONF"
    [ -f "$T/systemd/nowhere.service" ] && [ -f "$T/systemd/snell.service" ]
    grep -q -- "--add-port=34567/tcp" "$T/fwd.log"

    # 5) Live apply tls=2 with manual cert sync + zh switch back
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/src/k.pem" -out "$T/src/c.pem" -days 60 -subj "/CN=apply.example.com" -addext "subjectAltName=DNS:apply.example.com" >/dev/null 2>&1
    cat > "$T/tls2.env" << EOF
APPLY_LANG="zh"
APPLY_NOWHERE_ENABLE="1"
APPLY_NOWHERE_ROLE="portal"
APPLY_NOWHERE_TLS_MODE="2"
APPLY_NOWHERE_CERT_METHOD="manual"
APPLY_NOWHERE_DOMAIN="apply.example.com"
APPLY_NOWHERE_PUBLIC_HOST="apply.example.com"
APPLY_NOWHERE_PORT="8443"
APPLY_NOWHERE_NET="mix"
APPLY_NOWHERE_KEY="fedcba9876543210fedcba9876543210"
APPLY_NOWHERE_CRT="$T/src/c.pem"
APPLY_NOWHERE_KEY_PEM="$T/src/k.pem"
EOF
    do_apply "$T/tls2.env" >/dev/null 2>&1
    [ "$(cat "$LANG_FILE")" = "zh" ]
    grep -q "^TLS_MODE_VALUE=\"2\"$" "$CONFIG_FILE"
    cmp -s "$T/src/c.pem" "$CONFIG_DIR/certs/active/fullchain.pem"
    cert_reg_list_all | grep -q "^nowhere|apply.example.com|manual|.*|ok$"
    cert_reg_check_expiry 14

    # 6) Non-root CLI check for --version and caps in en & zh
    ver_out="$(bash "'"$SCRIPT"'" --version)"
    [ "$ver_out" = "nowhere-install.sh 8.9" ]
    caps_en="$(bash "'"$SCRIPT"'" --lang en caps)"
    grep -q "^distro=" <<< "$caps_en"
    grep -q "^init=" <<< "$caps_en"
'; then ok "T4: Declarative adam apply (--dry-run, injection/conflict reject, tls=1 & tls=2 live apply, en/zh switch, caps)"; else fail "T4"; fi

# ── T5: E2E mock-ACME migrate-tls2 (upgrade + failure rollback) & do_restore validation ──
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    T="'"$TMP/t5"'"
    mkdir -p "$T/etc/nowhere/certs" "$T/systemd" "$T/le/live/mig.example.com" "$T/le/archive/mig.example.com" "$T/run" "$T/restore_tgt"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout "$T/le/archive/mig.example.com/privkey1.pem" \
        -out "$T/le/archive/mig.example.com/fullchain1.pem" \
        -days 60 -subj "/CN=mig.example.com" \
        -addext "subjectAltName=DNS:mig.example.com" >/dev/null 2>&1
    ln -s "../../archive/mig.example.com/fullchain1.pem" "$T/le/live/mig.example.com/fullchain.pem"
    ln -s "../../archive/mig.example.com/privkey1.pem" "$T/le/live/mig.example.com/privkey.pem"

    CONFIG_DIR="$T/etc/nowhere"; CONFIG_FILE="$CONFIG_DIR/nowhere.env"; ROLE_FILE="$CONFIG_DIR/role"
    TLS_PIN_FILE="$CONFIG_DIR/tls-pin.txt"; VERSION_FILE="$CONFIG_DIR/version.txt"
    BIN_PATH="/bin/true"; SERVICE_FILE="$T/systemd/nowhere.service"; MAINT_LOCK="$T/run/adam.lock"
    printf "portal\n" > "$ROLE_FILE"
    cat > "$CONFIG_FILE" << "EOF"
NOWHERE_PORTAL="portal://0123456789abcdef0123456789abcdef@*:443?tls=1&morph=1"
DOMAIN_VALUE=""
PUBLIC_HOST_VALUE="203.0.113.55"
LISTEN_HOST_VALUE=""
PORT_MODE_VALUE="same"
PORT_VALUE="443"
TCP_PORT_VALUE="443"
UDP_PORT_VALUE="443"
SHARED_KEY_VALUE="0123456789abcdef0123456789abcdef"
NET_VALUE="mix"
TLS_MODE_VALUE="1"
CERT_METHOD_VALUE=""
CRT_VALUE=""
KEY_PEM_VALUE=""
CRT_RUNTIME_VALUE=""
KEY_PEM_RUNTIME_VALUE=""
OUT_TYPE_VALUE="direct"
SOCKS_VALUE="none"
DIAL_MODE_VALUE="single"
DIAL_VALUE="auto"
DIAL4_VALUE="auto"
DIAL6_VALUE="auto"
RATE_VALUE="0"
ETAR_VALUE="0"
MORPH_VALUE="1"
EOF
    printf "[Unit]\nDescription=old\n[Service]\nUser=nowhere\n" > "$SERVICE_FILE"

    # Mock ACME & system helpers for migrate-tls2
    systemctl() { return 0; }
    apt_install() { return 0; }
    nowhere_configure_renewal() { return 0; }
    setup_nowhere_user() { NOWHERE_USER=root; }
    install_dependencies() { return 0; }
    command() { if [ "${1:-}" = "-v" ] && [ "${2:-}" = "certbot" ]; then return 0; fi; builtin command "$@"; }
    maint_lock_manual() { return 0; }
    obtain_portal_cert() {
        CRT="$T/le/live/mig.example.com/fullchain.pem"
        KEY_PEM="$T/le/live/mig.example.com/privkey.pem"
        return 0
    }
    chown() { return 0; }
    write_config_summary() { :; }
    restart_nowhere_with_fallback() { return 0; }
    fw_allow_for_service() { return 0; }
    nowhere_fix_perms() { :; }

    # 1) Failure rollback: restart fails -> nowhere.env stays at TLS_MODE_VALUE="1"
    restart_nowhere_with_fallback() { return 1; }
    ! ( do_migrate_tls2 < <(printf "1\nmig.example.com\nops@example.com\ny\n") ) >/dev/null 2>&1
    grep -q "^TLS_MODE_VALUE=\"1\"$" "$CONFIG_FILE"

    # 2) Success upgrade: tls=1 -> tls=2 + runtime cert synced + pin file cleared
    printf "deadbeef\n" > "$TLS_PIN_FILE"
    restart_nowhere_with_fallback() { return 0; }
    do_migrate_tls2 < <(printf "1\nmig.example.com\nops@example.com\ny\n") >/dev/null 2>&1
    grep -q "^TLS_MODE_VALUE=\"2\"$" "$CONFIG_FILE"
    grep -q "^DOMAIN_VALUE=\"mig.example.com\"$" "$CONFIG_FILE"
    cmp -s "$T/le/archive/mig.example.com/fullchain1.pem" "$CONFIG_DIR/certs/active/fullchain.pem"
    [ ! -f "$TLS_PIN_FILE" ]

    # 3) Encrypted backup + restore validation E2E (good archive passes, tampered archive rejected)
    python3 - "$T" << "PY"
import io, os, tarfile, sys
t = sys.argv[1]
with tarfile.open(f"{t}/good.tgz", "w:gz") as tf:
    data = open(f"{t}/etc/nowhere/nowhere.env", "rb").read()
    ti = tarfile.TarInfo("etc/nowhere/nowhere.env"); ti.size = len(data); ti.mode = 0o600
    tf.addfile(ti, io.BytesIO(data))
    ti2 = tarfile.TarInfo("etc/letsencrypt/live/mig.example.com/fullchain.pem")
    ti2.type = tarfile.SYMTYPE; ti2.linkname = "../../archive/mig.example.com/fullchain1.pem"
    tf.addfile(ti2)
with tarfile.open(f"{t}/evil.tgz", "w:gz") as tf:
    data = b"#!/bin/sh\nwhoami\n"
    ti = tarfile.TarInfo("etc/letsencrypt/renewal-hooks/deploy/evil.sh"); ti.size = len(data); ti.mode = 0o755
    tf.addfile(ti, io.BytesIO(data))
PY
    _backup_encrypt_file "$T/good.tgz" "$T/good.tgz.enc" "TestPassphrase#2026"
    _backup_decrypt_file "$T/good.tgz.enc" "$T/good.dec.tgz" "TestPassphrase#2026"
    _restore_validate_archive "$T/good.dec.tgz" >/dev/null 2>&1
    ! _restore_validate_archive "$T/evil.tgz" >/dev/null 2>&1
'; then ok "T5: E2E mock-ACME migrate-tls2 (rollback + upgrade) and encrypted backup/restore validation"; else fail "T5"; fi

echo ""
echo "=== v8.8 Summary: PASS=${PASS}, FAIL=${FAIL} ==="
[ "$FAIL" -eq 0 ]
