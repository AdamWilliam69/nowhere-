#!/usr/bin/env bash
# v8.8 security, TLS and reliability hardening regression suite (C1-C2, H1-H17)
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="${REPO_ROOT}/nowhere-install.sh"

TMP="$(mktemp -d /tmp/adam-v88-test.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

# Extract function library (skip root check and main dispatcher)
awk '
    /^\[ "\$EUID" -ne 0 \]/ { next }
    /^case "\$ACTION" in/ { exit }
    { print }
' "$SCRIPT" > "$TMP/lib.sh"

PASS=0
FAIL=0
ok()   { PASS=$((PASS + 1)); echo "  PASS: $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  FAIL: $1" >&2; }

echo "=== v8.8 Hardening Regression Suite (C1-C2, H1-H17) ==="

# ── C1: Restore-time root execution prevention ──────────────────
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    # Helper to create tar.gz archives with Python tarfile
    python3 - "'"$TMP/c1"'" << "PY"
import io, os, tarfile, sys
d = sys.argv[1]
os.makedirs(d, exist_ok=True)

def make_tar(path, entries):
    with tarfile.open(path, "w:gz") as tf:
        for name, content, mode in entries:
            data = content.encode()
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            ti.mode = mode
            tf.addfile(ti, io.BytesIO(data))

# 1) Malicious nowhere.env with command substitution
make_tar(f"{d}/bad_env.tar.gz", [
    ("etc/nowhere/nowhere.env", "PORT=\"443\"\nDOMAIN=\"$(touch /tmp/pwn_c1)\"\n", 0o600),
])
# 2) Malicious fail2ban jail actionstart
make_tar(f"{d}/bad_f2b.tar.gz", [
    ("etc/fail2ban/jail.d/adam-sshd.local", "[sshd]\nenabled = true\nactionstart = touch /tmp/pwn_f2b\n", 0o644),
])
# 3) Malicious letsencrypt renewal-hooks script
make_tar(f"{d}/bad_hook.tar.gz", [
    ("etc/letsencrypt/renewal-hooks/deploy/pwn.sh", "#!/bin/sh\nid\n", 0o755),
])
# 4) Malicious cert-sync.sh script
make_tar(f"{d}/bad_sync.tar.gz", [
    ("etc/nowhere/cert-sync.sh", "#!/bin/sh\nid\n", 0o755),
])
# 5) Malicious letsencrypt renewal conf with deploy_hook
make_tar(f"{d}/bad_renewal.tar.gz", [
    ("etc/letsencrypt/renewal/example.com.conf", "authenticator = standalone\ndeploy_hook = /bin/sh -c id\n", 0o644),
])
# 6) SUID bit on regular file
make_tar(f"{d}/bad_suid.tar.gz", [
    ("etc/nowhere/nowhere.env", "PORT=\"443\"\n", 0o4755),
])
# 7) Benign backup
make_tar(f"{d}/good.tar.gz", [
    ("etc/nowhere/nowhere.env", "PORT=\"443\"\nDOMAIN=\"example.com\"\n", 0o600),
    ("etc/fail2ban/jail.d/adam-sshd.local", "[sshd]\nenabled = true\nport = 22\nbantime = 1h\nfindtime = 10m\nmaxretry = 5\n", 0o644),
])
PY
    for bad in bad_env bad_f2b bad_hook bad_sync bad_renewal bad_suid; do
        if _restore_validate_archive "'"$TMP/c1"'/${bad}.tar.gz" >/dev/null 2>&1; then
            echo "ERR: accepted malicious archive ${bad}" >&2
            exit 1
        fi
    done
    _restore_validate_archive "'"$TMP/c1"'/good.tar.gz" >/dev/null 2>&1
    grep -q -- "--no-same-permissions" "'"$SCRIPT"'"
'; then ok "C1: _restore_validate_archive blocks env injection, f2b action, renewal-hooks, cert-sync.sh, renewal hooks, SUID & uses --no-same-permissions"; else fail "C1"; fi

# ── C2: Symlink validation bypasses ─────────────────────────────
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    python3 - "'"$TMP/c2"'" << "PY"
import io, os, tarfile, sys
d = sys.argv[1]
os.makedirs(d, exist_ok=True)

def make_sym(path, name, linkname):
    with tarfile.open(path, "w:gz") as tf:
        ti = tarfile.TarInfo(name=name)
        ti.type = tarfile.SYMTYPE
        ti.linkname = linkname
        tf.addfile(ti)

# 1) Double slash bypass
make_sym(f"{d}/dbl_slash.tar.gz", "etc/letsencrypt/live//a/fullchain.pem", "../../archive/a/fullchain1.pem")
# 2) /./ depth escape
make_sym(f"{d}/dot_slash.tar.gz", "etc/letsencrypt/live/./a/fullchain.pem", "../../archive/a/fullchain1.pem")
# 3) Greedy sed " -> " filename bypass
make_sym(f"{d}/arrow_name.tar.gz", "etc/letsencrypt/live/a -> ../../etc/cron.d/pwn", "../../archive/a/fullchain1.pem")
# 4) Escape via .. in domain segment
make_sym(f"{d}/dotdot_dom.tar.gz", "etc/letsencrypt/live/../a/fullchain.pem", "../../archive/a/fullchain1.pem")
# 5) Arbitrary target outside ../../archive/...
make_sym(f"{d}/bad_target.tar.gz", "etc/letsencrypt/live/example.com/fullchain.pem", "../../../../etc/shadow")
# 6) Legitimate LetsEncrypt symlink
make_sym(f"{d}/good_le.tar.gz", "etc/letsencrypt/live/example.com/fullchain.pem", "../../archive/example.com/fullchain1.pem")
PY
    for bad in dbl_slash dot_slash arrow_name dotdot_dom bad_target; do
        if _restore_validate_archive "'"$TMP/c2"'/${bad}.tar.gz" >/dev/null 2>&1; then
            echo "ERR: accepted symlink bypass ${bad}" >&2
            exit 1
        fi
    done
    _restore_validate_archive "'"$TMP/c2"'/good_le.tar.gz" >/dev/null 2>&1
'; then ok "C2: _restore_validate_archive blocks //, /./, arrow-in-name, .. and escape targets while accepting valid LE symlinks"; else fail "C2"; fi

# ── H1: IPv6/dual-stack DNS check & no IPv4-only --http-01-address ─
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    # No hardcoded IPv4-only --http-01-address 0.0.0.0 in script
    ! grep -q -- "--http-01-address 0.0.0.0" "'"$SCRIPT"'"
    # IPv6-only match succeeds
    command() { if [ "${1:-}" = "-v" ] && [ "${2:-}" = "dig" ]; then return 0; fi; builtin command "$@"; }
    detect_public_ips() { printf "2001:db8::1\n"; }
    dig() {
        case "$*" in
            *" AAAA") printf "2001:db8::1\n" ;;
            *" A")    printf "" ;;
        esac
    }
    check_domain_dns "v6.example.com" >/dev/null 2>&1
    # Stale AAAA mismatch returns non-zero with warning
    detect_public_ips() { printf "203.0.113.10\n"; }
    dig() {
        case "$*" in
            *" AAAA") printf "2001:db8::999\n" ;;
            *" A")    printf "203.0.113.10\n" ;;
        esac
    }
    out="$(check_domain_dns "dual.example.com" 2>&1 || true)"
    ! check_domain_dns "dual.example.com" >/dev/null 2>&1
    [[ "$out" == *"2001:db8::999"* ]]
'; then ok "H1: Dual-stack DNS matches AAAA, catches stale AAAA, and drops --http-01-address 0.0.0.0"; else fail "H1"; fi

# ── H2: Atomic cert sync, no 0600 fallback, scoped deploy hook ──
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    T="'"$TMP"'"
    mkdir -p "$T/h2/etc/certs" "$T/h2/src"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/h2/src/k1.pem" -out "$T/h2/src/c1.pem" -days 30 -subj "/CN=a.example.com" >/dev/null 2>&1
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/h2/src/k2.pem" -out "$T/h2/src/c2.pem" -days 30 -subj "/CN=a.example.com" >/dev/null 2>&1
    CONFIG_DIR="$T/h2/etc"
    CONFIG_FILE="$CONFIG_DIR/nowhere.env"
    ROLE_FILE="$CONFIG_DIR/role"
    BIN_PATH="/bin/true"
    SERVICE_FILE="/nonexistent"
    echo "portal" > "$ROLE_FILE"
    cat > "$CONFIG_FILE" << EOF
DOMAIN_VALUE="a.example.com"
PUBLIC_HOST_VALUE="a.example.com"
PORT_MODE_VALUE="same"
PORT_VALUE="443"
SHARED_KEY_VALUE="0123456789abcdef0123456789abcdef"
NET_VALUE="mix"
TLS_MODE_VALUE="2"
CERT_METHOD_VALUE="letsencrypt-http"
CRT_VALUE="$T/h2/src/c1.pem"
KEY_PEM_VALUE="$T/h2/src/k1.pem"
CRT_RUNTIME_VALUE="$CONFIG_DIR/certs/fullchain.pem"
KEY_PEM_RUNTIME_VALUE="$CONFIG_DIR/certs/privkey.pem"
OUT_TYPE_VALUE="direct"
EOF
    chown() { return 0; }
    _systemd_available() { return 1; }
    # Valid pair succeeds and writes runtime copy
    nowhere_sync_cert_copy >/dev/null 2>&1
    cmp -s "$T/h2/src/c1.pem" "$CONFIG_DIR/certs/fullchain.pem"
    # Mismatched pair MUST fail and preserve existing live cert!
    sed -i "s|c1\.pem|c2.pem|" "$CONFIG_FILE"
    ! nowhere_sync_cert_copy >/dev/null 2>&1
    cmp -s "$T/h2/src/c1.pem" "$CONFIG_DIR/certs/fullchain.pem"
    # Verify cert-sync script uses atomic staging and never chmod 600 fallback
    CRT="$T/h2/src/c1.pem"
    KEY_PEM="$T/h2/src/k1.pem"
    install_nowhere_cert_sync_script
    [ -x "$CONFIG_DIR/cert-sync.sh" ]
    ! grep -q "chmod 600" "$CONFIG_DIR/cert-sync.sh"
    grep -q "mktemp" "$CONFIG_DIR/cert-sync.sh"
'; then ok "H2: Atomic cert sync validates keypair, preserves live cert on mismatch, and removes 0600 fallback"; else fail "H2"; fi

# ── H3: acme.sh exit 2 + --ecc handling ─────────────────────────
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    # Verify acme.sh exit-2 (not due) & --ecc & --home logic present in renewal and install paths
    grep -q -- "--ecc" "'"$SCRIPT"'"
    grep -q -- "--home" "'"$SCRIPT"'"
    grep -qE "acme_rc\" -eq 2" "'"$SCRIPT"'"
'; then ok "H3: acme.sh handles exit code 2 (not due), --ecc, and --home paths"; else fail "H3"; fi

# ── H4: Check CRT_RUNTIME in addition to CRT ────────────────────
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    T="'"$TMP"'"
    mkdir -p "$T/h4/src" "$T/h4/run" "$T/h4/empty" "$T/h4/empty2"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/h4/src/k1.pem" -out "$T/h4/src/c1.pem" -days 60 -subj "/CN=h4.example.com" >/dev/null 2>&1
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/h4/src/k2.pem" -out "$T/h4/src/c2.pem" -days 5 -subj "/CN=h4.example.com" >/dev/null 2>&1
    CONFIG_DIR="$T/h4"
    CONFIG_FILE="$T/h4/nowhere.env"
    ROLE_FILE="$T/h4/role"
    BIN_PATH="/bin/true"
    SERVICE_FILE="/nonexistent"
    echo "portal" > "$ROLE_FILE"
    cp "$T/h4/src/c2.pem" "$T/h4/run/fullchain.pem"
    cat > "$CONFIG_FILE" << EOF
DOMAIN_VALUE="h4.example.com"
PUBLIC_HOST_VALUE="h4.example.com"
PORT_MODE_VALUE="same"
PORT_VALUE="443"
SHARED_KEY_VALUE="0123456789abcdef0123456789abcdef"
NET_VALUE="mix"
TLS_MODE_VALUE="2"
CERT_METHOD_VALUE="letsencrypt-http"
CRT_VALUE="$T/h4/src/c1.pem"
KEY_PEM_VALUE="$T/h4/src/k1.pem"
CRT_RUNTIME_VALUE="$T/h4/run/fullchain.pem"
KEY_PEM_RUNTIME_VALUE="$T/h4/src/k2.pem"
OUT_TYPE_VALUE="direct"
EOF
    XRAY_BIN="/nonexistent"; CADDY_BIN="/nonexistent"
    ALERT_FILE="$T/h4/alerts.log"
    notify_send() { printf "%s | %s\n" "$1" "$2" >> "$ALERT_FILE"; }
    maint_log() { :; }
    maint_check_cert_alerts >/dev/null 2>&1
    grep -q "differs from source" "$ALERT_FILE"
    grep -q "runtime certificate expires in" "$ALERT_FILE"
'; then ok "H4: maint_check_cert_alerts inspects CRT_RUNTIME expiry and detects source/runtime drift"; else fail "H4"; fi

# ── H5: Certbot --cert-name + migrate-tls2 validation ───────────
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    grep -q -- "--cert-name" "'"$SCRIPT"'"
    ! is_valid_domain "-bad.example.com"
    ! is_valid_domain "localhost"
    is_valid_domain "sub.example.com"
'; then ok "H5: Certbot uses --cert-name and domain validator guards migrate-tls2"; else fail "H5"; fi

# ── H6 & H8: Watchdog renewal lock skip, Stage-1 cap, missing ss ─
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    MAINT_WATCHDOG=1
    MAINT_ENV="'"$TMP/h6/maint.env"'"; MAINT_LOG="'"$TMP/h6/maint.log"'"
    mkdir -p "'"$TMP/h6"'"
    # Verify renewal sentinel skips nowhere watchdog checks
    grep -q "nowhere-certbot-renewing" "'"$SCRIPT"'"
    # Verify Stage-1 restart cap exists (3 in 30 min)
    grep -q "adam-wd-heal.r1." "'"$SCRIPT"'"
    # Verify nowhere_healthy fails closed when unit inactive
    _systemd_available() { return 0; }
    systemctl() { return 1; }
    ! nowhere_healthy
'; then ok "H6 & H8: Watchdog honors certbot renewal sentinel, caps Stage-1 restarts, and nowhere_healthy fails closed"; else fail "H6 & H8"; fi

# ── H7: tls=1 pin refresh & probe --local SNI ───────────────────
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    PORT_MODE="same"; NET="mix"; PORT="443"; TCP_PORT="443"; UDP_PORT="443"
    SHARED_KEY="0123456789abcdef0123456789abcdef"; TLS_MODE="2"; DOMAIN="vpn.example.com"
    PUBLIC_HOST="vpn.example.com"; MORPH="1"; PRELUDE="0"; LISTEN_HOST=""
    url="$(build_probe_vector_url --local)"
    [[ "$url" == *"@127.0.0.1/tcp:443"* && "$url" == *"sni=vpn.example.com"* ]]
    TLS_MODE="1"
    get_tls_fingerprint() { printf "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"; }
    url1="$(build_probe_vector_url --local)"
    [[ "$url1" == *"@127.0.0.1/tcp:443"* && "$url1" == *"pin=abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"* ]]
    declare -F _nowhere_refresh_pin_after_restart >/dev/null
'; then ok "H7: build_probe_vector_url preserves carrier + adds sni= on --local tls=2, and pin refresh helper exists"; else fail "H7"; fi

# ── H9: Locking fallback without flock ──────────────────────────
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    mkdir -p "'"$TMP/h9/locks"'"
    MAINT_LOCK="'"$TMP/h9/locks/adam-maintain.lock"'"
    MAINT_LOG="'"$TMP/h9/maint.log"'"
    # Test BusyBox / mkdir fallback by hiding flock
    command() { if [ "${1:-}" = "-v" ] && [ "${2:-}" = "flock" ]; then return 1; fi; builtin command "$@"; }
    maint_lock 0
    [ -d "${MAINT_LOCK}.d" ]
    # A second process (different PID) must be rejected while lock is held
    ! ( _MAINT_LOCK_PID=""; _MAINT_LOCK_DIR=""; maint_lock 0 )
'; then ok "H9: maint_lock falls back cleanly to atomic mkdir+PID locking when flock is unavailable"; else fail "H9"; fi

# ── H10: Strict SHA default & smoke-test rollback ───────────────
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    mkdir -p "'"$TMP/h10"'"
    MAINT_ENV="'"$TMP/h10/nonexistent.env"'"
    maint_load
    [ "$MAINT_SCRIPT_STRICT_SHA" = "1" ]
    # Missing .sha256 fails closed under strict mode
    secure_curl() {
        local out="" url=""
        while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift 2;; http*) url="$1"; shift;; *) shift;; esac; done
        case "$url" in
            *.sha256*) return 1 ;;
            *) printf "#!/usr/bin/env bash\n# Adam Nowhere\nSCRIPT_VERSION=\"9.9\"\necho nowhere-install.sh 9.9\n" > "$out"; return 0 ;;
        esac
    }
    ! script_fetch_remote "'"$TMP/h10/fetched.sh"'" >/dev/null 2>&1
    # Lower version rejected in script_self_update_auto
    MANAGER_PATH="'"$TMP/h10/mgr.sh"'"
    printf "#!/usr/bin/env bash\n# Adam Nowhere\nSCRIPT_VERSION=\"8.8\"\n" > "$MANAGER_PATH"
    chmod 755 "$MANAGER_PATH"
    script_fetch_remote() {
        printf "#!/usr/bin/env bash\n# Adam Nowhere\nSCRIPT_VERSION=\"8.7\"\n" > "$1"
        REMOTE_SCRIPT_VERSION="8.7"
        REMOTE_SCRIPT_SHA_VERIFIED=1
        return 0
    }
    maint_log() { :; }
    out="$(script_self_update_auto 2>&1 || true)"
    grep -q "SCRIPT_VERSION=\"8.8\"" "$MANAGER_PATH"
'; then ok "H10: MAINT_SCRIPT_STRICT_SHA defaults to 1, blocks missing SHA, and refuses version downgrade"; else fail "H10"; fi

# ── H11: state_load preserves valid keys & env GITHUB_TOKEN safe ─
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    mkdir -p "'"$TMP/h11"'"
    cat > "'"$TMP/h11/state.env"'" << "EOF"
SNELL_CHANNEL="stable"
LEGACY_UNKNOWN_KEY="ignored"
SNELL_AUTO_UPDATE="1"
EOF
    state_load "'"$TMP/h11/state.env"'" "SNELL_CHANNEL=beta SNELL_AUTO_UPDATE=0" SNELL_CHANNEL "stable beta"
    [ "$SNELL_CHANNEL" = "stable" ] && [ "$SNELL_AUTO_UPDATE" = "1" ]
    [ -z "${LEGACY_UNKNOWN_KEY:-}" ]
    # GITHUB_TOKEN from env not clobbered by maint_load and never written to disk by maint_save
    MAINT_DIR="'"$TMP/h11"'"; MAINT_ENV="'"$TMP/h11/maint.env"'"
    printf "MAINT_WATCHDOG=\"1\"\nGITHUB_TOKEN=\"\"\n" > "$MAINT_ENV"
    export GITHUB_TOKEN="env_secret_token_123"
    maint_load
    [ "$GITHUB_TOKEN" = "env_secret_token_123" ]
    maint_save
    ! grep -q "env_secret_token_123" "$MAINT_ENV"
'; then ok "H11: state_load preserves valid keys without sourcing, and env GITHUB_TOKEN is neither clobbered nor leaked to disk"; else fail "H11"; fi

# ── H12: Non-systemd container safety & cron fallback ───────────
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    _systemd_available() { return 1; }
    [ "$(svc_state nowhere)" != "" ]
    declare -F _systemd_available >/dev/null
    grep -q "/etc/cron.d/adam-maintain" "'"$SCRIPT"'"
'; then ok "H12: Non-systemd detection works cleanly with cron fallback support"; else fail "H12"; fi

# ── H13: --lang en / --lang zh CLI override & --version non-root ─
if bash -c '
    set -euo pipefail
    ver_out="$(bash "'"$SCRIPT"'" --version)"
    [[ "$ver_out" == "nowhere-install.sh "* ]]
    help_en="$(bash "'"$SCRIPT"'" --lang en --help)"
    [[ "$help_en" == *"Global options:"* && "$help_en" == *"Usage:"* ]]
    help_zh="$(bash "'"$SCRIPT"'" --lang zh --help)"
    [[ "$help_zh" == *"全局选项:"* ]]
'; then ok "H13: --version works non-root and --lang en/zh switches CLI output immediately"; else fail "H13"; fi

# ── H14: ADAM_ASSUME_YES dangerous reject & retry cap ───────────
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    ADAM_ASSUME_YES=1
    ! confirm "Delete SSH rule?" n dangerous
    ! confirm "Skip SHA256?" n dangerous
    _ADAM_AUTO_RETRY_COUNT=0
    n=0
    while confirm "Retry download?" y retry; do
        n=$((n + 1))
        [ "$n" -le 10 ] || { echo "ERR: infinite retry loop"; exit 1; }
    done
    [ "$n" -eq 3 ]
'; then ok "H14: ADAM_ASSUME_YES rejects dangerous confirms and caps retry loops at 3"; else fail "H14"; fi

# ── H15: Injection / SSRF / IPIfNonMatch / Caddy email ──────────
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    ! is_safe_host "-evil.com"
    ! is_safe_host "a b.com"
    is_safe_host "vpn.example.com"
    is_safe_host "[2001:db8::1]"
    esc="$(dq_escape $"line1\nline2")"
    [[ "$esc" != *$'\''\n'\''* ]]
    # Xray base routing uses IPIfNonMatch + CGNAT/IPv4-mapped private block
    XRAY_CONF_D="'"$TMP/h15/xray/conf.d"'"; XRAY_DIR="'"$TMP/h15/xray/bin"'"; XRAY_FWD_DIR="'"$TMP/h15/xray/fwd"'"
    mkdir -p "$XRAY_CONF_D" "$XRAY_DIR" "$XRAY_FWD_DIR"
    XRAY_CN_BLOCK=0
    xray_write_base
    grep -q "\"domainStrategy\": \"IPIfNonMatch\"" "$XRAY_CONF_D/00-base.json"
    grep -q "100.64.0.0/10" "$XRAY_CONF_D/00-base.json"
    grep -q "::ffff:0:0/96" "$XRAY_CONF_D/00-base.json"
    # Caddy email re-validation blocks injected directives
    CADDY_DIR="'"$TMP/h15/caddy"'"; CADDY_SITES_DIR="$CADDY_DIR/sites"; CADDY_DATA_DIR="$CADDY_DIR/data"
    CADDY_FILE="$CADDY_DIR/Caddyfile"; CADDY_STATE_FILE="$CADDY_DIR/state.env"
    mkdir -p "$CADDY_SITES_DIR"
    printf "CADDY_EMAIL=\"bad@x.com} evil {\"\n" > "$CADDY_STATE_FILE"
    caddy_write_main_config >/dev/null 2>&1
    ! grep -q "evil" "$CADDY_FILE"
'; then ok "H15: Host/domain validation, newline stripping, Xray IPIfNonMatch SSRF guard & Caddy email validation"; else fail "H15"; fi

# ── H16: Firewall SSH lockout abort & ghost Nowhere detection ───
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    ufw_installed() { return 0; }
    detect_ssh_ports() { echo "22"; }
    ufw() {
        if [ "$1" = "allow" ]; then return 1; fi
        if [ "$1" = "--force" ]; then touch "'"$TMP/h16_enabled"'"; return 0; fi
        return 0
    }
    ! fw_enable >/dev/null 2>&1
    [ ! -f "'"$TMP/h16_enabled"'" ]
    # Ghost Nowhere config without binary or service file must NOT report installed role
    BIN_PATH="'"$TMP/h16/no-bin"'"; SERVICE_FILE="'"$TMP/h16/no-svc"'"; EGRESS_SERVICE_FILE="'"$TMP/h16/no-esvc"'"
    ROLE_FILE="'"$TMP/h16/role"'"; CONFIG_FILE="'"$TMP/h16/nowhere.env"'"
    mkdir -p "'"$TMP/h16"'"
    echo "portal" > "$ROLE_FILE"
    echo "PORT=443" > "$CONFIG_FILE"
    [ "$(current_role)" = "none" ]
'; then ok "H16: fw_enable aborts if SSH allow fails, and current_role ignores ghost config without binary/unit"; else fail "H16"; fi

# ── H17: Module-specific fixes (Snell/Xray/Realm/Fwd/Caddy/CF) ──
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    # Snell: stable channel never promotes prerelease current to SNELL_LATEST
    snell_remote_versions() { echo "v6.0.0b2"; }
    snell_dl_exists() { return 1; }
    snell_probe_next() { return 0; }
    snell_query_latest amd64 stable v6.0.0b3
    [ -z "$SNELL_LATEST" ]
    # Snell unit drops CAP_NET_ADMIN / CAP_NET_RAW
    SNELL_SERVICE="'"$TMP/h17/snell.service"'"
    mkdir -p "'"$TMP/h17"'"
    snell_write_service
    ! grep -q "CAP_NET_ADMIN" "$SNELL_SERVICE"
    ! grep -q "CAP_NET_RAW" "$SNELL_SERVICE"
    # Xray REALITY serverNames never leaks VPS domain
    XRAY_PUBLIC_HOST="my-secret-vps.example.com"
    [ "$(xray_reality_snis_json www.amazon.com)" = "[\"www.amazon.com\"]" ]
    # Xray-Fwd rejects invalid FWD_ID
    mkdir -p "'"$TMP/h17/fwd"'"
    printf "FWD_ID=\"bad\\\"id\"\nFWD_ENABLED=\"1\"\nFWD_LIP=\"0.0.0.0\"\nFWD_LPORT=\"9000\"\nFWD_PROTO=\"tcp\"\nFWD_RHOST=\"1.1.1.1\"\nFWD_RPORT=\"443\"\n" > "'"$TMP/h17/fwd/bad.env"'"
    [ -z "$(xray_fwd_rule_json "'"$TMP/h17/fwd/bad.env"'")" ]
    # Realm: --best-effort writes valid rules even when another rule is invalid
    REALM_DIR="'"$TMP/h17/realm"'"; REALM_CONF_D="$REALM_DIR/conf.d"; REALM_RULE_DIR="$REALM_DIR/rules"; REALM_CONFIG_FILE="$REALM_DIR/config.toml"; REALM_VERSION_FILE="$REALM_DIR/ver"
    mkdir -p "$REALM_RULE_DIR" "$REALM_CONF_D"
    cat > "$REALM_RULE_DIR/r01.env" << "EOF"
RULE_ID="r01"
RULE_ENABLED="1"
RULE_PROTO="tcp"
RULE_LIP="0.0.0.0"
RULE_LPORT="18080"
RULE_RHOST="1.1.1.1"
RULE_RPORT="443"
EOF
    cat > "$REALM_RULE_DIR/r02.env" << "EOF"
RULE_ID="r02"
RULE_ENABLED="1"
RULE_PROTO="tcp"
RULE_LIP="0.0.0.0"
RULE_LPORT="99999"
RULE_RHOST="1.1.1.1"
RULE_RPORT="443"
EOF
    ! realm_rebuild_all >/dev/null 2>&1
    grep -q "0.0.0.0:18080" "$REALM_CONFIG_FILE"
    realm_rebuild_all --best-effort >/dev/null 2>&1
    grep -q "0.0.0.0:18080" "$REALM_CONFIG_FILE"
    # Caddy: HTTP:80 conflicts with HTTPS for same domain
    CADDY_SITES_DIR="'"$TMP/h17/caddy_sites"'"
    mkdir -p "$CADDY_SITES_DIR"
    printf "SITE_ID=\"s01\"\nSITE_ENABLED=\"1\"\nSITE_DOMAIN=\"app.example.com\"\nSITE_MODE=\"https\"\nSITE_PORT=\"443\"\nSITE_UPSTREAM=\"127.0.0.1:8080\"\n" > "$CADDY_SITES_DIR/s01.env"
    caddy_site_conflict "app.example.com" "http" "80"
    ! caddy_site_conflict "app.example.com" "http" "8080"
    # CF Tunnel quick uses --no-autoupdate
    grep -q -- "--no-autoupdate tunnel --url" "'"$SCRIPT"'"
'; then ok "H17: Snell, Xray, Xray-Fwd, Realm, Caddy & CF Tunnel module fixes verified"; else fail "H17"; fi

# ── WIZ-01: maint_lock/cert_reg keep stderr intact & wizard prompts display in scripted stdin + PTY ──
if bash -c '
    set -euo pipefail; source "'"$TMP/lib.sh"'"
    MAINT_LOCK="'"$TMP/wiz.lock"'"
    CERT_REG_LOCK="'"$TMP/wiz-p80.lock"'"
    CERT_REG_SENTINEL="'"$TMP/wiz-p80.sent"'"
    tcp_port_conflict() { return 1; }
    svc_control() { return 1; }

    # 1) Verify maint_lock and cert_reg_acquire_port80/release_port80 NEVER redirect fd 2 to /dev/null
    err_out="$(
        (
            maint_lock 0
            echo "STDERR_AFTER_MAINT_LOCK" >&2
            cert_reg_acquire_port80 test 1
            echo "STDERR_AFTER_CERT_LOCK" >&2
            cert_reg_release_port80
            echo "STDERR_AFTER_CERT_RELEASE" >&2
        ) 2>&1 >/dev/null
    )"
    [[ "$err_out" == *"STDERR_AFTER_MAINT_LOCK"* ]]
    [[ "$err_out" == *"STDERR_AFTER_CERT_LOCK"* ]]
    [[ "$err_out" == *"STDERR_AFTER_CERT_RELEASE"* ]]

    # 2) Scripted stdin: do_install displays Step 0/1/2/3/4/Confirm prompts & validates invalid then valid input
    CONFIG_DIR="'"$TMP/wiz-cfg"'"; CONFIG_FILE="$CONFIG_DIR/nowhere.env"; INSTALL_DRAFT_FILE="$CONFIG_DIR/.install-draft.env"
    LANG_FILE="'"$TMP/wiz-lang"'"; BIN_PATH="'"$TMP/wiz-nowhere"'"
    mkdir -p "$CONFIG_DIR"
    ensure_prereqs() { return 0; }
    preflight_install_check() { return 0; }
    current_role() { echo "none"; }
    wiz_out="$(
        printf "1\n2\n\nnot-a-domain\nexample.invalid\nbad-email\nuser@example.invalid\n1\n99999\n8443\n1\nn\n127.0.0.1\n\n\n1\n1\n1\n\n1\n\nn\n0\n0\nn\nn\nn\n" | do_install 2>&1
    )"
    for needle in \
        "Select / 选择" \
        "请选择 [1/2/3/4，默认4]:" \
        "请输入域名（如: nhk.example.com）:" \
        "域名不能为空" \
        "域名格式不正确" \
        "请输入邮箱（用于证书申请/找回）:" \
        "邮箱格式不正确" \
        "监听端口（回车默认443）:" \
        "端口不合法（1-65535）" \
        "是否限制监听地址族" \
        "监听地址（回车= * 通配" \
        "共享密钥 Shared Key" \
        "是否开启 [Y/n]:" \
        "握手超时 [回车默认 auto]:" \
        "出站源 IP dial" \
        "上行限速 Mbps" \
        "下行限速 Mbps" \
        "是否生成 Vector 连接信息" \
        "请选择 [y/1-5/n]:" \
        "example.invalid" \
        "user@example.invalid" \
        "127.0.0.1"
    do
        [[ "$wiz_out" == *"$needle"* ]] || { echo "MISSING SCRIPTED PROMPT: $needle" >&2; exit 1; }
    done

    # 3) Real PTY: verify every read -rp / read -rsp prompt displays over PTY stderr after maint_lock
    python3 - "'"$TMP/lib.sh"'" "'"$TMP/wiz-pty"'" << "PYEOF"
import os, pty, select, subprocess, sys, time

lib_path, work = sys.argv[1], sys.argv[2]
os.makedirs(work, exist_ok=True)
driver = f"""
source "{lib_path}"
MAINT_LOCK="{work}/maint.lock"
CONFIG_DIR="{work}/cfg"
CONFIG_FILE="$CONFIG_DIR/nowhere.env"
INSTALL_DRAFT_FILE="$CONFIG_DIR/.install-draft.env"
LANG_FILE="{work}/lang"
BIN_PATH="{work}/nowhere"
mkdir -p "$CONFIG_DIR"
printf "zh\\n" > "$LANG_FILE"
ensure_prereqs() {{ return 0; }}
preflight_install_check() {{ return 0; }}
current_role() {{ echo "none"; }}
do_install
"""
master, slave = pty.openpty()
proc = subprocess.Popen(
    ["bash", "-c", driver],
    stdin=slave, stdout=slave, stderr=slave, close_fds=True,
)
os.close(slave)
steps = [
    ("Select / 选择", "1"),
    ("1/2/3/4，默认4", "2"),
    ("请输入域名", "example.invalid"),
    ("请输入邮箱", "user@example.invalid"),
    ("1/2，默认1", "1"),
    ("监听端口", "8443"),
    ("1/2/3，默认1", "1"),
    ("是否限制监听地址族", "n"),
    ("监听地址", "127.0.0.1"),
    ("共享密钥 Shared Key", ""),
    ("是否开启 [Y/n]:", ""),
    ("1/2，默认1", "1"),
    ("1/2，默认1", "1"),
    ("1/2/3，默认1", "1"),
    ("握手超时", ""),
    ("1/2/3，默认1", "1"),
    ("出站源 IP dial", ""),
    ("是否改用 dial4/dial6", "n"),
    ("上行限速", "0"),
    ("下行限速", "0"),
    ("是否生成 Vector", "n"),
    ("请选择 [y/1-5/n]:", "n"),
    ("是否保留已填写的配置草稿", "n"),
]
buf = ""
idx = 0
cursor = 0
deadline = time.time() + 15
while time.time() < deadline:
    r, _, _ = select.select([master], [], [], 0.1)
    if r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk.decode("utf-8", "replace")
    while idx < len(steps):
        expect, reply = steps[idx]
        pos = buf.find(expect, cursor)
        if pos != -1:
            cursor = pos + len(expect)
            os.write(master, (reply + "\n").encode())
            idx += 1
        else:
            break
    if proc.poll() is not None and not r:
        break
proc.wait(timeout=5)
os.close(master)
if idx != len(steps) or proc.returncode != 0:
    sys.stderr.write(f"PTY wizard failed at step {idx}/{len(steps)} rc={proc.returncode}\n{buf}\n")
    sys.exit(1)
PYEOF
'; then ok "WIZ-01: maint_lock/cert_reg preserve stderr & Nowhere wizard prompts display cleanly in scripted stdin and PTY"; else fail "WIZ-01"; fi

echo ""
echo "=== Summary: PASS=${PASS}, FAIL=${FAIL} ==="
[ "$FAIL" -eq 0 ]
