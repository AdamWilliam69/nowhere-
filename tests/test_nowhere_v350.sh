#!/usr/bin/env bash
# Regression & feature tests for Nowhere v3.5.0 support:
#   - Morph grade (full/core) & cipher (chacha/aes) defaults, validation, sanitization
#   - Backward-compatible v3.3.0 config loading & default Morph parameters and usable trust URLs
#   - All URL builders: Portal, Anywhere/Share (TCP & UDP), Vector, Egress, Probe, fingerprint
#   - Egress parser/installer (paste & manual paths + min binary version guard)
#   - Upgrade notes for v3.4.0 and v3.5.0
#   - Declarative adam apply linkage & nowhere_env_safe draft validation
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="${REPO_ROOT}/nowhere-install.sh"
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  [PASS] $*"; }
fail() { FAIL=$((FAIL+1)); echo "  [FAIL] $*"; }

TMP="$(mktemp -d /tmp/adam-nw350-test.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

# Extract library functions from nowhere-install.sh (everything before main dispatch)
LIB="${TMP}/lib.sh"
awk '
    /^\[ "\$EUID" -ne 0 \]/ { next }
    /^case "\$ACTION" in/ { exit }
    { print }
' "$SCRIPT" > "$LIB"

run_sub() {
    bash -c '
        set -euo pipefail
        source "'"$LIB"'"
        CONFIG_DIR="'"$TMP"'/etc/nowhere"
        CONFIG_FILE="${CONFIG_DIR}/nowhere.env"
        INSTALL_DRAFT_FILE="${CONFIG_DIR}/.install-draft.env"
        EGRESS_CONFIG_FILE="${CONFIG_DIR}/egress.env"
        EGRESS_CONFIG_TXT="${CONFIG_DIR}/egress-config.txt"
        ROLE_FILE="${CONFIG_DIR}/role"
        TLS_PIN_FILE="${CONFIG_DIR}/tls-pin.txt"
        VERSION_FILE="${CONFIG_DIR}/version.txt"
        PREV_VERSION_FILE="${CONFIG_DIR}/version.previous.txt"
        SERVICE_FILE="'"$TMP"'/etc/systemd/system/nowhere.service"
        BIN_PATH="'"$TMP"'/usr/local/bin/nowhere"
        mkdir -p "$CONFIG_DIR" "$(dirname "$SERVICE_FILE")" "$(dirname "$BIN_PATH")"
        '"$1"'
    '
}

echo "=== Nowhere v3.5.0 Module Test Suite ==="

# 1. TARGET_NW_VERSION and defaults
if run_sub '
    [ "$TARGET_NW_VERSION" = "v3.5.0" ]
    [ "$DEFAULT_MORPH" = "1" ]
    [ "$DEFAULT_MORPH_GRADE" = "full" ]
    [ "$DEFAULT_MORPH_CIPHER" = "chacha" ]
    [ "$MORPH_GRADE" = "full" ]
    [ "$MORPH_CIPHER" = "chacha" ]
'; then
    ok "NW35-01: TARGET_NW_VERSION=v3.5.0 and defaults full/chacha"
else
    fail "NW35-01: defaults check failed"
fi

# 2. Backward compatibility: legacy v3.3.0 nowhere.env without MORPH_GRADE_VALUE/MORPH_CIPHER_VALUE
if run_sub '
    cat > "$CONFIG_FILE" << "EOF"
NOWHERE_PORTAL="portal://0123456789abcdef0123456789abcdef@*:443?tls=1&morph=1"
DOMAIN_VALUE="legacy.example.com"
PUBLIC_HOST_VALUE="203.0.113.10"
LISTEN_HOST_VALUE=""
PORT_MODE_VALUE="same"
PORT_VALUE="443"
TCP_PORT_VALUE="443"
UDP_PORT_VALUE="443"
SHARED_KEY_VALUE="0123456789abcdef0123456789abcdef"
NET_VALUE="mix"
TLS_MODE_VALUE="1"
CERT_METHOD_VALUE="selfsigned"
CRT_VALUE=""
KEY_PEM_VALUE=""
OUT_TYPE_VALUE="direct"
SOCKS_VALUE="none"
DIAL_MODE_VALUE="single"
DIAL_VALUE="auto"
DIAL4_VALUE="auto"
DIAL6_VALUE="auto"
RATE_VALUE="0"
ETAR_VALUE="0"
MORPH_VALUE="1"
MORPH_TCP_PRELUDE_VALUE="fade"
MORPH_UDP_PRELUDE_VALUE="fade"
HANDSHAKE_TIMEOUT_VALUE="auto"
GENERATE_VECTOR_VALUE="1"
VECTOR_CARRIER_VALUE="tcp"
VECTOR_SOCKS_VALUE="127.0.0.1:1080"
GENERATE_EGRESS_VALUE="1"
EGRESS_CARRIER_VALUE="udp"
EOF
    get_tls_fingerprint() { echo "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; }
    load_saved_config
    [ "$MORPH" = "1" ]
    [ "$MORPH_GRADE" = "full" ]
    [ "$MORPH_CIPHER" = "chacha" ]
    p_url="$(build_portal_url)"
    [ "$p_url" = "portal://0123456789abcdef0123456789abcdef@*:443?tls=1&morph=1" ]
    build_client_links
    [ "$TCP_LINK" = "nowhere://0123456789abcdef0123456789abcdef@203.0.113.10:443?morph=1&pin=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa#Nowhere-legacy.example.com" ]
    [ "$UDP_LINK" = "nowhere://0123456789abcdef0123456789abcdef@203.0.113.10:443?net=udp&morph=1&pin=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa#Nowhere-legacy.example.com" ]
    build_vector_info
    [ "$VECTOR_URL" = "vector://0123456789abcdef0123456789abcdef@203.0.113.10/tcp:443?in=127.0.0.1:1080&morph=1&pin=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ]
    build_egress_info
    [ "$EGRESS_URL" = "egress://0123456789abcdef0123456789abcdef@203.0.113.10/udp:443?morph=1&pin=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ]
    pr_url="$(build_probe_vector_url)"
    [ "$pr_url" = "vector://0123456789abcdef0123456789abcdef@203.0.113.10/tcp:443?morph=1&pin=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ]
'; then
    ok "NW35-02: legacy v3.3.0 config loads cleanly and produces default Morph parameters and usable trust URLs"
else
    fail "NW35-02: legacy v3.3.0 config compatibility failed"
fi

# 3. All 4 Morph combinations (full+chacha, core+chacha, full+aes, core+aes) + morph=0 across all URL builders
if run_sub '
    DOMAIN="nw35.example.com"; PUBLIC_HOST="203.0.113.20"; LISTEN_HOST=""
    PORT_MODE="same"; PORT="443"; TCP_PORT="443"; UDP_PORT="443"; NET="mix"
    SHARED_KEY="fedcba9876543210fedcba9876543210"; TLS_MODE="1"; OUT_TYPE="egress"
    SOCKS="none"; DIAL_MODE="single"; DIAL="auto"; RATE="0"; ETAR="0"
    GENERATE_VECTOR="1"; VECTOR_CARRIER="tcp"; VECTOR_SOCKS="127.0.0.1:1080"
    GENERATE_EGRESS="1"; EGRESS_CARRIER="udp"; EGRESS_DIAL_MODE="single"; EGRESS_DIAL="auto"
    get_tls_fingerprint() { echo "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"; }

    # core + chacha
    MORPH="1"; MORPH_GRADE="core"; MORPH_CIPHER="chacha"
    [[ "$(build_portal_url)" == *"&morph=1&grade=core&out=egress" ]]
    build_client_links
    [[ "$TCP_LINK" == *"?morph=1&grade=core&pin="* ]]
    [[ "$UDP_LINK" == *"?net=udp&morph=1&grade=core&pin="* ]]
    build_vector_info
    [[ "$VECTOR_URL" == *"&morph=1&grade=core&pin="* ]]
    build_egress_info
    [[ "$EGRESS_URL" == *"?morph=1&grade=core&pin="* ]]
    [[ "$(build_probe_vector_url)" == *"?morph=1&grade=core&pin="* ]]

    # full + aes
    MORPH="1"; MORPH_GRADE="full"; MORPH_CIPHER="aes"
    [[ "$(build_portal_url)" == *"&morph=1&cipher=aes&out=egress" ]]
    build_client_links
    [[ "$TCP_LINK" == *"?morph=1&cipher=aes&pin="* ]]
    [[ "$UDP_LINK" == *"?net=udp&morph=1&cipher=aes&pin="* ]]
    build_vector_info
    [[ "$VECTOR_URL" == *"&morph=1&cipher=aes&pin="* ]]
    build_egress_info
    [[ "$EGRESS_URL" == *"?morph=1&cipher=aes&pin="* ]]
    [[ "$(build_probe_vector_url)" == *"?morph=1&cipher=aes&pin="* ]]

    # core + aes
    MORPH="1"; MORPH_GRADE="core"; MORPH_CIPHER="aes"
    [[ "$(build_portal_url)" == *"&morph=1&grade=core&cipher=aes&out=egress" ]]
    build_client_links
    [[ "$TCP_LINK" == *"?morph=1&grade=core&cipher=aes&pin="* ]]
    [[ "$UDP_LINK" == *"?net=udp&morph=1&grade=core&cipher=aes&pin="* ]]
    build_vector_info
    [[ "$VECTOR_URL" == *"&morph=1&grade=core&cipher=aes&pin="* ]]
    build_egress_info
    [[ "$EGRESS_URL" == *"?morph=1&grade=core&cipher=aes&pin="* ]]
    [[ "$(build_probe_vector_url)" == *"?morph=1&grade=core&cipher=aes&pin="* ]]

    # morph=0 with core+aes still stored: omits grade/cipher from URLs while keeping stored values valid
    MORPH="0"; MORPH_GRADE="core"; MORPH_CIPHER="aes"
    sanitize_nowhere_params
    [ "$MORPH_GRADE" = "core" ] && [ "$MORPH_CIPHER" = "aes" ]
    [[ "$(build_portal_url)" == *"&morph=0&out=egress" ]]
    build_client_links
    [[ "$TCP_LINK" == *"?morph=0&pin="* ]]
    [[ "$UDP_LINK" == *"?net=udp&morph=0&pin="* ]]
    build_vector_info
    [[ "$VECTOR_URL" == *"&morph=0&pin="* ]]
    build_egress_info
    [[ "$EGRESS_URL" == *"?morph=0&pin="* ]]
    [[ "$(build_probe_vector_url)" == *"?morph=0&pin="* ]]
'; then
    ok "NW35-03: all Morph grade/cipher combinations & morph=0 work across Portal/Share/Vector/Egress/Probe"
else
    fail "NW35-03: Morph grade/cipher URL builder matrix failed"
fi

# 4. get_tls_fingerprint passes grade/cipher and NOW_MORPH_TCP_PRELUDE to nowhere fingerprint
if run_sub '
    TLS_MODE="1"; NET="mix"; PORT_MODE="same"; PORT="443"; TCP_PORT="443"
    SHARED_KEY="0123456789abcdef0123456789abcdef"; LISTEN_HOST=""
    MORPH="1"; MORPH_GRADE="core"; MORPH_CIPHER="aes"; MORPH_TCP_PRELUDE="full8"
    get_fingerprint_from_journal() { return 1; }
    cat > "$BIN_PATH" << "EOF"
#!/usr/bin/env bash
printf "%s|%s\n" "${NOW_MORPH_TCP_PRELUDE:-UNSET}" "$*" > "'"$TMP"'/fp_call.log"
echo "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
EOF
    chmod 755 "$BIN_PATH"
    _CACHED_TLS_FP=""
    fp="$(get_tls_fingerprint)"
    [ "$fp" = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" ]
    call="$(cat "'"$TMP"'/fp_call.log")"
    [ "$call" = "full8|fingerprint nowhere://0123456789abcdef0123456789abcdef@127.0.0.1:443?morph=1&grade=core&cipher=aes" ]
'; then
    ok "NW35-04: get_tls_fingerprint forwards grade/cipher and NOW_MORPH_TCP_PRELUDE to nowhere fingerprint"
else
    fail "NW35-04: get_tls_fingerprint argument forwarding failed"
fi

# 5. Persistence round-trip: write_portal_env -> nowhere_env_safe -> load_saved_config + draft round-trip
if run_sub '
    DOMAIN="rt.example.com"; PUBLIC_HOST="203.0.113.30"; LISTEN_HOST=""
    PORT_MODE="same"; PORT="8443"; TCP_PORT="8443"; UDP_PORT="8443"; NET="mix"
    SHARED_KEY="11223344556677889900aabbccddeeff"; TLS_MODE="1"; CERT_METHOD="selfsigned"
    OUT_TYPE="direct"; SOCKS="none"; DIAL_MODE="single"; DIAL="auto"; RATE="0"; ETAR="0"
    MORPH="1"; MORPH_GRADE="core"; MORPH_CIPHER="aes"
    MORPH_TCP_PRELUDE="low7"; MORPH_UDP_PRELUDE="low7"; HANDSHAKE_TIMEOUT="auto"
    NOWHERE_PORTAL="$(build_portal_url)"
    write_portal_env
    nowhere_env_safe "$CONFIG_FILE"
    save_install_draft
    nowhere_env_safe "$INSTALL_DRAFT_FILE"

    # Reset in-memory and reload from nowhere.env
    MORPH="0"; MORPH_GRADE="full"; MORPH_CIPHER="chacha"
    load_saved_config
    [ "$MORPH" = "1" ] && [ "$MORPH_GRADE" = "core" ] && [ "$MORPH_CIPHER" = "aes" ]

    # Reset and reload from draft
    MORPH="0"; MORPH_GRADE="full"; MORPH_CIPHER="chacha"
    load_install_draft
    [ "$MORPH" = "1" ] && [ "$MORPH_GRADE" = "core" ] && [ "$MORPH_CIPHER" = "aes" ]

    # Sanitization rejects invalid values even when morph=0
    MORPH="0"; MORPH_GRADE="invalid"; MORPH_CIPHER="rc4"
    sanitize_nowhere_params >/dev/null 2>&1
    [ "$MORPH_GRADE" = "full" ] && [ "$MORPH_CIPHER" = "chacha" ]
'; then
    ok "NW35-05: nowhere.env & install draft round-trip + nowhere_env_safe + independent sanitization"
else
    fail "NW35-05: persistence / sanitization round-trip failed"
fi

# 6. parse_egress_url parsing grade/cipher + defaults + invalid sanitization
if run_sub '
    parse_egress_url "egress://0123456789abcdef0123456789abcdef@203.0.113.10/tcp:443?morph=1&grade=core&cipher=aes&sni=edge.example.com"
    [ "$PE_MORPH" = "1" ] && [ "$PE_MORPH_GRADE" = "core" ] && [ "$PE_MORPH_CIPHER" = "aes" ] && [ "$PE_CARRIER" = "tcp" ]

    # Defaults when omitted
    parse_egress_url "egress://0123456789abcdef0123456789abcdef@203.0.113.10/udp:443?morph=1"
    [ "$PE_MORPH" = "1" ] && [ "$PE_MORPH_GRADE" = "full" ] && [ "$PE_MORPH_CIPHER" = "chacha" ]

    # Invalid values extracted then rejected by validators
    parse_egress_url "egress://0123456789abcdef0123456789abcdef@203.0.113.10/udp:443?morph=1&grade=bogus&cipher=bogus"
    ! validate_morph_grade "$PE_MORPH_GRADE"
    ! validate_morph_cipher "$PE_MORPH_CIPHER"
'; then
    ok "NW35-06: parse_egress_url parses grade/cipher and defaults cleanly"
else
    fail "NW35-06: parse_egress_url test failed"
fi

# 7. print_upgrade_notes for v3.3.0 -> v3.5.0, v3.4.0 -> v3.5.0, v3.5.0 -> v3.5.0 (zh & en)
if run_sub '
    # v3.3.0 -> v3.5.0 emits BOTH v3.4.0 and v3.5.0 notes (zh)
    ADAM_LANG="zh"
    out_zh="$(print_upgrade_notes v3.3.0 v3.5.0 2>&1)"
    [[ "$out_zh" == *"cipher=aes"* ]]
    [[ "$out_zh" == *"4 MiB"* ]]
    [[ "$out_zh" == *"16/16/32 MiB"* ]]
    [[ "$out_zh" == *"8/16/32 MiB"* ]]
    [[ "$out_zh" == *"SIGILL"* ]]
    [[ "$out_zh" == *"grade=core"* ]]
    [[ "$out_zh" != *"v3.3.0 新增"* ]]

    # v3.3.0 -> v3.5.0 in English
    ADAM_LANG="en"; _I18N_INIT=0; init_i18n_en
    out_en="$(print_upgrade_notes v3.3.0 v3.5.0 2>&1)"
    [[ "$out_en" == *"cipher=aes"* ]]
    [[ "$out_en" == *"4 MiB"* ]]
    [[ "$out_en" == *"SIGILL"* ]]
    [[ "$out_en" == *"grade=core"* ]]
    [[ "$out_en" == *"no negotiation, no fallback"* ]]

    # v3.4.0 -> v3.5.0 emits ONLY v3.5.0 notes (not v3.4.0)
    out_34_35="$(print_upgrade_notes v3.4.0 v3.5.0 2>&1)"
    [[ "$out_34_35" == *"grade=core"* ]]
    [[ "$out_34_35" != *"SIGILL"* ]]
    [[ "$out_34_35" != *"4 MiB"* ]]

    # v3.5.0 -> v3.5.0 emits nothing
    out_same="$(print_upgrade_notes v3.5.0 v3.5.0 2>&1)"
    [ -z "$out_same" ]
'; then
    ok "NW35-07: print_upgrade_notes covers v3.4.0 (cipher=aes, QUIC windows, SIGILL) & v3.5.0 (grade=core) in zh & en"
else
    fail "NW35-07: print_upgrade_notes test failed"
fi

# 8. Declarative adam apply supports APPLY_NOWHERE_MORPH_GRADE & APPLY_NOWHERE_MORPH_CIPHER and rejects invalid values
if run_sub '
    PORT_REG_TEST_MODE=1
    MAINT_LOCK="$CONFIG_DIR/.test-lock"
    port_reg_check_conflict() { return 1; }
    cp /bin/true "$BIN_PATH"
    _systemd_available() { return 0; }
    nowhere_binary_version() { echo v3.5.0; }
    nowhere_configure_renewal() { return 0; }
    systemctl() { return 0; }
    setup_nowhere_user() { NOWHERE_USER=root; }
    tcp_listening() { return 0; }
    udp_listening() { return 0; }
    sleep() { :; }

    bad_prof="'"$TMP"'/bad_apply.env"
    cat > "$bad_prof" << "EOF"
APPLY_NOWHERE_ENABLE="1"
APPLY_NOWHERE_MORPH_GRADE="invalid"
EOF
    if do_apply "$bad_prof" --dry-run >/dev/null 2>&1; then exit 1; fi

    bad_prof2="'"$TMP"'/bad_apply2.env"
    cat > "$bad_prof2" << "EOF"
APPLY_NOWHERE_ENABLE="1"
APPLY_NOWHERE_MORPH_CIPHER="des"
EOF
    if do_apply "$bad_prof2" --dry-run >/dev/null 2>&1; then exit 1; fi

    good_prof="'"$TMP"'/good_apply.env"
    cat > "$good_prof" << "EOF"
APPLY_NOWHERE_ENABLE="1"
APPLY_NOWHERE_ROLE="portal"
APPLY_NOWHERE_TLS_MODE="1"
APPLY_NOWHERE_PUBLIC_HOST="203.0.113.40"
APPLY_NOWHERE_PORT="8443"
APPLY_NOWHERE_NET="mix"
APPLY_NOWHERE_KEY="0123456789abcdef0123456789abcdef"
APPLY_NOWHERE_MORPH="1"
APPLY_NOWHERE_MORPH_GRADE="core"
APPLY_NOWHERE_MORPH_CIPHER="aes"
EOF
    do_apply "$good_prof" >/dev/null 2>&1 || exit 1
    grep -q "^NOWHERE_PORTAL=\"portal://0123456789abcdef0123456789abcdef@\*:8443?tls=1&morph=1&grade=core&cipher=aes\"" "$CONFIG_FILE"
    grep -q "^MORPH_GRADE_VALUE=\"core\"" "$CONFIG_FILE"
    grep -q "^MORPH_CIPHER_VALUE=\"aes\"" "$CONFIG_FILE"
'; then
    ok "NW35-08: adam apply supports APPLY_NOWHERE_MORPH_GRADE/CIPHER and rejects invalid values"
else
    fail "NW35-08: adam apply Morph grade/cipher test failed"
fi

echo ""
echo "=== Summary: ${PASS} passed, ${FAIL} failed ==="
[ "$FAIL" -eq 0 ]
