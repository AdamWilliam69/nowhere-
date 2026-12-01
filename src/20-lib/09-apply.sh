# ══════════════════════════════════════════════════════════════
#   v8.8 声明式 / 无头自动化部署引擎（adam apply）
#   非 source 安全解析 answer-file / 环境变量配置档、预检冲突、支持 --dry-run
# ══════════════════════════════════════════════════════════════

# _apply_parse_profile FILE：严禁 source；逐行白名单校验并设置 APPLY_* 变量
_apply_parse_profile() {
    local f="$1" line key rest val
    [ -f "$f" ] && [ ! -L "$f" ] || { warn "$(L '配置档不存在或为非法符号链接:') ${f}"; return 1; }
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%$'\r'}"
        case "$line" in
            ""|"#"*) continue ;;
            *=*) key="${line%%=*}"; rest="${line#*=}" ;;
            *) warn "$(L '配置档存在非法行:') ${line}"; return 1 ;;
        esac
        case "$key" in
            APPLY_LANG|APPLY_NOWHERE_ENABLE|APPLY_NOWHERE_ROLE|APPLY_NOWHERE_TLS_MODE|\
            APPLY_NOWHERE_CERT_METHOD|APPLY_NOWHERE_DOMAIN|APPLY_NOWHERE_EMAIL|APPLY_NOWHERE_DNS_API|\
            APPLY_NOWHERE_PUBLIC_HOST|APPLY_NOWHERE_PORT|APPLY_NOWHERE_NET|\
            APPLY_NOWHERE_KEY|APPLY_NOWHERE_CRT|APPLY_NOWHERE_KEY_PEM|\
            APPLY_NOWHERE_MORPH|APPLY_NOWHERE_MORPH_GRADE|APPLY_NOWHERE_MORPH_CIPHER|\
            APPLY_NOWHERE_OUT_TYPE|\
            APPLY_SNELL_ENABLE|APPLY_SNELL_PORT|APPLY_SNELL_PSK|\
            APPLY_SNELL_MODE|APPLY_SNELL_DNS_PREF|\
            APPLY_MAINT_WATCHDOG|APPLY_MAINT_SCRIPT_AUTO|APPLY_MAINT_DAILY_RESTART|\
            APPLY_FIREWALL_SYNC) ;;
            *) warn "$(L '配置档包含不支持的键名:') ${key}"; return 1 ;;
        esac
        case "$rest" in
            \"*\") val="${rest:1:${#rest}-2}" ;;
            *)     val="$rest" ;;
        esac
        # 严禁任何 shell 执行元字符、反引号、换行或控制字符
        case "$val" in
            *'$'*|*'`'*|*';'*|*'|'*|*'&'*|*'<'*|*'>'*|*'"'*|*'\'*)
                warn "$(L '配置档键值包含禁止的字符:') ${key}"
                return 1 ;;
        esac
        printf -v "$key" '%s' "$val"
    done < "$f"
    return 0
}

# _apply_validate_plan：在落盘前完整校验全部参数与端口冲突
_apply_validate_plan() {
    if [ -n "${APPLY_LANG:-}" ]; then
        case "$APPLY_LANG" in zh|en) ;; *) warn "$(L '非法 APPLY_LANG（仅支持 zh/en）:') ${APPLY_LANG}"; return 1 ;; esac
    fi
    if [ "${APPLY_NOWHERE_ENABLE:-0}" = "1" ]; then
        local role="${APPLY_NOWHERE_ROLE:-portal}" tls="${APPLY_NOWHERE_TLS_MODE:-1}"
        local port="${APPLY_NOWHERE_PORT:-443}" net="${APPLY_NOWHERE_NET:-mix}"
        local morph="${APPLY_NOWHERE_MORPH:-1}" mgrade="${APPLY_NOWHERE_MORPH_GRADE:-full}" mcipher="${APPLY_NOWHERE_MORPH_CIPHER:-chacha}"
        local dom="${APPLY_NOWHERE_DOMAIN:-}" pub="${APPLY_NOWHERE_PUBLIC_HOST:-}" key="${APPLY_NOWHERE_KEY:-}"
        [ "$role" = portal ] || { warn "Declarative Nowhere apply supports the portal role. Use adam install-egress for Egress."; return 1; }
        case "${APPLY_NOWHERE_OUT_TYPE:-direct}" in direct|egress) ;; *) warn "APPLY_NOWHERE_OUT_TYPE must be direct or egress."; return 1 ;; esac
        case "$tls" in 1|2) ;; *) warn "$(L '非法 APPLY_NOWHERE_TLS_MODE:') ${tls}"; return 1 ;; esac
        case "$net" in mix|tcp|udp) ;; *) warn "$(L '非法 APPLY_NOWHERE_NET:') ${net}"; return 1 ;; esac
        case "$morph" in 0|1) ;; *) warn "$(L '非法 APPLY_NOWHERE_MORPH（仅支持 0/1）:') ${morph}"; return 1 ;; esac
        case "$mgrade" in full|core) ;; *) warn "$(L '非法 APPLY_NOWHERE_MORPH_GRADE（仅支持 full/core）:') ${mgrade}"; return 1 ;; esac
        case "$mcipher" in chacha|aes) ;; *) warn "$(L '非法 APPLY_NOWHERE_MORPH_CIPHER（仅支持 chacha/aes）:') ${mcipher}"; return 1 ;; esac
        validate_port "$port" || { warn "$(L '非法 Nowhere 端口:') ${port}"; return 1; }
        if [ -n "$key" ] && ! is_valid_key "$key"; then
            warn "$(L 'APPLY_NOWHERE_KEY 必须为 32 位小写十六进制')"
            return 1
        fi
        if [ -n "$pub" ] && ! is_safe_host "$pub"; then
            warn "$(L '非法 APPLY_NOWHERE_PUBLIC_HOST:') ${pub}"
            return 1
        fi
        port=$((10#$port))
        if [ "$tls" = "2" ]; then
            [ -n "$dom" ] && is_valid_domain "$dom" || { warn "$(L 'tls=2 模式必须提供合法 APPLY_NOWHERE_DOMAIN')"; return 1; }
            case "${APPLY_NOWHERE_CERT_METHOD:-manual}" in
                manual)
                    [ -f "${APPLY_NOWHERE_CRT:-}" ] && [ -f "${APPLY_NOWHERE_KEY_PEM:-}" ] || { warn "$(L 'manual 证书模式必须提供存在的 APPLY_NOWHERE_CRT 与 APPLY_NOWHERE_KEY_PEM')"; return 1; }
                    verify_issued_cert "$dom" "$APPLY_NOWHERE_CRT" "$APPLY_NOWHERE_KEY_PEM" >/dev/null || {
                        warn "Manual TLS requires a matching, currently valid certificate for $dom."
                        return 1
                    }
                    ;;
                letsencrypt-http|cloudflare-dns|letsencrypt-dns)
                    [[ "${APPLY_NOWHERE_EMAIL:-}" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || { warn "$(L 'ACME 模式必须提供合法 APPLY_NOWHERE_EMAIL')"; return 1; }
                    if [ "${APPLY_NOWHERE_CERT_METHOD}" = letsencrypt-dns ] &&
                        [[ ! "${APPLY_NOWHERE_DNS_API:-}" =~ ^dns_[a-zA-Z0-9_]+$ ]]; then
                        warn "APPLY_NOWHERE_DNS_API is required for letsencrypt-dns (for example, dns_cf)."
                        return 1
                    fi
                    ;;
                *)
                    warn "$(L '非法 APPLY_NOWHERE_CERT_METHOD:') ${APPLY_NOWHERE_CERT_METHOD}"
                    return 1 ;;
            esac
        fi
        if [ "$net" = "mix" ] || [ "$net" = "tcp" ]; then
            if port_reg_check_conflict "$port" tcp "nowhere"; then return 1; fi
        fi
        if [ "$net" = "mix" ] || [ "$net" = "udp" ]; then
            if port_reg_check_conflict "$port" udp "nowhere"; then return 1; fi
        fi
    fi
    if [ "${APPLY_SNELL_ENABLE:-0}" = "1" ]; then
        local sp="${APPLY_SNELL_PORT:-}" sm="${APPLY_SNELL_MODE:-default}" spsk="${APPLY_SNELL_PSK:-}"
        validate_port "$sp" || { warn "$(L '非法 Snell 端口:') ${sp}"; return 1; }
        case "$sm" in default|unshaped|unsafe-raw) ;; *) warn "$(L '非法 APPLY_SNELL_MODE:') ${sm}"; return 1 ;; esac
        if [ -n "$spsk" ] && { [ "${#spsk}" -lt 16 ] || [ "${#spsk}" -gt 128 ]; }; then
            warn "$(L 'APPLY_SNELL_PSK 长度须在 16-128 之间')"
            return 1
        fi
        if [ "${APPLY_NOWHERE_ENABLE:-0}" = "1" ] && [ "${APPLY_NOWHERE_NET:-mix}" != udp ] && [ "$port" = "$((10#$sp))" ]; then
            warn "$(L '配置档内部端口冲突：Snell 与 Nowhere 不能共用同一端口') (${sp})"
            return 1
        fi
        if port_reg_check_conflict "$sp" tcp "snell"; then return 1; fi
    fi
    return 0
}

# do_apply [PROFILE.env | --env] [--dry-run]：声明式无头配置应用
do_apply() {
    local profile="" dry_run=0 use_env=0 arg
    for arg in "$@"; do
        case "$arg" in
            --dry-run) dry_run=1 ;;
            --env)     use_env=1 ;;
            -h|--help)
                echo "$(L '用法: adam [--lang zh|en] [--yes] [--non-interactive] apply <profile.env|--env> [--dry-run]')"
                return 0 ;;
            *)
                if [ -z "$profile" ]; then profile="$arg"; fi ;;
        esac
    done
    if [ "$use_env" = "0" ]; then
        [ -n "$profile" ] || { warn "$(L '请指定配置档文件或传入 --env')"; return 1; }
        _apply_parse_profile "$profile" || return 1
    fi
    if [ "$dry_run" = 0 ] && [ "${APPLY_NOWHERE_ENABLE:-0}" = 1 ]; then maint_lock_manual || return 1; fi
    _apply_validate_plan || return 1

    step "$(L '声明式配置应用') (adam apply)"
    divider
    info "$(L '运行环境:') distro=$(svc_distro_family) init=$(svc_init_backend) fw=$(port_reg_backend)"
    [ -n "${APPLY_LANG:-}" ] && info "  lang       = ${APPLY_LANG}"
    if [ "${APPLY_NOWHERE_ENABLE:-0}" = "1" ]; then
        info "  nowhere    = role=${APPLY_NOWHERE_ROLE:-portal} tls=${APPLY_NOWHERE_TLS_MODE:-1} port=${APPLY_NOWHERE_PORT:-443}/${APPLY_NOWHERE_NET:-mix} morph=${APPLY_NOWHERE_MORPH:-1} grade=${APPLY_NOWHERE_MORPH_GRADE:-$DEFAULT_MORPH_GRADE} cipher=${APPLY_NOWHERE_MORPH_CIPHER:-$DEFAULT_MORPH_CIPHER} domain=${APPLY_NOWHERE_DOMAIN:-none}"
    fi
    if [ "${APPLY_SNELL_ENABLE:-0}" = "1" ]; then
        info "  snell      = port=${APPLY_SNELL_PORT}/tcp mode=${APPLY_SNELL_MODE:-default}"
    fi
    [ -n "${APPLY_MAINT_WATCHDOG:-}" ] && info "  watchdog   = ${APPLY_MAINT_WATCHDOG}"
    [ "${APPLY_FIREWALL_SYNC:-0}" = "1" ] && info "  firewall   = sync ($(port_reg_backend))"

    if [ "${APPLY_NOWHERE_ENABLE:-0}" = 1 ]; then
        DOMAIN="${APPLY_NOWHERE_DOMAIN:-}"
        PUBLIC_HOST="${APPLY_NOWHERE_PUBLIC_HOST:-}"
        resolve_nowhere_public_host || return 1
    fi

    if [ "$dry_run" = "1" ]; then
        success "$(L '预演校验通过（--dry-run 未做任何修改）')"
        return 0
    fi

    # 1) 语言配置
    if [ -n "${APPLY_LANG:-}" ]; then
        set_lang "$APPLY_LANG" || return 1
    fi

    # 2) Nowhere 声明式配置落盘与证书同步
    if [ "${APPLY_NOWHERE_ENABLE:-0}" = "1" ]; then
        _systemd_available && [ -x "$BIN_PATH" ] || { warn "Nowhere apply requires systemd and an installed Nowhere binary."; return 1; }
        LISTEN_HOST=""
        PORT_MODE="same"
        PORT="${APPLY_NOWHERE_PORT:-443}"
        PORT=$((10#$PORT))
        TCP_PORT="$PORT"
        UDP_PORT="$PORT"
        NET="${APPLY_NOWHERE_NET:-mix}"
        local SHARED_KEY_VALUE=""
        if [ -e "$CONFIG_FILE" ] || [ -L "$CONFIG_FILE" ]; then
            if [ -z "${APPLY_NOWHERE_KEY:-}" ]; then
                SHARED_KEY_VALUE="$(nowhere_env_safe "$CONFIG_FILE" load && printf '%s' "$SHARED_KEY_VALUE")" || SHARED_KEY_VALUE=""
                is_valid_key "$SHARED_KEY_VALUE" || {
                    warn "Current Nowhere key could not be read. Supply APPLY_NOWHERE_KEY explicitly."
                    return 1
                }
            fi
        fi
        SHARED_KEY="${APPLY_NOWHERE_KEY:-$SHARED_KEY_VALUE}"
        if [ -z "$SHARED_KEY" ]; then SHARED_KEY="$(csprng_hex 16)" || return 1; fi
        is_valid_key "$SHARED_KEY" || return 1
        TLS_MODE="${APPLY_NOWHERE_TLS_MODE:-1}"
        CERT_METHOD="${APPLY_NOWHERE_CERT_METHOD:-manual}"
        CRT=""
        KEY_PEM=""
        CRT_RUNTIME=""
        KEY_PEM_RUNTIME=""
        MORPH="${APPLY_NOWHERE_MORPH:-1}"
        MORPH_GRADE="${APPLY_NOWHERE_MORPH_GRADE:-$DEFAULT_MORPH_GRADE}"
        MORPH_CIPHER="${APPLY_NOWHERE_MORPH_CIPHER:-$DEFAULT_MORPH_CIPHER}"
        MORPH_TCP_PRELUDE="fade"
        MORPH_UDP_PRELUDE="fade"
        HANDSHAKE_TIMEOUT="auto"
        OUT_TYPE="${APPLY_NOWHERE_OUT_TYPE:-direct}"
        SOCKS="none"
        DIAL_MODE="single"
        DIAL="auto"
        DIAL4="auto"
        DIAL6="auto"
        RATE="0"
        ETAR="0"
        TCP_FAMILY=""
        UDP_FAMILY=""
        GENERATE_VECTOR="0"
        VECTOR_CARRIER="tcp"
        VECTOR_SOCKS="$DEFAULT_VECTOR_SOCKS"
        GENERATE_EGRESS="0"
        EGRESS_CARRIER="udp"
        EGRESS_DIAL_MODE="single"
        EGRESS_DIAL="auto"
        EGRESS_DIAL4="auto"
        EGRESS_DIAL6="auto"

        nowhere_require_version "$(nowhere_binary_version "$BIN_PATH")" "$MORPH" "$MORPH_GRADE" "$MORPH_CIPHER" || return 1
        local candidate="" target_tag=""
        if [ "$TLS_MODE" = "2" ]; then
            case "$CERT_METHOD" in
                manual) CRT="$APPLY_NOWHERE_CRT"; KEY_PEM="$APPLY_NOWHERE_KEY_PEM" ;;
                *)
                    local EMAIL="$APPLY_NOWHERE_EMAIL" DNS_API="${APPLY_NOWHERE_DNS_API:-}"
                    local ADAM_NON_INTERACTIVE=1 ADAM_ASSUME_YES=0 NOWHERE_HEADLESS=1
                    nowhere_acme_source_paths
                    obtain_portal_cert || return 1
                    ;;
            esac
        fi
        NOWHERE_HEADLESS=1 nowhere_portal_transaction || return 1
        success "$(L 'Nowhere 声明式配置已应用')"
    fi

    # 3) Snell 声明式配置落盘
    if [ "${APPLY_SNELL_ENABLE:-0}" = "1" ]; then
        local spsk="${APPLY_SNELL_PSK:-$(csprng_alnum 32 A-Za-z0-9_-)}"
        local sdns="${APPLY_SNELL_DNS_PREF:-default}"
        install -d -m 750 "$SNELL_DIR" "$SNELL_PORTS_DIR" || return 1
        cat > "$SNELL_CONF" << SNEOF
[snell-server]
listen = 0.0.0.0:${APPLY_SNELL_PORT}
psk = ${spsk}
mode = ${APPLY_SNELL_MODE:-default}
dns-ip-preference = ${sdns}
SNEOF
        chmod 640 "$SNELL_CONF"
        svc_install_unit "snell" "Snell Server v${SNELL_MAJOR}" "${SNELL_BIN} -c ${SNELL_CONF}" "root" "root" "$SNELL_DIR" "strict" || return 1
        if [ "$(svc_init_backend)" != "none" ] && [ -x "$SNELL_BIN" ]; then
            svc_control enable snell || true
            svc_control restart snell || true
        fi
        success "$(L 'Snell 声明式配置已应用')"
    fi

    # 4) 自动维护配置
    if [ -n "${APPLY_MAINT_WATCHDOG:-}" ] || [ -n "${APPLY_MAINT_SCRIPT_AUTO:-}" ] || [ -n "${APPLY_MAINT_DAILY_RESTART:-}" ]; then
        maint_load
        [ -n "${APPLY_MAINT_WATCHDOG:-}" ] && MAINT_WATCHDOG="$APPLY_MAINT_WATCHDOG"
        [ -n "${APPLY_MAINT_SCRIPT_AUTO:-}" ] && MAINT_SCRIPT_AUTO="$APPLY_MAINT_SCRIPT_AUTO"
        [ -n "${APPLY_MAINT_DAILY_RESTART:-}" ] && MAINT_DAILY_RESTART="$APPLY_MAINT_DAILY_RESTART"
        maint_save
        maint_install_timers >/dev/null 2>&1 || true
    fi

    # 5) 统一端口与防火墙同步
    if [ "${APPLY_FIREWALL_SYNC:-0}" = "1" ]; then
        port_reg_sync || return 1
    fi

    success "$(L '声明式配置全部应用完成')"
    return 0
}
