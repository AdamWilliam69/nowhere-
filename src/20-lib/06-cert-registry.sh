# ══════════════════════════════════════════════════════════════
#   v8.8 统一证书注册中心（Unified Cert Registry）
#   单一 ACME 与 80 端口协调器、原子证书同步、$RENEWED_LINEAGE 作用域 deploy hook
# ══════════════════════════════════════════════════════════════

CERT_REG_LOCK="${CERT_REG_LOCK:-/run/adam-port80.lock}"
CERT_REG_SENTINEL="${CERT_REG_SENTINEL:-/run/nowhere-certbot-renewing}"
CERT_REG_HOOK_DIR="${CERT_REG_HOOK_DIR:-/etc/letsencrypt/renewal-hooks/deploy}"
_CERT_REG_PAUSED_SVCS=()
_CERT_REG_LOCK_DIR=""

# cert_reg_acquire_port80 OWNER [WAIT_SEC]：获取全局 TCP 80 ACME 租约，写续期哨兵并协调释放受管服务占用
cert_reg_acquire_port80() {
    local owner="${1:-adam}" wait_s="${2:-30}" lock_parent mlock waited=0 holder=""
    _CERT_REG_PAUSED_SVCS=()
    lock_parent="$(dirname "$CERT_REG_LOCK")"
    if [ ! -w "$lock_parent" ] && [ ! -w "$CERT_REG_LOCK" ]; then return 1; fi
    if [ -w "$lock_parent" ] || [ -w "$CERT_REG_LOCK" ]; then
        if command -v flock >/dev/null 2>&1; then
            { exec 8> "$CERT_REG_LOCK"; } 2>/dev/null || return 1
            if ! _flock_acquire "$wait_s" 8; then
                { exec 8>&-; } 2>/dev/null || true
                warn "$(L '80 端口 ACME 租约正被其他证书任务占用，请稍后重试')"
                return 1
            fi
        else
            mlock="${CERT_REG_LOCK}.d"
            while true; do
                if mkdir "$mlock" 2>/dev/null; then
                    printf '%s\n' "${BASHPID:-$$}" > "${mlock}/pid" 2>/dev/null || true
                    _CERT_REG_LOCK_DIR="$mlock"
                    break
                fi
                holder="$(tr -dc '0-9' < "${mlock}/pid" 2>/dev/null || true)"
                if [ -n "$holder" ] && ! kill -0 "$holder" 2>/dev/null; then
                    rm -rf "$mlock" 2>/dev/null || true
                    continue
                fi
                if [ "$waited" -ge "$wait_s" ]; then
                    warn "$(L '80 端口 ACME 租约正被其他证书任务占用，请稍后重试')"
                    return 1
                fi
                sleep 1
                waited=$((waited + 1))
            done
        fi
    fi

    # 写入续期哨兵文件（防保活看门狗在 ACME 期间误拉起被暂停的 80 端口服务）
    if [ -w "$(dirname "$CERT_REG_SENTINEL")" ] || [ -w "$CERT_REG_SENTINEL" ]; then
        printf '%s %s\n' "$owner" "$(date +%s 2>/dev/null || echo 0)" > "$CERT_REG_SENTINEL" 2>/dev/null || true
    fi

    # 若受管服务（nowhere / adam-caddy / adam-xray）正占用 TCP 80，按需暂停并登记以便释放时拉回
    local svc
    for svc in nowhere adam-caddy adam-xray; do
        if tcp_port_conflict 80 "__none__" && svc_control is-active "$svc"; then
            if [ "$svc" = "nowhere" ] && [ -f "$CONFIG_FILE" ] && grep -qE '^PORT_VALUE="80"|^TCP_PORT_VALUE="80"' "$CONFIG_FILE" 2>/dev/null; then
                svc_control stop "$svc" >/dev/null 2>&1 || true
                _CERT_REG_PAUSED_SVCS+=("$svc")
            elif [ "$svc" = "adam-caddy" ] && caddy_ports 2>/dev/null | grep -qx '80/tcp'; then
                svc_control stop "$svc" >/dev/null 2>&1 || true
                _CERT_REG_PAUSED_SVCS+=("$svc")
            elif [ "$svc" = "adam-xray" ] && xray_ports 2>/dev/null | grep -qx '80/tcp'; then
                svc_control stop "$svc" >/dev/null 2>&1 || true
                _CERT_REG_PAUSED_SVCS+=("$svc")
            fi
        fi
    done

    # 若暂停受管服务后仍有第三方进程占着 80 端口，立即归还并报错
    if tcp_port_conflict 80 "__none__"; then
        warn "$(L '80 端口仍被其他非受管进程占用，无法执行 HTTP-01 验证')"
        cert_reg_release_port80
        return 1
    fi
    return 0
}

# cert_reg_release_port80：归还 TCP 80 租约、清理哨兵并恢复被临时暂停的受管服务
cert_reg_release_port80() {
    local svc
    for svc in "${_CERT_REG_PAUSED_SVCS[@]}"; do
        [ -n "$svc" ] || continue
        svc_control start "$svc" >/dev/null 2>&1 || warn "$(L '恢复已暂停的服务失败:') ${svc}"
    done
    _CERT_REG_PAUSED_SVCS=()
    rm -f "$CERT_REG_SENTINEL" 2>/dev/null || true
    if [ -e /proc/self/fd/8 ]; then
        { exec 8>&-; } 2>/dev/null || true
    fi
    if [ -n "${_CERT_REG_LOCK_DIR:-}" ] && [ -d "$_CERT_REG_LOCK_DIR" ]; then
        rm -rf "$_CERT_REG_LOCK_DIR" 2>/dev/null || true
        _CERT_REG_LOCK_DIR=""
    fi
    return 0
}

# cert_reg_sync_copy SRC_CRT SRC_KEY DST_CRT DST_KEY [GROUP]：原子校验并复制证书/私钥（无 0600 降级、错配不破坏旧文件）
cert_reg_sync_copy() {
    local src_crt="$1" src_key="$2" dst_crt="$3" dst_key="$4" grp="${5:-root}"
    local dst_dir tc="" tk=""
    [ -f "$src_crt" ] && [ -f "$src_key" ] || { warn "$(L '源证书或私钥不存在，无法同步')"; return 1; }
    if ! cert_key_matches "$src_crt" "$src_key"; then
        warn "$(L '证书与私钥不匹配，已中止同步以保护运行中的证书')"
        return 1
    fi
    dst_dir="$(dirname "$dst_crt")"
    if [ "$grp" != "root" ] && ! getent group "$grp" >/dev/null 2>&1; then
        grp="root"
    fi
    install -d -m 750 "$dst_dir" || return 1
    chown "root:${grp}" "$dst_dir" 2>/dev/null || true
    if [ "$src_crt" = "$dst_crt" ] && [ "$src_key" = "$dst_key" ]; then
        chmod 640 "$dst_crt" "$dst_key" 2>/dev/null || true
        return 0
    fi
    if [ -f "$dst_crt" ] && [ -f "$dst_key" ] && cmp -s "$src_crt" "$dst_crt" && cmp -s "$src_key" "$dst_key"; then
        return 0
    fi
    local pair
    pair="$(mktemp -d "${dst_dir}/.pair.XXXXXX")" || return 1
    tc="$pair/fullchain.pem"; tk="$pair/privkey.pem"
    if ! cp -f -- "$src_crt" "$tc" || ! cp -f -- "$src_key" "$tk" ||
        ! cert_key_matches "$tc" "$tk" ||
        ! chown "root:${grp}" "$tc" "$tk" || ! chmod 640 "$tc" "$tk"; then
        rm -rf -- "$pair"
        return 1
    fi
    if [ -e "$dst_crt" ] || [ -L "$dst_crt" ]; then
        cp -a -- "$dst_crt" "$pair/previous" || { rm -rf -- "$pair"; return 1; }
    fi
    if ! mv -fT -- "$tc" "$dst_crt"; then
        rm -rf -- "$pair"
        return 1
    fi
    if ! mv -fT -- "$tk" "$dst_key"; then
        if [ -e "$pair/previous" ] || [ -L "$pair/previous" ]; then
            mv -fT -- "$pair/previous" "$dst_crt" || {
                warn "Failed to restore certificate. Recovery files: $pair" >&2
                return 1
            }
        else
            rm -f -- "$dst_crt" || return 1
        fi
        rm -rf -- "$pair"
        return 1
    fi
    rm -rf -- "$pair"
}

# Nowhere readers switch generations through one rename. The previous generation remains
# available for rollback and for any process that already opened a certificate.
nowhere_publish_cert_pair() (
    local crt="$1" key="$2" dest="$3" group="$4" generation="" link_dir="" previous=""
    local -i published=0
    install -d -m 750 "$dest" && chown "root:$group" "$dest" || return 1
    if command -v flock >/dev/null 2>&1; then
        exec 7> "$dest/.pair.lock" || return 1
        _flock_acquire 30 7 || return 1
    fi
    previous="$(readlink -- "$dest/active" || true)"
    if [ -n "$previous" ] &&
        cmp -s "$crt" "$dest/active/fullchain.pem" && cmp -s "$key" "$dest/active/privkey.pem"; then
        cert_key_matches "$crt" "$key"
        return $?
    fi
    trap 'if [ "$published" = 0 ] && [ -n "$generation" ]; then rm -rf -- "$generation"; fi
          if [ -n "$link_dir" ]; then rm -rf -- "$link_dir"; fi' EXIT
    generation="$(mktemp -d "$dest/.pair.XXXXXX")" || return 1
    cp -- "$crt" "$generation/fullchain.pem" && cp -- "$key" "$generation/privkey.pem" || return 1
    cert_key_matches "$generation/fullchain.pem" "$generation/privkey.pem" || return 1
    chown "root:$group" "$generation" "$generation/fullchain.pem" "$generation/privkey.pem" || return 1
    chmod 750 "$generation" && chmod 640 "$generation/fullchain.pem" "$generation/privkey.pem" || return 1
    link_dir="$(mktemp -d "$dest/.link.XXXXXX")" || return 1
    ln -s "${generation##*/}" "$link_dir/active" || return 1
    mv -fT -- "$link_dir/active" "$dest/active" || return 1
    published=1
    find "$dest" -mindepth 1 -maxdepth 1 -type d -name '.pair.*' -mtime +7 ! -name "${generation##*/}" ! -name "$previous" -exec rm -rf -- {} + || true
)

# cert_reg_install_hook SERVICE_ID DOMAIN SRC_CRT SRC_KEY DST_CRT DST_KEY UNIT [GROUP]
# 安装 $RENEWED_LINEAGE 作用域的原子 deploy hook（支持多域名互不干扰、失败不破坏目标）
cert_reg_install_hook() {
    local sid="$1" domain="$2" src_crt="$3" src_key="$4" dst_crt="$5" dst_key="$6" unit="$7" grp="${8:-root}"
    local hook_path tmp_h
    [[ "$sid" =~ ^[A-Za-z0-9._-]+$ ]] || return 1
    install -d -m 755 "$CERT_REG_HOOK_DIR" || return 1
    hook_path="${CERT_REG_HOOK_DIR}/adam-sync-${sid}.sh"
    tmp_h="$(umask 077; mktemp "${CERT_REG_HOOK_DIR}/.adam-sync-${sid}.XXXXXX")" || return 1
    (
        printf '%s\n' '#!/bin/bash' 'set -euo pipefail'
        printf 'TARGET_DOM=%q\nSRC_CRT=%q\nSRC_KEY=%q\nDST_CRT=%q\nDST_KEY=%q\nUNIT=%q\nGRP=%q\n' \
            "$domain" "$src_crt" "$src_key" "$dst_crt" "$dst_key" "$unit" "$grp"
        printf 'NOWHERE_STATE=%q\nNOWHERE_ROLE=%q\n' "$CONFIG_FILE" "$ROLE_FILE"
        declare -f cert_key_matches cert_reg_sync_copy nowhere_publish_cert_pair _flock_acquire
        cat << 'HOOKEOF'
L() { printf '%s' "$1"; }
warn() { printf '%s\n' "$*" >&2; }
if [ -n "${RENEWED_LINEAGE:-}" ] && [ "${RENEWED_LINEAGE%/}" != "/etc/letsencrypt/live/${TARGET_DOM}" ]; then
    exit 0
fi
if [ "$UNIT" = nowhere ] && [ "${DST_CRT%/*}" = "${DST_KEY%/*}" ] && [[ "$DST_CRT" == */active/fullchain.pem ]]; then
    [ -f "$NOWHERE_ROLE" ] && [ "$(cat "$NOWHERE_ROLE")" = portal ] || exit 0
    [ -f "$NOWHERE_STATE" ] && [ ! -L "$NOWHERE_STATE" ] || exit 0
    grep -Fxq 'TLS_MODE_VALUE="2"' "$NOWHERE_STATE" || exit 0
    grep -Fxq "DOMAIN_VALUE=\"$TARGET_DOM\"" "$NOWHERE_STATE" || exit 0
    grep -Fxq "CRT_VALUE=\"$SRC_CRT\"" "$NOWHERE_STATE" || exit 0
    if ! getent group "$GRP" >/dev/null 2>&1; then GRP=root; fi
    nowhere_publish_cert_pair "$SRC_CRT" "$SRC_KEY" "${DST_CRT%/active/fullchain.pem}" "$GRP"
else
    cert_reg_sync_copy "$SRC_CRT" "$SRC_KEY" "$DST_CRT" "$DST_KEY" "$GRP"
fi
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl restart "$UNIT" 2>/dev/null || warn "restart $UNIT failed (cert sync already done)"
elif command -v rc-service >/dev/null 2>&1; then
    rc-service "$UNIT" restart 2>/dev/null || warn "restart $UNIT failed (cert sync already done)"
fi
HOOKEOF
    ) > "$tmp_h" && chmod 700 "$tmp_h" && mv -fT -- "$tmp_h" "$hook_path" || { rm -f -- "$tmp_h"; return 1; }

}

# cert_reg_issue OWNER METHOD DOMAIN EMAIL [DST_CRT] [DST_KEY] [UNIT] [GROUP]
# 统一 ACME 签发协调器：支持 letsencrypt-http / cloudflare-dns / letsencrypt-dns（自动处理 80 端口租约、--cert-name、acme.sh exit 2 与 --ecc）
cert_reg_issue() {
    local owner="$1" method="$2" domain="$3" email="$4"
    local dst_crt="${5:-}" dst_key="${6:-}" unit="${7:-}" grp="${8:-root}"
    local src_crt="" src_key="" acme_rc=0 ecc_flag=""
    is_valid_domain "$domain" || { warn "$(L '域名格式不正确:') ${domain}"; return 1; }
    case "$method" in
        letsencrypt-http)
            cert_reg_acquire_port80 "$owner" || return 1
            local rc=0
            certbot certonly --standalone --non-interactive --agree-tos \
                --email "$email" --cert-name "$domain" -d "$domain" \
                --preferred-challenges http || rc=$?
            cert_reg_release_port80
            [ "$rc" -eq 0 ] || return "$rc"
            src_crt="/etc/letsencrypt/live/${domain}/fullchain.pem"
            src_key="/etc/letsencrypt/live/${domain}/privkey.pem"
            ;;
        cloudflare-dns)
            certbot certonly --dns-cloudflare --dns-cloudflare-credentials /etc/cloudflare/credentials.ini \
                --dns-cloudflare-propagation-seconds 30 --non-interactive --agree-tos \
                --email "$email" --cert-name "$domain" -d "$domain" || return 1
            src_crt="/etc/letsencrypt/live/${domain}/fullchain.pem"
            src_key="/etc/letsencrypt/live/${domain}/privkey.pem"
            ;;
        letsencrypt-dns)
            [ -x "${ACME_HOME}/acme.sh" ] || { warn "$(L '未找到 acme.sh，请先安装')"; return 1; }
            [ -d "${ACME_HOME}/${domain}_ecc" ] && ecc_flag="--ecc"
            "${ACME_HOME}/acme.sh" --home "${ACME_HOME}" --renew -d "$domain" ${ecc_flag:+$ecc_flag} || acme_rc=$?
            if [ "$acme_rc" -ne 0 ] && [ "$acme_rc" -ne 2 ]; then
                return "$acme_rc"
            fi
            [ -d "${ACME_HOME}/${domain}_ecc" ] && ecc_flag="--ecc"
            if [ -n "$dst_crt" ] && [ -n "$dst_key" ]; then
                install -d -m 750 "$(dirname "$dst_crt")"
                "${ACME_HOME}/acme.sh" --home "${ACME_HOME}" --install-cert -d "$domain" ${ecc_flag:+$ecc_flag} \
                    --fullchain-file "$dst_crt" --key-file "$dst_key" || return 1
                src_crt="$dst_crt"
                src_key="$dst_key"
            fi
            ;;
        *)
            warn "$(L '不支持的证书签发方式:') ${method}"
            return 1
            ;;
    esac
    if [ -n "$src_crt" ] && [ -n "$src_key" ] && [ -n "$dst_crt" ] && [ -n "$dst_key" ]; then
        cert_reg_sync_copy "$src_crt" "$src_key" "$dst_crt" "$dst_key" "$grp" || return 1
        if [ "$method" != "letsencrypt-dns" ] && [ -n "$unit" ]; then
            cert_reg_install_hook "$owner" "$domain" "$src_crt" "$src_key" "$dst_crt" "$dst_key" "$unit" "$grp" || return 1
        fi
    fi
    return 0
}

# cert_reg_list_all：列出所有受管组件的证书登记表（格式：service|domain|method|src|runtime|days|sync）
cert_reg_list_all() {
    local days sync_st tag cfile dom
    # 1) Nowhere Portal (tls=2)
    if [ "$(current_role)" = "portal" ] && [ -f "$CONFIG_FILE" ]; then
        (
            load_saved_config 2>/dev/null || exit 0
            [ "${TLS_MODE:-}" = "2" ] || exit 0
            local rt="${CRT_RUNTIME:-$CRT}"
            days="$(cert_expiry_days "$rt" 2>/dev/null || echo "missing")"
            sync_st="ok"
            if [ ! -f "$rt" ]; then
                sync_st="runtime-missing"
            elif [ -n "${CRT:-}" ] && [ "$CRT" != "$rt" ] && [ -f "$CRT" ] && ! cmp -s "$CRT" "$rt"; then
                sync_st="drift"
            fi
            printf 'nowhere|%s|%s|%s|%s|%s|%s\n' "${DOMAIN:-unknown}" "${CERT_METHOD:-manual}" "${CRT:-}" "$rt" "$days" "$sync_st"
        ) || true
    fi
    # 2) Xray TLS / CDN nodes
    if [ -d "$XRAY_NODE_DIR" ]; then
        while IFS= read -r tag; do
            [ -n "$tag" ] || continue
            (
                xray_node_load "$tag" 2>/dev/null || exit 0
                if [ "$N_TYPE" = "xhttp-tls" ] || { [ "$N_TYPE" = "xhttp-cdn" ] && [ "${N_ORIGIN:-tls}" != "plain" ]; }; then
                    local rt="${XRAY_CERT_DIR}/${tag}/fullchain.pem"
                    days="$(cert_expiry_days "$rt" 2>/dev/null || echo "missing")"
                    sync_st="ok"
                    if [ ! -f "$rt" ]; then
                        sync_st="runtime-missing"
                    elif [ -n "${N_CERT_SRC:-}" ] && [ -f "$N_CERT_SRC" ] && ! cmp -s "$N_CERT_SRC" "$rt"; then
                        sync_st="drift"
                    fi
                    printf 'xray:%s|%s|%s|%s|%s|%s|%s\n' "$tag" "${N_DOMAIN:-unknown}" "${N_CERT_SRC:+acme}" "${N_CERT_SRC:-self-signed}" "$rt" "$days" "$sync_st"
                fi
            ) || true
        done < <(xray_node_tags 2>/dev/null || true)
    fi
    # 3) Caddy certificates
    if [ -d "${CADDY_DATA_DIR}/certificates" ]; then
        while IFS= read -r cfile; do
            [ -f "$cfile" ] || continue
            dom="$(basename "$(dirname "$cfile")")"
            days="$(cert_expiry_days "$cfile" 2>/dev/null || echo "missing")"
            printf 'caddy|%s|auto-https|%s|%s|%s|ok\n' "$dom" "$cfile" "$cfile" "$days"
        done < <(find "${CADDY_DATA_DIR}/certificates" -type f -name '*.crt' 2>/dev/null | sort || true)
    fi
    return 0
}

# cert_reg_check_expiry [WARN_DAYS]：统一巡检全部登记证书的剩余有效期与副本一致性（有告警返回 1）
cert_reg_check_expiry() {
    local warn_days="${1:-14}" rc=0 svc dom method src rt days sync_st
    while IFS='|' read -r svc dom method src rt days sync_st; do
        [ -n "$svc" ] || continue
        if [ "$sync_st" = "runtime-missing" ]; then
            warn "[${svc}] ${dom}: $(L '运行副本证书缺失:') ${rt}"
            rc=1
        elif [ "$sync_st" = "drift" ]; then
            warn "[${svc}] ${dom}: $(L '运行副本与源证书不一致，请检查同步:') ${rt}"
            rc=1
        fi
        if [[ "$days" =~ ^-?[0-9]+$ ]] && [ "$days" -lt "$warn_days" ]; then
            warn "[${svc}] ${dom}: $(L '证书仅剩') ${days} $(L '天') (${rt})"
            rc=1
        elif ! [[ "$days" =~ ^-?[0-9]+$ ]]; then
            warn "[${svc}] ${dom}: $(L '无法读取证书有效期') (${rt})"
            rc=1
        fi
    done < <(cert_reg_list_all)
    return "$rc"
}

cert_reg_cli() {
    local sub="${1:-list}"
    case "$sub" in
        list)
            local rows
            rows="$(cert_reg_list_all)"
            if [ -z "$rows" ]; then
                info "$(L '当前没有已登记的受管 TLS 证书')"
                return 0
            fi
            printf '%-18s %-26s %-16s %-8s %s\n' "SERVICE" "DOMAIN" "METHOD" "DAYS" "SYNC"
            while IFS='|' read -r svc dom method _src _rt days sync_st; do
                printf '%-18s %-26s %-16s %-8s %s\n' "$svc" "$dom" "${method:-manual}" "$days" "$sync_st"
            done <<< "$rows"
            ;;
        check)
            if cert_reg_check_expiry "${2:-14}"; then
                success "$(L '全部受管 TLS 证书状态正常')"
            else
                return 1
            fi
            ;;
        sync-nowhere)
            maint_lock_manual && nowhere_sync_cert_copy
            ;;
        sync)
            maint_lock_manual || return 1
            nowhere_sync_cert_copy || return 1
            if [ -x "$XRAY_BIN" ]; then xray_sync_certs || true; fi
            success "$(L '已完成受管证书同步检查')"
            ;;
        *)
            warn "$(L '用法: adam certs [list|check|sync]')"
            return 1
            ;;
    esac
}
