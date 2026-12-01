# ══════════════════════════════════════════════════════════════
#   v8.8 统一端口注册表（Unified Port Registry）
#   TCP/UDP 端口保留单一真相源、冲突检测、UFW / firewalld 同步与内核保留端口联动
# ══════════════════════════════════════════════════════════════

PORT_REG_FW_BACKEND="${PORT_REG_FW_BACKEND:-}"

# port_reg_backend：自动识别当前防火墙后端（ufw / firewalld / nft / none）
port_reg_backend() {
    if [ -n "${PORT_REG_FW_BACKEND:-}" ]; then
        printf '%s' "$PORT_REG_FW_BACKEND"
        return 0
    fi
    if command -v ufw >/dev/null 2>&1; then
        printf 'ufw'
    elif command -v firewall-cmd >/dev/null 2>&1; then
        printf 'firewalld'
    elif command -v nft >/dev/null 2>&1; then
        printf 'nft'
    else
        printf 'none'
    fi
}

# port_reg_list_all：统一端口单一真相源，输出 "<service> <port>/<proto>"（已去重排序）
port_reg_list_all() {
    local p spec
    {
        # 1) SSH
        while IFS= read -r p || [ -n "$p" ]; do
            [[ "$p" =~ ^[0-9]+$ ]] && printf 'ssh %s/tcp\n' "$p"
        done < <(detect_ssh_ports | tr ' ' '\n')

        # 2) Nowhere
        if [ -x "$BIN_PATH" ] || [ -f "$SERVICE_FILE" ]; then
            while IFS= read -r spec; do
                [ -n "$spec" ] && printf 'nowhere %s\n' "$spec"
            done < <(nowhere_ports 2>/dev/null || true)
        fi

        # 3) Snell
        if [ -x "$SNELL_BIN" ] || [ -f "$SNELL_SERVICE" ]; then
            while IFS= read -r p; do
                [[ "$p" =~ ^[0-9]+$ ]] && printf 'snell %s/tcp\n' "$p"
            done < <(snell_all_ports 2>/dev/null || true)
        fi

        # 4) Xray (nodes + forwards + HTTP-01 80)
        if [ -x "$XRAY_BIN" ] || [ -f "$XRAY_SERVICE" ]; then
            while IFS= read -r spec; do
                [ -n "$spec" ] && printf 'xray %s\n' "$spec"
            done < <(xray_ports 2>/dev/null || true)
            if xray_needs_port80 2>/dev/null; then
                printf 'xray 80/tcp\n'
            fi
        fi

        # 5) Realm
        if realm_installed || [ -f "$REALM_SERVICE" ]; then
            while IFS= read -r spec; do
                [ -n "$spec" ] && printf 'realm %s\n' "$spec"
            done < <(realm_ports 2>/dev/null || true)
        fi

        # 6) Caddy
        if caddy_installed || [ -f "$CADDY_SERVICE" ]; then
            while IFS= read -r spec; do
                [ -n "$spec" ] && printf 'caddy %s\n' "$spec"
            done < <(caddy_ports 2>/dev/null || true)
        fi
    } | sort -u
}

# port_reg_check_conflict PORT PROTO [EXCLUDE_SERVICE]
# 返回 0 表示存在冲突（并输出冲突说明），返回 1 表示端口空闲无冲突
port_reg_check_conflict() {
    local port="$1" proto="${2:-tcp}" exclude="${3:-}" svc spec owner=""
    [[ "$port" =~ ^[0-9]+$ ]] && [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || return 0
    while IFS=' ' read -r svc spec; do
        [ -n "$svc" ] || continue
        [ "$svc" = "$exclude" ] && continue
        if [ "$spec" = "${port}/${proto}" ]; then
            owner="$svc"
            break
        fi
    done < <(port_reg_list_all)
    if [ -n "$owner" ]; then
        warn "$(L '端口冲突：')${port}/${proto} $(L '已被受管服务占用:') ${owner}"
        return 0
    fi
    if [ "$proto" = "tcp" ] && tcp_port_conflict "$port" "${exclude:-__none__}"; then
        warn "$(L '端口冲突：')${port}/tcp $(L '当前已被系统其他进程监听')"
        return 0
    fi
    if [ "$proto" = "udp" ] && udp_listening "$port" &&
        { [ -z "$exclude" ] || [ -n "$(check_port_occupied_by_other udp "$port" "$exclude")" ]; }; then
        warn "$(L '端口冲突：')${port}/udp $(L '当前已被系统其他进程监听')"
        return 0
    fi
    return 1
}

# port_reg_allow_ssh：在目标防火墙后端放行全部已检测的 SSH 端口（失败中止以防锁死 SSH）
port_reg_allow_ssh() {
    local backend p ok=0 total=0
    backend="$(port_reg_backend)"
    case "$backend" in
        ufw)
            fw_allow_ssh
            return $?
            ;;
        firewalld)
            while IFS= read -r p || [ -n "$p" ]; do
                [[ "$p" =~ ^[0-9]+$ ]] || continue
                total=$((total + 1))
                if firewall-cmd --permanent --add-port="${p}/tcp" >/dev/null 2>&1; then
                    ok=$((ok + 1))
                else
                    warn "$(L 'firewalld 放行 SSH 端口失败:') ${p}/tcp"
                fi
            done < <(detect_ssh_ports | tr ' ' '\n')
            if [ "$total" -eq 0 ] || [ "$ok" -eq 0 ]; then
                warn "$(L '未能成功放行任何 SSH 端口，已中止防火墙操作以避免锁死 SSH')"
                return 1
            fi
            firewall-cmd --reload >/dev/null 2>&1 || true
            return 0
            ;;
        *)
            return 0
            ;;
    esac
}

# port_reg_allow SPEC...：跨 UFW / firewalld 放行端口规格（先确保 SSH 放行）
port_reg_allow() {
    local backend spec rc=0
    backend="$(port_reg_backend)"
    case "$backend" in
        ufw)
            fw_allow_ssh || return 1
            for spec in "$@"; do
                [ -n "$spec" ] || continue
                ufw allow "$spec" >/dev/null 2>&1 || { warn "$(L '放行失败:') ${spec}"; rc=1; }
            done
            return "$rc"
            ;;
        firewalld)
            port_reg_allow_ssh || return 1
            for spec in "$@"; do
                [ -n "$spec" ] || continue
                firewall-cmd --permanent --add-port="$spec" >/dev/null 2>&1 || { warn "$(L 'firewalld 放行失败:') ${spec}"; rc=1; }
            done
            firewall-cmd --reload >/dev/null 2>&1 || true
            return "$rc"
            ;;
        none|nft)
            warn "$(L '未安装 ufw 或 firewalld，已跳过自动防火墙放行，请手动放行:') $*"
            return 0
            ;;
    esac
}

# port_reg_deny SPEC [EXCLUDE_SERVICE]：保护 SSH 与其他受管服务仍在使用中的端口，安全撤回放行
port_reg_deny() {
    local spec="$1" exclude="${2:-}" p proto backend svc s
    p="${spec%%/*}"
    proto="${spec#*/}"
    [ "$proto" = "$spec" ] && proto="tcp"
    if [ "$proto" = "tcp" ] && fw_spec_has_ssh_port "$spec"; then
        warn "$(L '拒绝删除 SSH 端口放行规则以防锁死:') ${spec}"
        return 1
    fi
    while IFS=' ' read -r svc s; do
        [ -n "$svc" ] || continue
        [ "$svc" = "$exclude" ] && continue
        if [ "$s" = "${p}/${proto}" ]; then
            info "$(L '端口仍被其他受管服务使用，保留防火墙规则:') ${spec} (${svc})"
            return 0
        fi
    done < <(port_reg_list_all)
    backend="$(port_reg_backend)"
    case "$backend" in
        ufw)
            fw_delete_spec "$spec"
            ;;
        firewalld)
            firewall-cmd --permanent --remove-port="${p}/${proto}" >/dev/null 2>&1 || true
            firewall-cmd --reload >/dev/null 2>&1 || true
            ;;
    esac
    return 0
}

# port_reg_reserve_kernel：将全部受管端口写入 ip_local_reserved_ports（只读容器优雅降级）
port_reg_reserve_kernel() {
    local csv="" cur="" new=""
    csv="$(port_reg_list_all | awk '$1 != "ssh" { split($2, a, "/"); if (a[1] ~ /^[0-9]+$/) print a[1] }' | sort -un | paste -sd, - || true)"
    if [ -z "$csv" ]; then
        rm -f "$RESERVED_PORTS_FILE" 2>/dev/null || true
        return 0
    fi
    install -d -m 755 "$(dirname "$RESERVED_PORTS_FILE")" || return 1
    printf '# Managed by Adam Unified Port Registry\nnet.ipv4.ip_local_reserved_ports = %s\n' "$csv" > "$RESERVED_PORTS_FILE" || return 1
    if reserved_ports_writable; then
        if cur="$(sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null)"; then
            # shellcheck disable=SC2086
            new="$(printf '%s\n' ${cur//,/ } ${csv//,/ } | awk 'NF && !s[$0]++' | paste -sd, - || true)"
            sysctl -w "net.ipv4.ip_local_reserved_ports=${new}" >/dev/null || return 1
        fi
    else
        info "$(L '内核 ip_local_reserved_ports 为只读（容器环境），已仅持久化 sysctl 配置')"
    fi
    return 0
}

# port_reg_sync：同步全部注册端口到活动防火墙后端并刷新内核保留端口
port_reg_sync() {
    local backend specs=() svc spec
    backend="$(port_reg_backend)"
    while IFS=' ' read -r svc spec; do
        [ -n "$spec" ] || continue
        [ "$svc" = "ssh" ] && continue
        specs+=("$spec")
    done < <(port_reg_list_all)
    if [ "$backend" = "ufw" ] || [ "$backend" = "firewalld" ]; then
        port_reg_allow_ssh || return 1
        if [ "${#specs[@]}" -gt 0 ]; then
            port_reg_allow "${specs[@]}" || return 1
        fi
    else
        warn "Firewall synchronization requires UFW or firewalld."
        return 1
    fi
    port_reg_reserve_kernel
}

port_reg_cli() {
    local sub="${1:-list}"
    case "$sub" in
        list)
            printf '%-12s %s\n' "SERVICE" "PORT/PROTO"
            port_reg_list_all | awk '{printf "%-12s %s\n", $1, $2}'
            ;;
        check)
            local spec="${2:-}" p proto
            [ -n "$spec" ] || { warn "$(L '用法: adam ports check <端口/协议>')"; return 1; }
            p="${spec%%/*}"; proto="${spec#*/}"
            [ "$proto" = "$spec" ] && proto="tcp"
            if port_reg_check_conflict "$p" "$proto"; then
                return 1
            fi
            success "$(L '端口可用，无冲突:') ${p}/${proto}"
            ;;
        sync)
            port_reg_sync
            success "$(L '已完成统一端口注册表与防火墙/保留端口同步')"
            ;;
        *)
            warn "$(L '用法: adam ports [list|check <端口/协议>|sync]')"
            return 1
            ;;
    esac
}
