# ══════════════════════════════════════════════════════════════
#   v8.8 统一服务生命周期管理器与多发行版能力检测（Unified Service Lifecycle）
#   systemd / OpenRC / 非 init 容器统一抽象、最小沙箱模板、原子升级与回滚、EPEL 引导
# ══════════════════════════════════════════════════════════════

SVC_SYSTEMD_DIR="${SVC_SYSTEMD_DIR:-/etc/systemd/system}"
SVC_OPENRC_DIR="${SVC_OPENRC_DIR:-/etc/init.d}"
SVC_OS_RELEASE_FILE="${SVC_OS_RELEASE_FILE:-/etc/os-release}"
SVC_INIT_OVERRIDE="${SVC_INIT_OVERRIDE:-}"

# svc_distro_family：检测发行版家族（debian / rhel / alpine / unknown）
svc_distro_family() {
    local id="" id_like=""
    if [ -r "$SVC_OS_RELEASE_FILE" ]; then
        id="$(awk -F= '/^ID=/{v=$2; gsub(/"|\x27/,"",v); print tolower(v); exit}' "$SVC_OS_RELEASE_FILE" 2>/dev/null || true)"
        id_like="$(awk -F= '/^ID_LIKE=/{v=$2; gsub(/"|\x27/,"",v); print tolower(v); exit}' "$SVC_OS_RELEASE_FILE" 2>/dev/null || true)"
    fi
    case "$id" in
        debian|ubuntu|kali|raspbian|linuxmint) printf 'debian'; return 0 ;;
        rhel|centos|rocky|almalinux|fedora|ol|amzn) printf 'rhel'; return 0 ;;
        alpine) printf 'alpine'; return 0 ;;
    esac
    case " ${id_like} " in
        *" debian "*|*" ubuntu "*) printf 'debian'; return 0 ;;
        *" rhel "*|*" fedora "*|*" centos "*) printf 'rhel'; return 0 ;;
        *" alpine "*) printf 'alpine'; return 0 ;;
    esac
    if [ -f /etc/alpine-release ]; then printf 'alpine'; return 0; fi
    printf 'unknown'
}

# svc_init_backend：检测当前 init 后端（systemd / openrc / none）
svc_init_backend() {
    if [ -n "${SVC_INIT_OVERRIDE:-}" ]; then
        printf '%s' "$SVC_INIT_OVERRIDE"
        return 0
    fi
    if _systemd_available; then
        printf 'systemd'
    elif command -v rc-service >/dev/null 2>&1 && { [ -d /run/openrc ] || [ -x /sbin/openrc-run ]; }; then
        printf 'openrc'
    else
        printf 'none'
    fi
}

# svc_virt_type：安全检测虚拟化 / 容器环境（绝不因缺少 systemd-detect-virt 触发 set -e）
svc_virt_type() {
    local v=""
    if command -v systemd-detect-virt >/dev/null 2>&1; then
        v="$(systemd-detect-virt 2>/dev/null || true)"
    fi
    if [ -z "$v" ] || [ "$v" = "none" ]; then
        if [ -f /.dockerenv ]; then
            v="docker"
        elif [ -f /run/.containerenv ]; then
            v="podman"
        elif grep -qaE 'docker|lxc|kubepods|containerd' /proc/1/cgroup 2>/dev/null; then
            v="container"
        else
            v="none"
        fi
    fi
    printf '%s' "$v"
}

# svc_detect_capabilities：输出当前系统完整能力矩阵（key=value 格式，便于人工检查与脚本判断）
svc_detect_capabilities() {
    local fam init pkg fw virt cron_cap="none" xanmod_cap="no" rsv_cap="no" epel_cap="n/a"
    fam="$(svc_distro_family)"
    init="$(svc_init_backend)"
    pkg="$(_pkg_mgr)"
    fw="$(port_reg_backend 2>/dev/null || echo none)"
    virt="$(svc_virt_type)"
    if [ "$init" = "systemd" ]; then
        cron_cap="systemd-timer"
    elif [ -d /etc/cron.d ] || command -v crond >/dev/null 2>&1 || command -v crontab >/dev/null 2>&1; then
        cron_cap="cron"
    fi
    if [ "$fam" = "debian" ] && [ "$(uname -m)" = "x86_64" ]; then
        case "$virt" in
            docker|podman|lxc|lxc-libvirt|openvz|systemd-nspawn|wsl|container) xanmod_cap="no" ;;
            *) xanmod_cap="yes" ;;
        esac
    fi
    if [ -w /proc/sys/net/ipv4/ip_local_reserved_ports ]; then rsv_cap="yes"; fi
    if [ "$fam" = "rhel" ]; then
        if rpm -q epel-release >/dev/null 2>&1; then epel_cap="installed"; else epel_cap="available"; fi
    fi
    printf 'distro=%s\n' "$fam"
    printf 'pkg_mgr=%s\n' "${pkg:-none}"
    printf 'init=%s\n' "$init"
    printf 'firewall=%s\n' "$fw"
    printf 'scheduler=%s\n' "$cron_cap"
    printf 'virt=%s\n' "$virt"
    printf 'xanmod=%s\n' "$xanmod_cap"
    printf 'epel=%s\n' "$epel_cap"
    printf 'ip_local_reserved_ports=%s\n' "$rsv_cap"
}

# svc_require_capability CAP：显式能力门控，不支持时输出清晰原因并返回 1（防止 set -e 中途崩溃）
svc_require_capability() {
    local cap="$1" fam init virt
    fam="$(svc_distro_family)"
    init="$(svc_init_backend)"
    virt="$(svc_virt_type)"
    case "$cap" in
        xanmod)
            if [ "$(uname -m)" != "x86_64" ]; then
                warn "$(L '当前架构不支持 XanMod 内核（仅限 x86_64）:') $(uname -m)"
                return 1
            fi
            case "$virt" in
                docker|podman|lxc|lxc-libvirt|openvz|systemd-nspawn|wsl|container)
                    warn "$(L '容器虚拟化环境不支持更换内核:') ${virt}"
                    return 1 ;;
            esac
            if [ "$fam" != "debian" ]; then
                warn "$(L 'XanMod 内核仅支持 Debian / Ubuntu 发行版（当前:') ${fam})"
                return 1
            fi
            return 0
            ;;
        init)
            if [ "$init" = "none" ]; then
                warn "$(L '当前为无 init 容器环境（无 systemd/OpenRC），仅生成配置文件，不启动守护进程')"
                return 1
            fi
            return 0
            ;;
        kernel_tuning)
            if [ ! -w /proc/sys/net/ipv4/ip_local_reserved_ports ]; then
                warn "$(L '内核参数 /proc/sys 为只读（容器或受限环境），跳过 sysctl 调优')"
                return 1
            fi
            return 0
            ;;
        firewall)
            if [ "$(port_reg_backend 2>/dev/null || echo none)" = "none" ]; then
                warn "$(L '未检测到受支持的防火墙后端（ufw / firewalld / nft）')"
                return 1
            fi
            return 0
            ;;
        *)
            return 0
            ;;
    esac
}

# svc_ensure_epel：RHEL/Rocky/Alma/CentOS 下按需启用 EPEL 仓库（供 fail2ban / certbot / qrencode 等包使用）
svc_ensure_epel() {
    local fam mgr
    fam="$(svc_distro_family)"
    [ "$fam" = "rhel" ] || return 0
    mgr="$(_pkg_mgr)"
    case "$mgr" in dnf|yum) ;; *) return 0 ;; esac
    if rpm -q epel-release >/dev/null 2>&1; then
        return 0
    fi
    info "$(L '检测到 RHEL 系列发行版，正在安装 epel-release 软件源...')"
    if [ "$mgr" = "dnf" ]; then
        dnf install -y -q epel-release >/dev/null 2>&1 || { warn "$(L '安装 epel-release 失败，部分扩展包可能不可用')"; return 1; }
    else
        yum install -y -q epel-release >/dev/null 2>&1 || { warn "$(L '安装 epel-release 失败，部分扩展包可能不可用')"; return 1; }
    fi
    return 0
}

# svc_sandbox_profile [strict|net_bind]：输出统一最小权限 systemd 沙箱配置块
svc_sandbox_profile() {
    local level="${1:-strict}"
    cat << 'SBOXEOF'
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
SBOXEOF
    if [ "$level" = "net_bind" ]; then
        printf 'AmbientCapabilities=CAP_NET_BIND_SERVICE\n'
        printf 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE\n'
    else
        printf 'CapabilityBoundingSet=\n'
    fi
}

# svc_install_unit NAME DESC EXEC_START USER GROUP RW_PATHS [SANDBOX_LEVEL] [ENV_FILE]
# 按检测到的 init 后端生成 systemd unit / OpenRC /etc/init.d/<name> 脚本 / 容器运行清单
svc_install_unit() {
    local name="$1" desc="$2" exec_start="$3" user="${4:-root}" group="${5:-root}"
    local rw_paths="${6:-}" sandbox="${7:-strict}" env_file="${8:-}"
    local backend target tmp_u bin_cmd bin_args
    [[ "$name" =~ ^[A-Za-z0-9@._-]+$ ]] || return 1
    backend="$(svc_init_backend)"
    case "$backend" in
        systemd)
            install -d -m 755 "$SVC_SYSTEMD_DIR" || return 1
            target="${SVC_SYSTEMD_DIR}/${name}.service"
            tmp_u="$(mktemp "${SVC_SYSTEMD_DIR}/.${name}.service.XXXXXX")" || return 1
            {
                printf '[Unit]\n'
                printf 'Description=%s\n' "$desc"
                printf 'After=network-online.target\n'
                printf 'Wants=network-online.target\n\n'
                printf '[Service]\n'
                printf 'Type=simple\n'
                printf 'User=%s\n' "$user"
                printf 'Group=%s\n' "$group"
                [ -n "$env_file" ] && printf 'EnvironmentFile=-%s\n' "$env_file"
                printf 'ExecStart=%s\n' "$exec_start"
                printf 'Restart=always\n'
                printf 'RestartSec=3\n'
                printf 'LimitNOFILE=1048576\n'
                svc_sandbox_profile "$sandbox"
                [ -n "$rw_paths" ] && printf 'ReadWritePaths=%s\n' "$rw_paths"
                printf '\n[Install]\n'
                printf 'WantedBy=multi-user.target\n'
            } > "$tmp_u"
            chmod 644 "$tmp_u"
            mv -f "$tmp_u" "$target"
            systemctl daemon-reload >/dev/null 2>&1 || true
            ;;
        openrc)
            install -d -m 755 "$SVC_OPENRC_DIR" || return 1
            target="${SVC_OPENRC_DIR}/${name}"
            bin_cmd="${exec_start%% *}"
            bin_args="${exec_start#"$bin_cmd"}"
            bin_args="${bin_args# }"
            tmp_u="$(mktemp "${SVC_OPENRC_DIR}/.${name}.XXXXXX")" || return 1
            cat > "$tmp_u" << ORCEOF
#!/sbin/openrc-run
# Managed by Adam Unified Service Lifecycle Manager
name="${name}"
description="${desc}"
command="${bin_cmd}"
command_args="${bin_args}"
command_user="${user}:${group}"
command_background="yes"
pidfile="/run/${name}.pid"

depend() {
    need net
    after firewall
}
ORCEOF
            chmod 755 "$tmp_u"
            mv -f "$tmp_u" "$target"
            ;;
        none)
            local mdir="${MAINT_DIR}/services"
            install -d -m 750 "$mdir" || return 1
            target="${mdir}/${name}.env"
            tmp_u="$(umask 077; mktemp "${mdir}/.${name}.XXXXXX")" || return 1
            {
                printf 'SVC_NAME="%s"\n' "$(dq_escape "$name")"
                printf 'SVC_DESC="%s"\n' "$(dq_escape "$desc")"
                printf 'SVC_USER="%s"\n' "$(dq_escape "$user")"
                printf 'SVC_EXEC="%s"\n' "$(dq_escape "$exec_start")"
            } > "$tmp_u"
            chmod 640 "$tmp_u"
            mv -f "$tmp_u" "$target"
            ;;
    esac
    return 0
}

# svc_control ACTION NAME：跨 systemd / OpenRC / 容器统一控制服务生命周期
svc_control() {
    local action="$1" name="$2" backend
    backend="$(svc_init_backend)"
    case "$backend" in
        systemd)
            case "$action" in
                is-active)    systemctl is-active --quiet "$name" 2>/dev/null ;;
                is-enabled)   systemctl is-enabled --quiet "$name" 2>/dev/null ;;
                enable)       systemctl enable "$name" >/dev/null 2>&1 ;;
                disable)      systemctl disable --now "$name" >/dev/null 2>&1 ;;
                start)        systemctl start "$name" >/dev/null 2>&1 ;;
                stop)         systemctl stop "$name" >/dev/null 2>&1 ;;
                restart)      systemctl restart "$name" >/dev/null 2>&1 ;;
                reload)       systemctl reload "$name" >/dev/null 2>&1 || systemctl restart "$name" >/dev/null 2>&1 ;;
                reset-failed) systemctl reset-failed "$name" >/dev/null 2>&1 || true ;;
                *)            return 1 ;;
            esac
            ;;
        openrc)
            case "$action" in
                is-active)    rc-service "$name" status >/dev/null 2>&1 ;;
                is-enabled)   rc-update show default 2>/dev/null | awk '{print $1}' | grep -qx "$name" ;;
                enable)       rc-update add "$name" default >/dev/null 2>&1 ;;
                disable)      rc-service "$name" stop >/dev/null 2>&1 || true; rc-update del "$name" default >/dev/null 2>&1 ;;
                start)        rc-service "$name" start >/dev/null 2>&1 ;;
                stop)         rc-service "$name" stop >/dev/null 2>&1 ;;
                restart)      rc-service "$name" restart >/dev/null 2>&1 ;;
                reload)       rc-service "$name" reload >/dev/null 2>&1 || rc-service "$name" restart >/dev/null 2>&1 ;;
                reset-failed) rc-service "$name" zap >/dev/null 2>&1 || true ;;
                *)            return 1 ;;
            esac
            ;;
        none)
            case "$action" in
                is-active|is-enabled) return 1 ;;
                reset-failed|stop|disable) return 0 ;;
                *)
                    warn "$(L '无 init 环境无法执行服务控制:') ${action} ${name}"
                    return 0
                    ;;
            esac
            ;;
    esac
}

# svc_wait_healthy NAME CHECK_FN [TIMEOUT_SEC]：带超时的统一健康探针等待
svc_wait_healthy() {
    local name="$1" check_fn="$2" timeout_s="${3:-8}" i=0
    while [ "$i" -lt "$timeout_s" ]; do
        if "$check_fn" "$name" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
        i=$((i + 1))
    done
    "$check_fn" "$name" >/dev/null 2>&1
}

# svc_rollback_binary NAME TARGET_BIN BACKUP_BIN HEALTH_FN [TIMEOUT_SEC]：原子回滚二进制并重启校验
svc_rollback_binary() {
    local name="$1" target_bin="$2" backup_bin="$3" health_fn="$4" timeout_s="${5:-6}"
    [ -x "$backup_bin" ] || { warn "$(L '找不到备份二进制，无法回滚:') ${backup_bin}"; return 1; }
    install -m 755 "$backup_bin" "${target_bin}.rb.tmp" && mv -f "${target_bin}.rb.tmp" "$target_bin" || return 1
    svc_control reset-failed "$name" || true
    svc_control restart "$name" || true
    if svc_wait_healthy "$name" "$health_fn" "$timeout_s"; then
        warn "$(L '已自动回滚到上一版本并恢复健康:') ${name}"
        return 0
    fi
    warn "$(L '回滚后服务仍未通过健康检查:') ${name}"
    return 1
}

# svc_upgrade_binary NAME TARGET_BIN NEW_BIN BACKUP_BIN HEALTH_FN [TIMEOUT_SEC]
# 统一原子升级原语：备份旧版 → 原子替换 → 重启 → 健康探测 → 失败自动回滚
svc_upgrade_binary() {
    local name="$1" target_bin="$2" new_bin="$3" backup_bin="$4" health_fn="$5" timeout_s="${6:-8}"
    local had_prev=0
    [ -x "$new_bin" ] || { warn "$(L '新版本二进制不可执行:') ${new_bin}"; return 1; }
    if [ -x "$target_bin" ]; then
        install -m 755 "$target_bin" "${backup_bin}.tmp" && mv -f "${backup_bin}.tmp" "$backup_bin" || return 1
        had_prev=1
    fi
    if ! install -m 755 "$new_bin" "${target_bin}.new.tmp" || ! mv -f "${target_bin}.new.tmp" "$target_bin"; then
        rm -f "${target_bin}.new.tmp"
        return 1
    fi
    svc_control reset-failed "$name" || true
    svc_control restart "$name" || true
    if svc_wait_healthy "$name" "$health_fn" "$timeout_s"; then
        return 0
    fi
    warn "$(L '新版本启动后未通过健康检查，正在回滚:') ${name}"
    if [ "$had_prev" = "1" ]; then
        svc_rollback_binary "$name" "$target_bin" "$backup_bin" "$health_fn" "$timeout_s" || true
    fi
    return 1
}

svc_caps_cli() {
    step "$(L '系统环境与能力检测')"
    divider
    svc_detect_capabilities
}
