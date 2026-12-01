# ══════════════════════════════════════════════════════════════
#   自动维护：保活（watchdog）/ 每日自动更新 / 端口保留
#   设计参考 Eric86777/vps-tcp-tune 的 Snell 稳定性方案：
#     - 服务单元 Restart=always 且不设启动次数上限（进程崩溃由 systemd 立即拉起）；
#     - 监听端口写入 net.ipv4.ip_local_reserved_ports，避免被本机出站连接当临时端口占走，
#       导致服务重启后绑定失败；
#     - 定时巡检：单元在运行但端口没监听 / 单元已退出时自动重启（systemd 管不到"进程活着但不监听"）；
#     - 每日任务：管理脚本自更新 → Snell / Xray 跟随官方发布更新 → 可选的每日定时重启。
#   参考脚本用 cron + 包装脚本，这里统一用 systemd timer（开机补跑、日志进 journal）。
# ══════════════════════════════════════════════════════════════

# _sl_unescape STR：安全反转 dq_escape 的转义序列（\\, \", \$, \`），不调用 source/eval
_sl_unescape() {
    local s="$1" out="" i ch nxt len
    len=${#s}
    for ((i = 0; i < len; i++)); do
        ch="${s:i:1}"
        if [ "$ch" = '\' ] && [ $((i + 1)) -lt "$len" ]; then
            nxt="${s:i+1:1}"
            case "$nxt" in
                '\'|'"'|'$'|'`') out="${out}${nxt}"; i=$((i + 1)); continue ;;
            esac
        fi
        out="${out}${ch}"
    done
    printf '%s' "$out"
}

# _sl_dq_valid INNER：校验双引号内部内容是否安全（无未转义的 $ / ` / "，无孤立尾部 \）
_sl_dq_valid() {
    local s="$1" i ch nxt len
    len=${#s}
    for ((i = 0; i < len; i++)); do
        ch="${s:i:1}"
        if [ "$ch" = '\' ]; then
            if [ $((i + 1)) -ge "$len" ]; then return 1; fi
            nxt="${s:i+1:1}"
            case "$nxt" in
                '\'|'"'|'$'|'`') i=$((i + 1)); continue ;;
                *) return 1 ;;
            esac
        fi
        case "$ch" in
            '$'|'`'|'"') return 1 ;;
        esac
    done
    return 0
}

# state_load file "VAR=default ..." [whitelist_var "v1 v2 ..."]：纯解析读状态文件（绝不 source），
# v8.8（H11）：去 \r、遇旧版/未知合法键仅跳过不清空整份配置；遇语法损坏或注入特征则整份拒载回退默认。
state_load() {
    local file="$1" defs="$2" wl_var="${3:-}" wl_vals="${4:-}" kv k v cur ok x wl_def="" allowed=" "
    while IFS= read -r kv; do
        [ -n "$kv" ] || continue
        k="${kv%%=*}"; v="${kv#*=}"
        printf -v "$k" '%s' "$v"
        allowed="${allowed}${k} "
        [ "$k" = "$wl_var" ] && wl_def="$v"
    done < <(printf '%s\n' "$defs" | tr ' ' '\n' | grep -v '^$')
    if [ -f "$file" ] && [ ! -L "$file" ]; then
        local _sl_ok=1 _sl_line _sl_k _sl_r _sl_v _sl_idx
        local -a _sl_keys=() _sl_vals=()
        while IFS= read -r _sl_line || [ -n "$_sl_line" ]; do
            _sl_line="${_sl_line%$'\r'}"
            case "$_sl_line" in
                ""|"#"*) continue ;;
                *=*) _sl_k="${_sl_line%%=*}"; _sl_r="${_sl_line#*=}" ;;
                *) _sl_ok=0; break ;;
            esac
            [[ "$_sl_k" =~ ^[A-Z][A-Z0-9_]+$ ]] || { _sl_ok=0; break; }
            case "$_sl_r" in
                \"*\") _sl_v="${_sl_r:1:${#_sl_r}-2}" ;;
                *) _sl_ok=0; break ;;
            esac
            _sl_dq_valid "$_sl_v" || { _sl_ok=0; break; }
            if [[ "$allowed" == *" ${_sl_k} "* ]]; then
                _sl_keys+=("$_sl_k")
                _sl_vals+=("$(_sl_unescape "$_sl_v")")
            fi
        done < "$file"
        if [ "$_sl_ok" = "1" ]; then
            for ((_sl_idx = 0; _sl_idx < ${#_sl_keys[@]}; _sl_idx++)); do
                printf -v "${_sl_keys[$_sl_idx]}" '%s' "${_sl_vals[$_sl_idx]}"
            done
        fi
    fi
    if [ -n "$wl_var" ] && [ -n "$wl_vals" ]; then
        cur="${!wl_var}"
        ok=0; while IFS= read -r x; do [ -n "$x" ] || continue; [ "$cur" = "$x" ] && ok=1; done < <(printf '%s\n' "$wl_vals" | tr ' ' '\n' | grep -v '^$')
        [ "$ok" = "1" ] || printf -v "$wl_var" '%s' "$wl_def"
    fi
    return 0
}

state_save() {
    local file="$1" dir="$2" dir_mode="$3" tmp v
    shift 3
    install -d -m "$dir_mode" "$dir"
    tmp="$(umask 077; mktemp "${dir}/.$(basename "$file").XXXXXX")" || return 1
    (
        umask 077
        for v in "$@"; do printf '%s="%s"\n' "$v" "$(dq_escape "${!v:-}")"; done > "$tmp"
    ) || { rm -f "$tmp"; return 1; }
    chmod 600 "$tmp"
    mv -f "$tmp" "$file"
}

maint_load() {
    # v8.8（H10/H11）：默认开启严格 SHA-256 校验；保留调用环境传入的 GITHUB_TOKEN 且不落盘覆盖
    local _cur_gh="${GITHUB_TOKEN:-}"
    if [ -n "$_cur_gh" ] && [ "$_cur_gh" != "${_MAINT_DISK_GH_TOKEN:-}" ]; then
        _MAINT_ENV_GH_TOKEN="$_cur_gh"
    fi
    state_load "$MAINT_ENV" "MAINT_WATCHDOG=1 MAINT_SCRIPT_AUTO=0 MAINT_DAILY_RESTART=0 MAINT_SCRIPT_ASKED=0 MAINT_NOWHERE_AUTO=0 MAINT_REALM_AUTO=0 MAINT_CADDY_AUTO=0 MAINT_CF_TUNNEL_AUTO=0 MAINT_SCRIPT_STRICT_SHA=1 GITHUB_TOKEN="
    _MAINT_DISK_GH_TOKEN="${GITHUB_TOKEN:-}"
    if [ -n "${_MAINT_ENV_GH_TOKEN:-}" ]; then
        GITHUB_TOKEN="$_MAINT_ENV_GH_TOKEN"
    fi
    return 0
}

maint_save() {
    local _orig_gh="${GITHUB_TOKEN:-}" rc=0
    GITHUB_TOKEN="${_MAINT_DISK_GH_TOKEN:-}"
    state_save "$MAINT_ENV" "$MAINT_DIR" 755 MAINT_WATCHDOG MAINT_SCRIPT_AUTO MAINT_DAILY_RESTART MAINT_SCRIPT_ASKED MAINT_NOWHERE_AUTO MAINT_REALM_AUTO MAINT_CADDY_AUTO MAINT_CF_TUNNEL_AUTO MAINT_SCRIPT_STRICT_SHA GITHUB_TOKEN || rc=$?
    GITHUB_TOKEN="$_orig_gh"
    return "$rc"
}

# 事件日志：保活重启、自动更新结果。超过约 200KB 时只留最后 400 行（权限收紧为 0600，mktemp 防并发踩踏）
maint_log() {
    local msg="$*" size=0 tmp=""
    echo "$msg"
    install -d -m 755 "$(dirname "$MAINT_LOG")" 2>/dev/null || true
    if [ ! -e "$MAINT_LOG" ]; then ( umask 077; : > "$MAINT_LOG" ) 2>/dev/null || true; fi
    printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$MAINT_LOG" 2>/dev/null || true
    chmod 600 "$MAINT_LOG" 2>/dev/null || true
    size="$(stat -c %s "$MAINT_LOG" 2>/dev/null || echo 0)"
    if [ "${size:-0}" -gt 204800 ]; then
        tmp="$(umask 077; mktemp "${MAINT_LOG}.tmp.XXXXXX" 2>/dev/null || true)"
        if [ -n "$tmp" ]; then
            ( umask 077; tail -n 400 "$MAINT_LOG" > "$tmp" ) 2>/dev/null && mv -f "$tmp" "$MAINT_LOG" 2>/dev/null || rm -f "$tmp" 2>/dev/null || true
        fi
    fi
    return 0
}

# 把本脚本管理的监听端口（≥1024 的）写入内核保留端口：持久化文件只含本脚本的端口；
# 运行时取"当前值 ∪ 本脚本端口"，只增不减，不动其他程序保留的端口。
reserved_ports_sync() {
    local csv cur new
    csv="$(managed_ports | awk -F/ '$1 ~ /^[0-9]+$/ && $1 >= 1024 {print $1}' | sort -un | paste -sd, - || true)"
    if [ -z "$csv" ]; then
        rm -f "$RESERVED_PORTS_FILE"
        return 0
    fi
    install -d -m 755 "$(dirname "$RESERVED_PORTS_FILE")" 2>/dev/null || true
    cat > "$RESERVED_PORTS_FILE" << RSVEOF
# $(L '由 Adam 管理脚本维护：Snell / Xray / Nowhere 的监听端口，避免被本机出站连接当作临时端口占用')
net.ipv4.ip_local_reserved_ports = ${csv}
RSVEOF
    if cur="$(sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null)"; then
        # shellcheck disable=SC2086
        new="$(printf '%s\n' ${cur//,/ } ${csv//,/ } | awk 'NF && !s[$0]++' | paste -sd, - || true)"
        if [ -n "$new" ]; then sysctl -w "net.ipv4.ip_local_reserved_ports=${new}" >/dev/null 2>&1 || true; fi
    fi
    return 0
}

reserved_port_ok() {
    local port="$1" cur
    cur="$(sysctl -n net.ipv4.ip_local_reserved_ports 2>/dev/null || true)"
    printf '%s\n' "${cur//,/ }" | tr ' ' '\n' | awk -v p="$port" '
        { n = split($0, a, "-"); if (n == 1 && a[1] == p) f = 1; if (n == 2 && p + 0 >= a[1] + 0 && p + 0 <= a[2] + 0) f = 1 }
        END { exit !f }'
}

reserved_ports_writable() {
    [ -w /proc/sys/net/ipv4/ip_local_reserved_ports ]
}

# ss_port_lines proto port：输出 ss 里第 4 列端口精确等于 port 的监听行（proto=tcp|udp）
ss_port_lines() {
    local proto="$1" p="$2" flag
    command -v ss >/dev/null 2>&1 || return 1
    case "$proto" in tcp) flag="-tlnp" ;; udp) flag="-ulnp" ;; *) return 1 ;; esac
    ss "$flag" 2>/dev/null | awk -v p=":${p}" '{ n = length($4); if (n >= length(p) && substr($4, n - length(p) + 1) == p) print }' || true
    return 0
}

# TCP 端口是否有进程在监听
tcp_listening() {
    local port="$1"
    [ -n "$(ss_port_lines tcp "$port" || true)" ]
}

# 与 tcp_listening 同理：只比对 ss 第 4 列的端口，避免 IPv6 地址段误命中。
# ss 不可用时返回 1（无法确认即不健康，不 fail-open）。
udp_listening() {
    local port="$1"
    [ -n "$(ss_port_lines udp "$port" || true)" ]
}


# TCP 端口是否被"名字不含 $2"的进程占用
# v8.6（BUG-14d）/ v8.8（M4）：逐行检查全部监听套接字；若 hidepid=2 隐藏了全部 users:( 且自有进程确实存活，则不误判自冲突
tcp_port_conflict() {
    local p="$1" own="${2:-__none__}" out line has_users=0
    out="$(ss_port_lines tcp "$p" || true)"
    [ -n "$out" ] || return 1
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        [[ "$line" == *"users:("* ]] && has_users=1
        if [[ "$line" != *"\"${own}\""* ]]; then
            if [ "$has_users" = "0" ] && [[ "$out" != *"users:("* ]] && [ "$own" != "__none__" ] && pgrep -x "$own" >/dev/null 2>&1; then
                return 1
            fi
            return 0
        fi
    done <<< "$out"
    return 1
}

# 安装 Snell / Xray 时问一次：是否让管理脚本每天自动从仓库拉取更新（之后可在「自动维护」里改）
maint_ask_script_auto() {
    maint_load
    if [ "$MAINT_SCRIPT_ASKED" = "1" ]; then return 0; fi
    if confirm "$(L '让本管理脚本每天自动从仓库拉取更新？（地址:') ${SCRIPT_URL}$(L '；下载后校验完整性，版本不低于本地才替换）')" y; then
        MAINT_SCRIPT_AUTO="1"
    else
        MAINT_SCRIPT_AUTO="0"
    fi
    MAINT_SCRIPT_ASKED="1"
    maint_save
    return 0
}

maint_unit_installed() {
    case "$1" in
        snell-port@*) [ -f "${SNELL_PORTS_DIR}/${1#snell-port@}.conf" ] ;;
        *)            [ -f "/etc/systemd/system/$1.service" ] ;;
    esac
}

nowhere_healthy() {
    # v4.4 / v8.8（H8）：子 shell 隔离避免污染全局变量；Portal 缺失配置或读配置失败时 fail-closed 返回 1
    systemctl is-active --quiet nowhere 2>/dev/null || return 1
    [ "$(current_role)" = "portal" ] || return 0
    [ -f "$CONFIG_FILE" ] || return 1
    (
        load_saved_config 2>/dev/null || exit 1
        if has_tcp; then
            tcp_listening "$(tcp_port)" || exit 1
        fi
        if has_udp; then
            udp_listening "$(udp_port)" || exit 1
        fi
        exit 0
    )
}

maint_unit_healthy() {
    case "$1" in
        nowhere)   nowhere_healthy ;;
        snell)     snell_main_healthy ;;
        snell-port@*) snell_extra_healthy "${1#snell-port@}" ;;
        adam-xray) xray_healthy ;;
        adam-realm) realm_healthy ;;
        adam-caddy) caddy_healthy ;;
        adam-cloudflared) systemctl is-active --quiet adam-cloudflared 2>/dev/null ;;
        *)         systemctl is-active --quiet "$1" 2>/dev/null ;;
    esac
}

maint_install_timers() {
    if ! ensure_manager_copy >/dev/null 2>&1; then
        warn "$(L '管理脚本未能安装到') ${MANAGER_PATH}$(L '，无法启用定时任务')"
        return 1
    fi
    maint_load
    [ -f "$MAINT_ENV" ] || maint_save
    if ! _systemd_available; then
        # v8.8（H12）：非 systemd 容器/OpenRC 降级为 /etc/cron.d/adam-maintain
        if [ -d /etc/cron.d ]; then
            {
                echo "SHELL=/bin/bash"
                echo "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
                if [ "$MAINT_WATCHDOG" = "1" ]; then
                    echo "*/5 * * * * root ${MANAGER_PATH} watchdog >/dev/null 2>&1"
                fi
                echo "0 4 * * * root ${MANAGER_PATH} maintain >/dev/null 2>&1"
            } > /etc/cron.d/adam-maintain
            chmod 644 /etc/cron.d/adam-maintain 2>/dev/null || true
            info "$(L '未检测到 systemd，已写入 cron 定时任务: /etc/cron.d/adam-maintain')"
        else
            warn "$(L '未检测到 systemd 或 /etc/cron.d，已跳过定时任务安装（可手动调用 adam maintain / adam watchdog）')"
        fi
        return 0
    fi
    cat > /etc/systemd/system/adam-watchdog.service << WDSVC
[Unit]
Description=Adam manager: keep Snell / Xray / Nowhere / Realm alive
After=network-online.target

[Service]
Type=oneshot
ExecStart=${MANAGER_PATH} watchdog
TimeoutStartSec=5min
WDSVC
    cat > /etc/systemd/system/adam-watchdog.timer << WDTMR
[Unit]
Description=Adam manager: service watchdog (every 5 minutes)

[Timer]
OnBootSec=3min
OnUnitActiveSec=5min
AccuracySec=30s

[Install]
WantedBy=timers.target
WDTMR
    cat > /etc/systemd/system/adam-maintain.service << MTSVC
[Unit]
Description=Adam manager: daily self-update and upstream updates (Snell / Xray)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=${MANAGER_PATH} maintain
TimeoutStartSec=30min
MTSVC
    cat > /etc/systemd/system/adam-maintain.timer << MTTMR
[Unit]
Description=Adam manager: daily maintenance

[Timer]
OnCalendar=*-*-* 04:00:00
RandomizedDelaySec=2h
Persistent=true

[Install]
WantedBy=timers.target
MTTMR
    # 旧版（脚本 v4.0）只管 Snell 的定时器，功能已并入 adam-maintain
    systemctl disable --now adam-snell-update.timer >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/adam-snell-update.timer /etc/systemd/system/adam-snell-update.service
    systemctl daemon-reload
    systemctl enable --now adam-maintain.timer >/dev/null 2>&1 || warn "$(L 'adam-maintain.timer 启用失败')"
    if [ "$MAINT_WATCHDOG" = "1" ]; then
        systemctl enable --now adam-watchdog.timer >/dev/null 2>&1 || warn "$(L 'adam-watchdog.timer 启用失败')"
    else
        systemctl disable --now adam-watchdog.timer >/dev/null 2>&1 || true
    fi
    return 0
}

maint_remove_timers() {
    warn "$(L '移除定时器后，Xray 证书同步与自动续期将停止（证书到期前需手动续期或重装定时器）')"
    rm -f /etc/cron.d/adam-maintain
    if _systemd_available; then
        systemctl disable --now adam-watchdog.timer adam-maintain.timer >/dev/null 2>&1 || true
        rm -f /etc/systemd/system/adam-watchdog.timer /etc/systemd/system/adam-watchdog.service \
              /etc/systemd/system/adam-maintain.timer /etc/systemd/system/adam-maintain.service
        systemctl daemon-reload
    fi
    return 0
}

_flock_acquire() {
    local wait_s="${1:-0}" fd="${2:-9}" i=0
    if flock -w 0 "$fd" 2>/dev/null; then return 0; fi
    # BusyBox flock 不支持 -w：检测并回退 -n + 轮询等待（H9）
    if [ "$wait_s" -gt 0 ]; then
        if flock -w "$wait_s" "$fd" 2>/dev/null; then return 0; fi
        while [ "$i" -lt "$wait_s" ]; do
            sleep 1
            i=$((i + 1))
            if flock -n "$fd" 2>/dev/null; then return 0; fi
        done
    else
        if flock -n "$fd" 2>/dev/null; then return 0; fi
    fi
    return 1
}

maint_lock() {   # maint_lock [等待秒数]：拿不到锁返回 1 并记日志（H9：按 PID 追踪持有权 + BusyBox/无 flock 降级）
    local lock_dir wait_s="${1:-0}" cur_pid="${BASHPID:-$$}"
    if [ "${_MAINT_LOCK_PID:-}" = "$cur_pid" ]; then
        if [ -e /proc/self/fd/9 ] || { [ -n "${_MAINT_LOCK_DIR:-}" ] && [ -d "$_MAINT_LOCK_DIR" ]; }; then
            return 0
        fi
    fi
    lock_dir="$(dirname "$MAINT_LOCK")"
    if [ ! -w "$lock_dir" ] && [ ! -w "$MAINT_LOCK" ]; then
        return 1
    fi
    if command -v flock >/dev/null 2>&1; then
        { exec 9> "$MAINT_LOCK"; } 2>/dev/null || return 1
        if ! _flock_acquire "$wait_s" 9; then
            { exec 9>&-; } 2>/dev/null || true
            maint_log "$(L '另一个维护任务仍在运行，本次跳过')"
            return 1
        fi
        _MAINT_LOCK_PID="$cur_pid"
        _MAINT_LOCK_DIR=""
        return 0
    fi
    # 无 flock 环境（BusyBox / 精简容器）降级为原子 mkdir + PID 锁（带过期 PID 回收）
    local mlock="${MAINT_LOCK}.d" waited=0 holder=""
    while true; do
        if mkdir "$mlock" 2>/dev/null; then
            if ! printf '%s\n' "$cur_pid" > "${mlock}/pid"; then
                rm -rf -- "$mlock"
                return 1
            fi
            _MAINT_LOCK_PID="$cur_pid"
            _MAINT_LOCK_DIR="$mlock"
            return 0
        fi
        holder="$(cat "${mlock}/pid" 2>/dev/null | tr -dc '0-9' || true)"
        if [ -n "$holder" ] && ! kill -0 "$holder" 2>/dev/null; then
            rm -rf "$mlock" 2>/dev/null || true
            continue
        fi
        if [ "$waited" -ge "$wait_s" ]; then
            maint_log "$(L '另一个维护任务仍在运行，本次跳过')"
            return 1
        fi
        sleep 1
        waited=$((waited + 1))
    done
}

# Mutating actions require the same lock as the watchdog and scheduled maintenance.
maint_lock_manual() {
    if maint_lock 0; then return 0; fi
    warn "$(L '另一个维护或安装任务正在运行')"
    return 1
}

# 定时器每 5 分钟调用：全程不提问
# v8.6 / v8.8（H6/H7/H8）：两段式自愈 + 告警推送 + 缺少 ss 降级 + 续期哨兵避让 + 一段重启限频 + 时钟回拨保护
maint_watchdog() {
    local unit stamp r1_stamp heal_key now last heal_ok old_pin new_pin checked=0 unhealthy=0 has_ss=1 r1_cnt=0
    maint_load
    [ "$MAINT_WATCHDOG" = "1" ] || return 0
    # 正在更新 / 安装时不插手，下一轮再看（maint_lock 内部已记日志）
    maint_lock 0 || return 0
    if ! command -v ss >/dev/null 2>&1; then
        has_ss=0
        maint_log "[$(L '保活')] $(L '警告：系统缺少 ss 工具，已降级为仅检查服务 active 状态以防重启风暴')"
    fi
    local -a units=(snell)
    while IFS= read -r unit; do units+=("snell-port@${unit}"); done < <(snell_extra_ports)
    units+=(adam-xray nowhere adam-realm adam-caddy adam-cloudflared)
    for unit in "${units[@]}"; do
        maint_unit_installed "$unit" || continue
        # 只管"设为开机自启"的服务：手动 disable 掉的不会被拉起
        systemctl is-enabled --quiet "$unit" 2>/dev/null || continue
        # H6：certbot 续期占用 80 端口期间跳过 nowhere 巡检，避免抢占端口导致续期失败
        if [ "$unit" = "nowhere" ] && [ -f /run/nowhere-certbot-renewing ]; then
            maint_log "[$(L '保活')] $(L '检测到 Nowhere 正在续期证书，本轮跳过巡检')"
            continue
        fi
        checked=$((checked + 1))
        if [ "$has_ss" = "1" ]; then
            if maint_unit_healthy "$unit"; then continue; fi
        else
            if systemctl is-active --quiet "$unit" 2>/dev/null; then continue; fi
        fi
        unhealthy=$((unhealthy + 1))
        now="$(date +%s 2>/dev/null || echo 0)"
        [[ "$now" =~ ^[0-9]+$ ]] || now=0
        old_pin=""
        [ "$unit" = "nowhere" ] && [ -f "$TLS_PIN_FILE" ] && old_pin="$(read_nowhere_pin)"
        # H8：一段重启限频（30 分钟内最多 3 次常规重启，防持续故障导致重启风暴）
        r1_stamp="/run/adam-wd-heal.r1.${unit//@/_}"
        r1_cnt=0
        if [ -f "$r1_stamp" ]; then
            r1_cnt="$(awk -v now="$now" '$1 ~ /^[0-9]+$/ && now >= $1 && (now - $1) < 1800 {c++} END{print c+0}' "$r1_stamp" 2>/dev/null || echo 0)"
        fi
        if [ "${r1_cnt:-0}" -lt 3 ]; then
            { awk -v now="$now" '$1 ~ /^[0-9]+$/ && now >= $1 && (now - $1) < 1800' "$r1_stamp" 2>/dev/null || true; printf '%s\n' "$now"; } > "${r1_stamp}.tmp" 2>/dev/null \
                && mv -f "${r1_stamp}.tmp" "$r1_stamp" 2>/dev/null || rm -f "${r1_stamp}.tmp" 2>/dev/null || true
            maint_log "[$(L '保活')] ${unit} $(L '状态异常（未运行或端口未监听），正在重启')"
            systemctl reset-failed "$unit" >/dev/null 2>&1 || true
            systemctl restart "$unit" >/dev/null 2>&1 || true
            sleep 3
            if { [ "$has_ss" = "1" ] && maint_unit_healthy "$unit"; } || { [ "$has_ss" = "0" ] && systemctl is-active --quiet "$unit" 2>/dev/null; }; then
                maint_log "[$(L '保活')] ${unit} $(L '已恢复')"
                if [ "$unit" = "nowhere" ]; then
                    _CACHED_TLS_FP=""
                    save_current_pin >>"$MAINT_LOG" 2>&1 || true
                    new_pin="$(read_nowhere_pin)"
                    if [ -n "$new_pin" ] && [ "$new_pin" != "$old_pin" ]; then
                        notify_send "Nowhere TLS Pin Changed" "Nowhere restarted and tls=1 pin updated. Check ${TLS_PIN_FILE}." || true
                    fi
                fi
                continue
            fi
        else
            maint_log "[$(L '保活')] ${unit} $(L '30 分钟内已常规重启 3 次，跳过一段重启以防重启风暴')"
        fi
        # 第 2 段自愈：30 分钟冷却，避免持久性故障下每 5 分钟反复重建；Snell 主/额外端口共享冷却；防范时钟回拨
        heal_key="${unit//@/_}"
        case "$unit" in snell|snell-port@*) heal_key="snell" ;; esac
        stamp="/run/adam-wd-heal.${heal_key}"
        last="$(cat "$stamp" 2>/dev/null || echo 0)"
        [[ "$last" =~ ^[0-9]+$ ]] || last=0
        if [ "$now" -ge "$last" ] && [ $((now - last)) -lt 1800 ]; then
            maint_log "[$(L '保活')] ${unit} $(L '重启后仍异常（二段自愈冷却中），请查看: journalctl -u') ${unit} -n 50 --no-pager"
            continue
        fi
        printf '%s\n' "$now" > "$stamp" 2>/dev/null || true
        maint_log "[$(L '保活')] ${unit} $(L '常规重启未恢复，执行二段自动修复（权限/证书/配置/保留端口）...')"
        heal_ok=0
        case "$unit" in
            nowhere)          _nowhere_repair_core quiet >/dev/null 2>&1 && heal_ok=1 ;;
            snell|snell-port@*) _snell_repair_core quiet >/dev/null 2>&1 && heal_ok=1 ;;
            adam-xray)        _xray_repair_core quiet >/dev/null 2>&1 && heal_ok=1 ;;
            adam-realm)       _realm_repair_core quiet >/dev/null 2>&1 && heal_ok=1 ;;
            adam-caddy)       _caddy_repair_core quiet >/dev/null 2>&1 && heal_ok=1 ;;
            adam-cloudflared) _cf_tunnel_repair_core quiet >/dev/null 2>&1 && heal_ok=1 ;;
        esac
        if [ "$heal_ok" = "1" ] && { { [ "$has_ss" = "1" ] && maint_unit_healthy "$unit"; } || { [ "$has_ss" = "0" ] && systemctl is-active --quiet "$unit" 2>/dev/null; }; }; then
            maint_log "[$(L '保活')] ${unit} $(L '经二段自动修复已恢复')"
            notify_send "Service Self-Healed: ${unit}" "${unit} failed normal restart and recovered via stage-2 auto-repair." || true
            if [ "$unit" = "nowhere" ]; then
                _CACHED_TLS_FP=""
                save_current_pin >>"$MAINT_LOG" 2>&1 || true
                new_pin="$(read_nowhere_pin)"
                if [ -n "$new_pin" ] && [ "$new_pin" != "$old_pin" ]; then
                    notify_send "Nowhere TLS Pin Changed" "Nowhere recovered and tls=1 pin updated. Check ${TLS_PIN_FILE}." || true
                fi
            fi
        else
            maint_log "[$(L '保活')] ${unit} $(L '二段自动修复后仍异常，请查看: journalctl -u') ${unit} -n 50 --no-pager"
            notify_send "Service Down Alert: ${unit}" "${unit} is still unhealthy after stage-2 auto-repair. Run: journalctl -u ${unit} -n 50 --no-pager" || true
        fi
    done
    if [ -t 1 ] && [ "$unhealthy" -eq 0 ]; then
        if [ "$checked" -gt 0 ]; then
            info "$(L '保活巡检通过：全部') ${checked} $(L '个已启用服务运行正常')"
        else
            info "$(L '暂无已启用的受管服务需要巡检')"
        fi
    fi
    return 0
}

# 取远端脚本到 $1 并做完整性与 SHA-256 校验；远端版本写入 REMOTE_SCRIPT_VERSION，是否通过校验写入 REMOTE_SCRIPT_SHA_VERIFIED
script_fetch_remote() {
    local dst="$1" sha_url sha_txt expected actual ts
    REMOTE_SCRIPT_VERSION=""
    REMOTE_SCRIPT_SHA_VERIFIED=0
    ts="$(date +%s)"
    secure_curl -fsSL --max-time 60 "${SCRIPT_URL}?t=${ts}" -o "$dst" 2>/dev/null \
        || secure_curl -fsSL --max-time 60 "$SCRIPT_URL" -o "$dst" 2>/dev/null || return 1
    # 截断的文件前半段往往是好的：除了标识和语法，还要求结尾的命令分发段在
    grep -q "Adam Nowhere" "$dst" 2>/dev/null || return 1
    grep -q '^case "\$ACTION" in' "$dst" 2>/dev/null || return 1
    bash -n "$dst" 2>/dev/null || return 1
    # v8.8（H10）：默认严格校验官方 .sha256；命中则强比对，缺失时 MAINT_SCRIPT_STRICT_SHA=1（默认）直接拒绝
    sha_url="${SCRIPT_SHA256_URL:-${SCRIPT_URL}.sha256}"
    sha_txt="$(secure_curl -fsSL --max-time 20 "${sha_url}?t=${ts}" 2>/dev/null \
        || secure_curl -fsSL --max-time 20 "$sha_url" 2>/dev/null || true)"
    expected="$(printf '%s\n' "$sha_txt" | awk '{for(i=1;i<=NF;i++) if(length($i)==64 && $i ~ /^[0-9a-fA-F]+$/){print tolower($i); exit}}' || true)"
    if [ -n "$expected" ]; then
        actual="$(sha256sum "$dst" 2>/dev/null | awk '{print tolower($1)}' || true)"
        if [ "$actual" != "$expected" ]; then
            warn "$(L '远端脚本 SHA-256 校验失败，已拒绝替换！预期:') ${expected} $(L '实际:') ${actual}"
            return 1
        fi
        REMOTE_SCRIPT_SHA_VERIFIED=1
    elif [ "${MAINT_SCRIPT_STRICT_SHA:-1}" = "1" ]; then
        warn "$(L '严格校验已开启，但未能获取远端 .sha256 文件，已中止更新')"
        return 1
    else
        warn "$(L '警告：未能获取远端 .sha256 文件，当前处于非严格模式（MAINT_SCRIPT_STRICT_SHA=0），跳过校验')"
    fi
    REMOTE_SCRIPT_VERSION="$(grep -m1 '^SCRIPT_VERSION=' "$dst" | cut -d'"' -f2 || true)"
    [ -n "$REMOTE_SCRIPT_VERSION" ]
}

# 自动更新管理脚本（不提问）：远端版本号严格高于本地、SHA 校验通过且冒烟自检通过才替换，失败自动回滚。
# 返回 0 = 已更新；1 = 无需更新或失败
script_self_update_auto() {
    local tmp local_ver sha_note
    make_workdir || return 1
    tmp="$WORKDIR/manager.sh"
    if ! script_fetch_remote "$tmp"; then
        maint_log "[$(L '脚本')] $(L '未能从') ${SCRIPT_URL} $(L '取得完整脚本，本次跳过')"
        return 1
    fi
    local_ver="$SCRIPT_VERSION"
    if [ -f "$MANAGER_PATH" ]; then
        local _mv
        _mv="$(grep -m1 '^SCRIPT_VERSION=' "$MANAGER_PATH" 2>/dev/null | cut -d'"' -f2 || true)"
        [ -n "$_mv" ] && local_ver="$_mv"
        if cmp -s "$tmp" "$MANAGER_PATH"; then
            echo "[$(L '脚本')] $(L '已是仓库最新（')${local_ver}$(L '）')"
            return 1
        fi
    fi
    if [ "$REMOTE_SCRIPT_VERSION" = "$local_ver" ] || ! version_ge "$REMOTE_SCRIPT_VERSION" "$local_ver"; then
        maint_log "[$(L '脚本')] $(L '仓库版本') ${REMOTE_SCRIPT_VERSION} $(L '未高于本地') ${local_ver}$(L '，自动更新跳过')"
        return 1
    fi
    chmod 755 "$tmp"
    if ! bash "$tmp" --version >/dev/null 2>&1; then
        maint_log "[$(L '脚本')] $(L '新版本脚本启动自检失败，已拒绝替换')"
        return 1
    fi
    if [ -f "$MANAGER_PATH" ]; then cp -f "$MANAGER_PATH" "${MANAGER_PATH}.bak"; fi
    if ! install -m 755 "$tmp" "$MANAGER_PATH" || ! bash "$MANAGER_PATH" --version >/dev/null 2>&1; then
        if [ -f "${MANAGER_PATH}.bak" ]; then mv -f "${MANAGER_PATH}.bak" "$MANAGER_PATH"; fi
        maint_log "[$(L '脚本')] $(L '替换后自检失败，已回滚至旧版本')"
        return 1
    fi
    install_shortcuts >/dev/null 2>&1 || true
    maint_install_timers >/dev/null 2>&1 || true
    sha_note="SHA-256 unverified"
    [ "${REMOTE_SCRIPT_SHA_VERIFIED:-0}" = "1" ] && sha_note="SHA-256 verified"
    maint_log "[$(L '脚本')] $(L '已从仓库更新:') ${local_ver} -> ${REMOTE_SCRIPT_VERSION} (${sha_note})$(L '（旧版备份') ${MANAGER_PATH}$(L '.bak）')"
    notify_send "Adam Script Updated" "Updated ${local_ver} -> ${REMOTE_SCRIPT_VERSION} (${sha_note})." || true
    return 0
}

# 巡检 Nowhere（含源证书与运行副本 CRT_RUNTIME）/ Xray / Caddy TLS 证书剩余有效期，小于 14 天或缺失/漂移发告警通知（H4）
maint_check_cert_alerts() {
    local days rdays tag cfile
    if { [ -x "$BIN_PATH" ] || [ -f "$SERVICE_FILE" ]; } && [ -f "$CONFIG_FILE" ] && [ "$(current_role)" = "portal" ]; then
        (
            load_saved_config 2>/dev/null || exit 0
            if [ "${TLS_MODE:-}" = "2" ]; then
                if [ -n "${CRT:-}" ] && [ -f "$CRT" ]; then
                    days="$(cert_expiry_days "$CRT" 2>/dev/null || echo "")"
                    if [[ "$days" =~ ^-?[0-9]+$ ]] && [ "$days" -lt 14 ]; then
                        maint_log "[$(L '证书告警')] Nowhere TLS $(L '源证书仅剩') ${days} $(L '天') (${CRT})"
                        notify_send "Certificate Expiry Warning" "Nowhere TLS source certificate expires in ${days} days (${CRT})." || true
                    fi
                elif [ -n "${CRT:-}" ]; then
                    maint_log "[$(L '证书告警')] Nowhere TLS $(L '源证书缺失或不可读:') ${CRT}"
                    notify_send "Certificate Missing Warning" "Nowhere TLS source certificate missing or unreadable (${CRT})." || true
                fi
                if [ -n "${CRT_RUNTIME:-}" ] && [ "$CRT_RUNTIME" != "${CRT:-}" ]; then
                    if [ ! -f "$CRT_RUNTIME" ]; then
                        maint_log "[$(L '证书告警')] Nowhere TLS $(L '运行副本证书缺失:') ${CRT_RUNTIME}"
                        notify_send "Certificate Runtime Copy Missing" "Nowhere runtime certificate copy is missing (${CRT_RUNTIME})." || true
                    else
                        rdays="$(cert_expiry_days "$CRT_RUNTIME" 2>/dev/null || echo "")"
                        if [[ "$rdays" =~ ^-?[0-9]+$ ]] && [ "$rdays" -lt 14 ]; then
                            maint_log "[$(L '证书告警')] Nowhere TLS $(L '运行副本证书仅剩') ${rdays} $(L '天') (${CRT_RUNTIME})"
                            notify_send "Certificate Expiry Warning" "Nowhere TLS runtime certificate expires in ${rdays} days (${CRT_RUNTIME})." || true
                        fi
                        if [ -f "${CRT:-}" ] && ! cmp -s "$CRT" "$CRT_RUNTIME"; then
                            maint_log "[$(L '证书告警')] Nowhere TLS $(L '运行副本与源证书不一致，请检查同步:') ${CRT_RUNTIME}"
                            notify_send "Certificate Sync Drift" "Nowhere runtime certificate (${CRT_RUNTIME}) differs from source (${CRT})." || true
                        fi
                    fi
                fi
            fi
        ) || true
    fi
    if [ -x "$XRAY_BIN" ] && [ "$(xray_node_count)" -gt 0 ]; then
        while IFS= read -r tag; do
            (
                xray_node_load "$tag" || exit 0
                if [ "$N_TYPE" = "xhttp-tls" ] || { [ "$N_TYPE" = "xhttp-cdn" ] && [ "${N_ORIGIN:-tls}" != "plain" ]; }; then
                    if [ -f "${XRAY_CERT_DIR}/${tag}/fullchain.pem" ]; then
                        days="$(cert_expiry_days "${XRAY_CERT_DIR}/${tag}/fullchain.pem" 2>/dev/null || echo "")"
                        if [[ "$days" =~ ^-?[0-9]+$ ]] && [ "$days" -lt 14 ]; then
                            maint_log "[$(L '证书告警')] Xray [${tag}] $(L '证书仅剩') ${days} $(L '天')"
                            notify_send "Certificate Expiry Warning" "Xray [${tag}] certificate expires in ${days} days." || true
                        fi
                    else
                        maint_log "[$(L '证书告警')] Xray [${tag}] $(L '证书缺失:') ${XRAY_CERT_DIR}/${tag}/fullchain.pem"
                        notify_send "Certificate Missing Warning" "Xray [${tag}] certificate missing." || true
                    fi
                fi
            ) || true
        done < <(xray_node_tags)
    fi
    if caddy_installed && [ -d "${CADDY_DATA_DIR}/certificates" ]; then
        while IFS= read -r cfile; do
            [ -f "$cfile" ] || continue
            days="$(cert_expiry_days "$cfile" 2>/dev/null || echo "")"
            if [[ "$days" =~ ^-?[0-9]+$ ]] && [ "$days" -lt 14 ]; then
                maint_log "[$(L '证书告警')] Caddy $(L '证书仅剩') ${days} $(L '天') (${cfile})"
                notify_send "Certificate Expiry Warning" "Caddy certificate expires in ${days} days (${cfile})." || true
            fi
        done < <(find "${CADDY_DATA_DIR}/certificates" -type f -name '*.crt' 2>/dev/null || true)
    fi
    return 0
}

# 定时器每日调用：全程不提问
maint_daily() {
    local unit old_pin new_pin
    maint_load
    maint_lock 300 || return 0
    if [ "$MAINT_SCRIPT_AUTO" = "1" ] && [ "${ADAM_REEXEC:-0}" != "1" ]; then
        if script_self_update_auto; then
            # 换成新脚本继续跑后面的步骤，让新逻辑当天就生效（exec 前显式清理临时目录）
            _cleanup
            { exec 9>&-; } 2>/dev/null || true
            _MAINT_LOCK_PID=""
            _MAINT_LOCK_DIR=""
            ADAM_REEXEC=1 exec "$MANAGER_PATH" maintain
        fi
    fi
    if [ -x "$BIN_PATH" ] && [ "${MAINT_NOWHERE_AUTO:-0}" = "1" ]; then
        nowhere_autoupdate || true
    fi
    snell_load_state
    if [ -x "$SNELL_BIN" ] && [ "$SNELL_AUTO_UPDATE" = "1" ]; then
        snell_autoupdate || true
    fi
    xray_load_state
    if [ -x "$XRAY_BIN" ] && [ "$XRAY_AUTO_UPDATE" = "1" ]; then
        xray_autoupdate || true
    fi
    if [ -x "$REALM_BIN" ] && [ "${MAINT_REALM_AUTO:-0}" = "1" ]; then
        realm_autoupdate || true
    fi
    if [ -x "$CADDY_BIN" ] && [ "${MAINT_CADDY_AUTO:-0}" = "1" ]; then
        caddy_autoupdate || true
    fi
    if [ -x "$CF_TUNNEL_BIN" ] && [ "${MAINT_CF_TUNNEL_AUTO:-0}" = "1" ]; then
        cf_tunnel_autoupdate || true
    fi
    if [ -x "$XRAY_BIN" ]; then xray_sync_certs || true; xray_sync_reality_snis || true; fi
    nowhere_sync_cert_copy || true
    maint_check_cert_alerts || true
    reserved_ports_sync || true
    if [ "$MAINT_DAILY_RESTART" = "1" ]; then
        local -a runits=(snell)
        while IFS= read -r unit; do runits+=("snell-port@${unit}"); done < <(snell_extra_ports)
        runits+=(adam-xray nowhere adam-realm adam-caddy adam-cloudflared)
        for unit in "${runits[@]}"; do
            if systemctl is-active --quiet "$unit" 2>/dev/null; then
                old_pin=""
                [ "$unit" = "nowhere" ] && [ -f "$TLS_PIN_FILE" ] && old_pin="$(read_nowhere_pin)"
                if systemctl restart "$unit" >/dev/null 2>&1; then
                    maint_log "[$(L '每日重启')] ${unit} $(L '已重启')"
                else
                    maint_log "[$(L '每日重启')] ${unit} $(L '重启失败，请查看 journalctl -u') ${unit}"
                    notify_send "Daily Restart Failed: ${unit}" "Failed to restart ${unit} during daily maintenance." || true
                    continue
                fi
                # v8.6（BUG-15c）/ v8.8（H7）：重启 Nowhere 后清指纹缓存、刷指纹并在 tls=1 指纹变化时告警通知
                if [ "$unit" = "nowhere" ]; then
                    sleep 3
                    _CACHED_TLS_FP=""
                    save_current_pin >>"$MAINT_LOG" 2>&1 || true
                    new_pin="$(read_nowhere_pin)"
                    if [ -n "$new_pin" ] && [ "$new_pin" != "$old_pin" ]; then
                        maint_log "[$(L '每日重启')] Nowhere tls=1 $(L '指纹已变化，客户端需同步新指纹')"
                        notify_send "Nowhere TLS Pin Changed" "Daily restart rotated Nowhere tls=1 pin. Check ${TLS_PIN_FILE}." || true
                    fi
                fi
            fi
        done
    fi
    return 0
}

maint_timer_state() {
    if _systemd_available && systemctl is-active --quiet "$1" 2>/dev/null; then
        printf '%s' "${GREEN}$(L '运行中')${NC}"
    elif [ ! -d /run/systemd/system ] && [ -f /etc/cron.d/adam-maintain ]; then
        printf '%s' "${GREEN}cron${NC}"
    else
        printf '%s' "${YELLOW}$(L '未启用')${NC}"
    fi
}

maint_onoff() { if [ "$1" = "1" ]; then printf '%s' "${GREEN}$(L '开')${NC}"; else printf '%s' "${YELLOW}$(L '关')${NC}"; fi; }

maint_toggle() {   # maint_toggle 变量名
    local name="$1" cur
    maint_load
    cur="${!name}"
    if [ "$cur" = "1" ]; then printf -v "$name" '%s' "0"; else printf -v "$name" '%s' "1"; fi
    maint_save
    if [ "$name" = "MAINT_DAILY_RESTART" ] && [ "${!name}" = "1" ] && [ -f "$CONFIG_FILE" ]; then
        if grep -q '^TLS_MODE_VALUE="1"$' "$CONFIG_FILE" 2>/dev/null; then
            warn "$(L '提示：当前 Nowhere 使用 tls=1 临时自签证书，每日重启会导致客户端 pinned 指纹失效（建议迁移至 tls=2）')"
        fi
    fi
    if [ "$name" != "MAINT_SCRIPT_STRICT_SHA" ]; then
        maint_install_timers || return 1
    fi
    success "$(L '已切换，当前:') $([ "${!name}" = "1" ] && L '开' || L '关')"
    return 0
}

maint_toggle_snell() {
    snell_require || return 1
    snell_load_state
    if [ "$SNELL_AUTO_UPDATE" = "1" ]; then snell_disable_autoupdate; else snell_enable_autoupdate; fi
}

maint_toggle_xray() {
    xray_require || return 1
    xray_load_state
    if [ "$XRAY_AUTO_UPDATE" = "1" ]; then XRAY_AUTO_UPDATE="0"; else XRAY_AUTO_UPDATE="1"; fi
    xray_save_state
    if [ "$XRAY_AUTO_UPDATE" = "1" ]; then maint_install_timers || return 1; fi
    if [ "$XRAY_AUTO_UPDATE" = "1" ]; then
        success "$(L 'Xray 自动更新:') $(L '开')$(L '（')${XRAY_CHANNEL} $(L '通道')$(L '）')"
    else
        success "$(L 'Xray 自动更新:') $(L '关')"
    fi
    return 0
}

maint_run_now() {
    info "$(L '立即执行一次每日维护（脚本自更新 / Snell / Xray 更新检查）...')"
    # 子 shell 执行 maint_daily，避免自更新 exec 替换当前进程导致跳过保活巡检（H9）
    ( maint_daily )
    echo ""
    info "$(L '立即执行一次保活巡检...')"
    { exec 9>&-; } 2>/dev/null || true
    _MAINT_LOCK_PID=""
    maint_watchdog
    success "$(L '执行完毕')"
    return 0
}

# 辅助：AES-256-CBC PBKDF2 加密/解密（通过 fd:3 传口令，绝不进入命令行参数）
_backup_encrypt_file() {
    local src="$1" dst="$2" pass="$3"
    command -v openssl >/dev/null 2>&1 || return 1
    ( umask 077; openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -in "$src" -out "$dst" -pass fd:3 3<<<"$pass" 2>/dev/null )
}

_backup_decrypt_file() {
    local src="$1" dst="$2" pass="$3"
    command -v openssl >/dev/null 2>&1 || return 1
    ( umask 077; openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -in "$src" -out "$dst" -pass fd:3 3<<<"$pass" 2>/dev/null )
}

do_backup() {
    local want_enc=0 arg bdir ts dest pass="" pass2=""
    for arg in "$@"; do
        case "$arg" in --encrypt|-e) want_enc=1 ;; esac
    done
    step "$(L '备份全部配置')"
    divider
    maint_lock_manual || return 1
    bdir="${ADAM_BACKUP_DIR:-/root}"
    install -d -m 700 "$bdir" || error "$(L '无法创建备份目录：')${bdir}"
    local -a dirs=() excludes=(
        "--exclude=etc/letsencrypt/renewal-hooks"
        "--exclude=/etc/letsencrypt/renewal-hooks"
        "--exclude=etc/nowhere/cert-sync.sh"
        "--exclude=/etc/nowhere/cert-sync.sh"
    )
    ts="$(date +%Y%m%d-%H%M%S)"
    local d f
    for d in /etc/nowhere /etc/snell /etc/adam-xray /etc/adam-realm /etc/adam-caddy /etc/adam-cloudflared /etc/adam /etc/fail2ban/jail.d/adam-sshd.local /etc/cloudflare/credentials.ini /etc/letsencrypt; do
        [ -e "$d" ] && dirs+=("$d")
    done
    if [ -d "${CADDY_DATA_DIR:-/var/lib/adam-caddy}/certificates" ]; then
        dirs+=("${CADDY_DATA_DIR:-/var/lib/adam-caddy}/certificates")
    fi
    if [ -d "${ACME_HOME:-/root/.acme.sh}" ]; then
        while IFS= read -r f; do
            [ -f "$f" ] && dirs+=("$f")
        done < <(find "${ACME_HOME:-/root/.acme.sh}" -maxdepth 2 -type f \( -name '*.cer' -o -name '*.key' -o -name '*.pem' \) 2>/dev/null || true)
    fi
    [ "${#dirs[@]}" -gt 0 ] || { warn "$(L '没有找到可备份的配置目录')"; return 1; }
    if [ "$want_enc" = "0" ] && [ -n "${ADAM_BACKUP_PASSPHRASE:-}" ]; then
        want_enc=1
    elif [ "$want_enc" = "0" ] && [ -t 0 ]; then
        if confirm "$(L '使用 AES-256-CBC (PBKDF2) 加密备份文件（推荐用于异地/网盘存放）？')" n; then
            want_enc=1
        fi
    fi
    if [ "$want_enc" = "1" ]; then
        command -v openssl >/dev/null 2>&1 || error "$(L '未找到 openssl，无法加密备份')"
        if [ -n "${ADAM_BACKUP_PASSPHRASE:-}" ]; then
            pass="$ADAM_BACKUP_PASSPHRASE"
            [ "${#pass}" -ge 8 ] || error "$(L '加密口令过短（至少 8 位）')"
        else
            read -rsp "$(L '输入备份加密口令（至少 8 位）:') " pass || return 1; echo ""
            [ "${#pass}" -ge 8 ] || error "$(L '加密口令过短（至少 8 位）')"
            read -rsp "$(L '再次输入加密口令:') " pass2 || return 1; echo ""
            [ "$pass" = "$pass2" ] || error "$(L '两次输入的口令不一致')"
        fi
        dest="${bdir}/adam-backup-${ts}.tgz.enc"
        # v8.8（M5）：流式管道 tar | openssl 直接加密落盘，绝不写明文 backup.tgz 到临时目录
        (
            set -o pipefail
            umask 077
            tar -czf - "${excludes[@]}" "${dirs[@]}" 2>/dev/null \
                | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt -out "$dest" -pass fd:3 3<<<"$pass" 2>/dev/null
        ) || { rm -f "$dest"; error "$(L '备份打包或加密失败')"; }
        chmod 600 "$dest"
        { ls -1t "${bdir}"/adam-backup-*.tgz "${bdir}"/adam-backup-*.tgz.enc 2>/dev/null || true; } | tail -n +6 | tr '\n' '\0' | xargs -r -0 rm -f
        success "$(L '加密备份已保存：')${dest}$(L '（AES-256-CBC PBKDF2，只留最近 5 份）')"
        info "$(L '注意：请妥善牢记加密口令，遗忘后无法恢复；定时器单元文件不在备份中，异机恢复后需重装定时器（自动维护菜单 11）')"
        return 0
    fi
    dest="${bdir}/adam-backup-${ts}.tgz"
    # v8.6（BUG-10）：创建即 umask 077，消除 tar 写入与 chmod 600 之间的世界可读窗口
    ( umask 077; tar -czf "$dest" "${excludes[@]}" "${dirs[@]}" 2>/dev/null ) || error "$(L '打包失败')"
    chmod 600 "$dest"
    { ls -1t "${bdir}"/adam-backup-*.tgz "${bdir}"/adam-backup-*.tgz.enc 2>/dev/null || true; } | tail -n +6 | tr '\n' '\0' | xargs -r -0 rm -f
    success "$(L '备份已保存：')${dest}$(L '（只留最近 5 份）')"
    warn "$(L '备份含共享密钥与证书私钥，只能放本机，勿外发、勿传网盘')"
    info "$(L '注意：定时器单元文件不在备份中，异机恢复后需重装定时器（自动维护菜单 11）')"
    tar -tzf "$dest" 2>/dev/null | awk 'NR<=20' || true
}

# v8.8（C1 + C2）：解包前深度静态校验备份归档
# - 优先使用 Python tarfile 精确解析成员类型、mode（禁 SUID/SGID/sticky）、规范路径与符号链接目标；
# - 严格路径白名单：拒绝 etc/letsencrypt/renewal-hooks/*、etc/nowhere/cert-sync.sh、任意 *.sh、非 adam-sshd.local 的 fail2ban 文件；
# - 严格符号链接白名单：仅允许 ^etc/letsencrypt/live/[A-Za-z0-9._-]+/(fullchain|privkey|cert|chain)\.pem$ -> ^\.\./\.\./archive/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.pem$；
# - 解包前校验全部 .env、adam-sshd.local、renewal/*.conf、credentials.ini 的内容，阻断任何 root 命令注入或钩子劫持。
_restore_validate_archive() {
    local archive="$1" reason=""
    if command -v python3 >/dev/null 2>&1; then
        if ! reason="$(python3 - "$archive" 2>&1 << 'PYEOF'
import os
import re
import sys
import tarfile

archive = sys.argv[1]

SYM_SRC_RE = re.compile(r'^etc/letsencrypt/live/[A-Za-z0-9._-]+/(fullchain|privkey|cert|chain)\.pem$')
SYM_DST_RE = re.compile(r'^\.\./\.\./archive/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.pem$')

ALLOWED_DIRS = [
    re.compile(r'^etc/nowhere(/certs)?$'),
    re.compile(r'^etc/snell(/ports)?$'),
    re.compile(r'^etc/adam-xray(/(conf\.d|nodes|fwd|certs(/[A-Za-z0-9._-]+)?))?$'),
    re.compile(r'^etc/adam-realm(/(conf\.d|rules))?$'),
    re.compile(r'^etc/adam-caddy(/sites)?$'),
    re.compile(r'^etc/adam-cloudflared$'),
    re.compile(r'^etc/adam$'),
    re.compile(r'^etc/fail2ban(/jail\.d)?$'),
    re.compile(r'^etc/cloudflare$'),
    re.compile(r'^etc/letsencrypt(/(live(/[A-Za-z0-9._-]+)?|archive(/[A-Za-z0-9._-]+)?|renewal|accounts(/[A-Za-z0-9._@:+-]+)*|csr|keys))?$'),
    re.compile(r'^var/lib/adam-caddy(/certificates(/[A-Za-z0-9._@:+-]+)*)?$'),
    re.compile(r'^root/\.acme\.sh(/[A-Za-z0-9._-]+)?$'),
]

ALLOWED_FILES = [
    re.compile(r'^etc/nowhere/(nowhere\.env|egress\.env|role|version\.txt|prev-version\.txt|tls-pin\.txt|config\.txt|egress-config\.txt|\.install-draft\.env)$'),
    re.compile(r'^etc/nowhere/certs/[A-Za-z0-9._-]+\.pem$'),
    re.compile(r'^etc/snell/(snell-server\.conf|adam-snell\.env)$'),
    re.compile(r'^etc/snell/ports/[0-9]+\.conf$'),
    re.compile(r'^etc/adam-xray/(config\.json|state\.env|[A-Za-z0-9._-]+\.json)$'),
    re.compile(r'^etc/adam-xray/conf\.d/[A-Za-z0-9._-]+\.json$'),
    re.compile(r'^etc/adam-xray/(nodes|fwd)/[A-Za-z0-9._-]+\.env$'),
    re.compile(r'^etc/adam-xray/certs/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.pem$'),
    re.compile(r'^etc/adam-realm/(config\.toml|state\.env)$'),
    re.compile(r'^etc/adam-realm/conf\.d/[A-Za-z0-9._-]+\.toml$'),
    re.compile(r'^etc/adam-realm/rules/[A-Za-z0-9._-]+\.env$'),
    re.compile(r'^etc/adam-caddy/(Caddyfile|adam-caddy\.env)$'),
    re.compile(r'^etc/adam-caddy/sites/[A-Za-z0-9._-]+\.(env|caddy)$'),
    re.compile(r'^etc/adam-cloudflared/[A-Za-z0-9._-]+\.(env|yml|yaml|json)$'),
    re.compile(r'^etc/adam/(maintain\.env|notify\.env|lang)$'),
    re.compile(r'^etc/fail2ban/jail\.d/adam-sshd\.local$'),
    re.compile(r'^etc/cloudflare/credentials\.ini$'),
    re.compile(r'^etc/letsencrypt/live/[A-Za-z0-9._-]+/(fullchain\.pem|privkey\.pem|cert\.pem|chain\.pem|README)$'),
    re.compile(r'^etc/letsencrypt/archive/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.pem$'),
    re.compile(r'^etc/letsencrypt/renewal/[A-Za-z0-9._-]+\.conf$'),
    re.compile(r'^etc/letsencrypt/(accounts|csr|keys)/[A-Za-z0-9._@:+/-]+$'),
    re.compile(r'^var/lib/adam-caddy/certificates/[A-Za-z0-9._@:+/-]+$'),
    re.compile(r'^root/\.acme\.sh/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.(cer|key|pem)$'),
]

F2B_SAFE_KEYS = {"enabled", "port", "backend", "banaction", "bantime", "findtime", "maxretry", "ignoreip"}
F2B_SAFE_VAL_RE = re.compile(r'^[A-Za-z0-9_.,:/\[\]= -]+$')
RENEWAL_HOOK_RE = re.compile(r'^\s*(pre_hook|post_hook|deploy_hook|renew_hook|manual_auth_hook|manual_cleanup_hook)\s*=', re.I)
CF_CRED_RE = re.compile(r'^\s*dns_cloudflare_(api_token|email|api_key)\s*=\s*[A-Za-z0-9._@+-]+\s*$')

def fail(msg):
    sys.stderr.write(msg + "\n")
    sys.exit(1)

def has_ctrl(s):
    return any(ord(c) < 32 or ord(c) == 127 for c in s)

def dq_inner_valid(val):
    i = 0
    n = len(val)
    while i < n:
        c = val[i]
        if c == '\\':
            if i + 1 >= n:
                return False
            nxt = val[i + 1]
            if nxt in ('\\', '"', '$', '`'):
                i += 2
                continue
            return False
        if c in ('$', '`', '"'):
            return False
        if ord(c) < 32 and c != '\t':
            return False
        i += 1
    return True

def validate_env_content(norm, data):
    if len(data) > 1024 * 1024 or b'\x00' in data:
        fail(f"invalid env file (binary or oversized): {norm}")
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        fail(f"invalid utf-8 in env file: {norm}")
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.rstrip('\r')
        if not line or line.startswith('#'):
            continue
        if '=' not in line:
            fail(f"invalid env syntax in {norm}:{lineno}")
        k, r = line.split('=', 1)
        if not re.match(r'^[A-Z][A-Z0-9_]+$', k):
            fail(f"invalid env key in {norm}:{lineno}: {k}")
        if not (len(r) >= 2 and r[0] == '"' and r[-1] == '"'):
            fail(f"unquoted env value in {norm}:{lineno}")
        if not dq_inner_valid(r[1:-1]):
            fail(f"unsafe shell metacharacter in {norm}:{lineno}")

def validate_f2b_jail(norm, data):
    if len(data) > 65536 or b'\x00' in data:
        fail(f"invalid fail2ban jail file: {norm}")
    text = data.decode('utf-8', errors='strict')
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith('#') or line.startswith(';'):
            continue
        if line == '[sshd]':
            continue
        if line.startswith('['):
            fail(f"forbidden section in {norm}:{lineno}: {line}")
        if '=' not in line:
            fail(f"invalid line in {norm}:{lineno}")
        k, v = line.split('=', 1)
        k = k.strip().lower()
        v = v.strip()
        if k not in F2B_SAFE_KEYS:
            fail(f"forbidden fail2ban directive in {norm}:{lineno}: {k}")
        if not F2B_SAFE_VAL_RE.match(v) or '$(' in v or '`' in v:
            fail(f"unsafe fail2ban value in {norm}:{lineno}: {k}")

try:
    tf = tarfile.open(archive, "r:gz")
except Exception as exc:
    fail(f"corrupt tar.gz archive: {exc}")

with tf:
    for m in tf.getmembers():
        raw = m.name
        if not raw or has_ctrl(raw):
            fail(f"control character or empty path in archive: {raw!r}")
        if "//" in raw or "/./" in raw or raw == "." or raw.startswith("./") or raw.endswith("/."):
            fail(f"non-canonical path in archive: {raw}")
        if (m.mode & 0o7000) != 0:
            fail(f"special permission bits (SUID/SGID/sticky) forbidden: {raw} ({oct(m.mode)})")
        norm = raw[1:] if raw.startswith("/") else raw
        if m.isdir() and norm.endswith("/"):
            norm = norm[:-1]
        if not norm or norm.startswith("/"):
            fail(f"illegal leading slash or empty path: {raw}")
        parts = norm.split("/")
        if any(p in ("", ".", "..") or ".." in p for p in parts):
            fail(f"path traversal component forbidden: {raw}")

        if m.islnk() or m.isdev() or m.ischr() or m.isblk() or m.isfifo():
            fail(f"unsafe archive member type (hardlink/device/fifo): {raw}")
        if m.issym():
            dst = m.linkname
            if not dst or has_ctrl(dst) or "//" in dst or "/./" in dst or dst.startswith("/"):
                fail(f"unsafe symlink target: {raw} -> {dst}")
            if norm == "etc/nowhere/certs/active" and re.fullmatch(r"\.pair\.[A-Za-z0-9]{6}", dst):
                continue
            if not SYM_SRC_RE.match(norm):
                fail(f"disallowed symlink source path: {raw}")
            if not SYM_DST_RE.match(dst):
                fail(f"disallowed symlink target path: {raw} -> {dst}")
            tparts = dst.split("/")
            if len(tparts) != 5 or any(p in ("", ".", "..") or ".." in p for p in tparts[3:]):
                fail(f"traversal in symlink target: {raw} -> {dst}")
            continue
        if m.isdir():
            if not any(rx.match(norm) for rx in ALLOWED_DIRS):
                fail(f"disallowed directory in archive: {raw}")
            continue
        if not m.isfile():
            fail(f"unsupported archive member type: {raw}")

        if norm.endswith(".sh") or norm == "etc/nowhere/cert-sync.sh" or norm.startswith("etc/letsencrypt/renewal-hooks"):
            fail(f"executable script or renewal-hook forbidden in archive: {raw}")
        if not any(rx.match(norm) for rx in ALLOWED_FILES):
            fail(f"disallowed file path in archive: {raw}")

        fobj = tf.extractfile(m)
        data = fobj.read() if fobj is not None else b""
        if norm.endswith(".env"):
            validate_env_content(norm, data)
        elif norm == "etc/fail2ban/jail.d/adam-sshd.local":
            validate_f2b_jail(norm, data)
        elif norm.startswith("etc/letsencrypt/renewal/") and norm.endswith(".conf"):
            text = data.decode('utf-8', errors='replace')
            for lineno, line in enumerate(text.splitlines(), 1):
                if RENEWAL_HOOK_RE.match(line):
                    fail(f"forbidden renewal hook directive in {norm}:{lineno}")
        elif norm == "etc/cloudflare/credentials.ini":
            text = data.decode('utf-8', errors='strict')
            for lineno, raw_line in enumerate(text.splitlines(), 1):
                line = raw_line.strip()
                if not line or line.startswith('#'):
                    continue
                if not CF_CRED_RE.match(line):
                    fail(f"invalid cloudflare credentials line in {norm}:{lineno}")
        elif norm == "etc/adam/lang":
            val = data.decode('utf-8', errors='replace').strip().lower()
            if val not in ("zh", "en"):
                fail(f"invalid lang file value: {val!r}")
        elif norm == "etc/nowhere/role":
            val = data.decode('utf-8', errors='replace').strip().lower()
            if val not in ("portal", "egress"):
                fail(f"invalid role file value: {val!r}")
PYEOF
)"; then
            warn "$(L '备份归档安全校验未通过，已中止恢复：')${reason}"
            return 1
        fi
        return 0
    fi
    # 无 python3 时的纯 Bash 严格降级校验（同样阻断 SUID、//、/./、-> 伪造、脚本/钩子和恶意 env）
    local tvline mode perms link_src link_dst m norm
    local sym_src_re='^etc/letsencrypt/live/[A-Za-z0-9._-]+/(fullchain|privkey|cert|chain)\.pem$'
    local sym_dst_re='^\.\./\.\./archive/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.pem$'
    while IFS= read -r tvline; do
        [ -n "$tvline" ] || continue
        perms="${tvline%% *}"
        mode="${perms:0:1}"
        case "$perms" in *[sStT]*) warn "$(L '备份文件包含 SUID/SGID/sticky 特殊权限，已中止'): $tvline"; return 1 ;; esac
        case "$mode" in
            h|b|c|s|p) warn "$(L '备份文件包含不安全的链接或设备节点，已中止'): $tvline"; return 1 ;;
            l)
                # 含多次 " -> " 即判为文件名注入攻击
                local _rest="${tvline#* -> }"
                if [[ "$_rest" == *" -> "* ]]; then
                    warn "$(L '备份文件包含伪造符号链接，已中止'): $tvline"; return 1
                fi
                link_dst="$_rest"
                link_src="${tvline% -> *}"
                link_src="${link_src##* }"
                link_src="${link_src#/}"
                case "$link_src" in *"//"*|*"/./"*|*".."*|./*) warn "$(L '备份文件包含越界符号链接，已中止'): $tvline"; return 1 ;; esac
                case "$link_dst" in *"//"*|*"/./"*|/*) warn "$(L '备份文件包含越界符号链接，已中止'): $tvline"; return 1 ;; esac
                if [ "$link_src" = etc/nowhere/certs/active ] && [[ "$link_dst" =~ ^\.pair\.[A-Za-z0-9]{6}$ ]]; then continue; fi
                if [[ ! "$link_src" =~ $sym_src_re ]] || [[ ! "$link_dst" =~ $sym_dst_re ]]; then
                    warn "$(L '备份文件包含不允许的符号链接，已中止'): $tvline"; return 1
                fi
                local _ldom="${link_dst#../../archive/}"
                case "$_ldom" in *".."*) warn "$(L '备份文件包含越界符号链接，已中止'): $tvline"; return 1 ;; esac
                ;;
        esac
    done < <(tar -tvzf "$archive" 2>/dev/null || true)
    while IFS= read -r m; do
        [ -n "$m" ] || continue
        case "$m" in
            *".."*|*"//"*|*"/./"*|./*|*".sh"|*"renewal-hooks"*|*"cert-sync.sh"*)
                warn "$(L '备份文件包含禁止路径或脚本，已中止'): $m"; return 1 ;;
        esac
        norm="${m#/}"; norm="${norm%/}"
        case "$norm" in
            etc/fail2ban/jail.d|etc/fail2ban/jail.d/adam-sshd.local) ;;
            etc/fail2ban/*) warn "$(L '备份文件包含非法路径，已中止'): $m"; return 1 ;;
            etc/nowhere|etc/nowhere/*|etc/snell|etc/snell/*|etc/adam-realm|etc/adam-realm/*|etc/adam-caddy|etc/adam-caddy/*|etc/adam-cloudflared|etc/adam-cloudflared/*|etc/adam-xray|etc/adam-xray/*|etc/adam|etc/adam/*|etc/cloudflare|etc/cloudflare/*|etc/letsencrypt|etc/letsencrypt/*|var/lib/adam-caddy|var/lib/adam-caddy/certificates|var/lib/adam-caddy/certificates/*|root/.acme.sh|root/.acme.sh/*/*.cer|root/.acme.sh/*/*.key|root/.acme.sh/*/*.pem) ;;
            *) warn "$(L '备份文件包含非法路径，已中止'): $m"; return 1 ;;
        esac
        if [[ "$norm" == *.env ]]; then
            local _etmp=""
            make_workdir || { warn "$(L '无法创建临时校验目录')"; return 1; }
            _etmp="${WORKDIR}/check.env"
            tar -xzOf "$archive" "$m" > "$_etmp" 2>/dev/null || { warn "$(L '无法读取备份中的 env 文件'): $m"; return 1; }
            nowhere_env_safe "$_etmp" || { rm -f "$_etmp"; warn "$(L '备份中的配置文件包含不安全内容，已中止'): $m"; return 1; }
            rm -f "$_etmp"
        elif [ "$norm" = "etc/fail2ban/jail.d/adam-sshd.local" ]; then
            if tar -xzOf "$archive" "$m" 2>/dev/null | grep -Eiq '(^[[:space:]]*action|^[[:space:]]*filter|^[[:space:]]*logpath|\$\(|`|;|\||&)'; then
                warn "$(L '备份中的 Fail2ban 配置包含禁止指令，已中止'): $m"; return 1
            fi
        elif [[ "$norm" == etc/letsencrypt/renewal/*.conf ]]; then
            if tar -xzOf "$archive" "$m" 2>/dev/null | grep -Eiq '^[[:space:]]*(pre_hook|post_hook|deploy_hook|renew_hook|manual_auth_hook|manual_cleanup_hook)[[:space:]]*='; then
                warn "$(L '备份中的续期配置包含禁止钩子指令，已中止'): $m"; return 1
            fi
        fi
    done < <(tar -tzf "$archive" 2>/dev/null || true)
    return 0
}

do_restore() {
    local file="${1:-}" work_tgz="" is_enc=0 magic="" pass=""
    step "$(L '恢复配置')"
    divider
    if [ -z "$file" ]; then
        read -rp "$(L '备份文件路径（/root/adam-backup-')*$(L '.tgz 或 .tgz.enc）:') " file || { [ -n "$file" ] || return 1; }
    fi
    [ -f "$file" ] || error "$(L '找不到备份文件：')${file}"
    magic="$(od -An -tx1 -N 8 "$file" 2>/dev/null | tr -d ' \t\r\n' || true)"
    if [[ "$file" == *.enc ]] || [ "$magic" = "53616c7465645f5f" ]; then
        is_enc=1
    fi
    if [ "$is_enc" = "1" ]; then
        command -v openssl >/dev/null 2>&1 || error "$(L '未找到 openssl，无法解密备份')"
        if [ -n "${ADAM_BACKUP_PASSPHRASE:-}" ]; then
            pass="$ADAM_BACKUP_PASSPHRASE"
        else
            read -rsp "$(L '输入备份解密口令:') " pass || return 1; echo ""
        fi
        make_workdir || return 1
        work_tgz="${WORKDIR}/restore.tgz"
        _backup_decrypt_file "$file" "$work_tgz" "$pass" || error "$(L '解密失败（口令错误或文件损坏）')"
        chmod 600 "$work_tgz"
    else
        work_tgz="$file"
    fi
    tar -tzf "$work_tgz" >/dev/null 2>&1 || error "$(L '备份文件损坏或不是有效的 tgz')"
    # v8.8（C1 + C2）：先执行完整归档静态与内容安全校验，任何非法成员/符号链接/注入载荷均在解包前拒绝
    _restore_validate_archive "$work_tgz" || error "$(L '备份归档安全校验未通过，已中止恢复：')${work_tgz}"
    local bak_role="" cur_role=""
    bak_role="$(tar -xzOf "$work_tgz" etc/nowhere/role 2>/dev/null | tr -d ' \r\n' || true)"
    if [ -z "$bak_role" ]; then bak_role="$(tar -xzOf "$work_tgz" /etc/nowhere/role 2>/dev/null | tr -d ' \r\n' || true)"; fi
    cur_role="$(current_role)"
    if [ -n "$bak_role" ] && [ "$cur_role" != "none" ] && [ "$bak_role" != "$cur_role" ]; then error "$(L '备份内的角色与本机角色不一致，已中止恢复')"; fi
    tar -tzf "$work_tgz" 2>/dev/null | awk 'NR<=20' || true
    warn "$(L '恢复会覆盖 /etc/nowhere、/etc/snell、/etc/adam-xray、/etc/adam-realm、/etc/adam-caddy、/etc/adam-cloudflared 等现有配置，并重启已启用的服务')"
    confirm "$(L '确认从') ${file} $(L '恢复？')" n dangerous || { info "$(L '已取消')"; return 0; }
    maint_lock_manual || return 1
    local u sp
    if _systemd_available; then
        for u in nowhere snell adam-xray adam-realm adam-caddy adam-cloudflared; do
            systemctl is-active --quiet "$u" 2>/dev/null && systemctl stop "$u" >/dev/null 2>&1 || true
        done
        while IFS= read -r sp; do
            [ -n "$sp" ] || continue
            systemctl is-active --quiet "snell-port@${sp}" 2>/dev/null && systemctl stop "snell-port@${sp}" >/dev/null 2>&1 || true
        done < <(snell_extra_ports 2>/dev/null || true)
    fi
    # v8.8（C1）：同时传入 --no-same-owner --no-same-permissions，绝不还原归档中的 SUID/过宽权限
    ( umask 077; tar -xzf "$work_tgz" --no-same-owner --no-same-permissions -C / ) || error "$(L '解包失败，现有配置可能已不完整，请检查')"
    # v8.8（C1/M5）：先确保全部系统服务用户存在，再收敛权限，防止异机恢复 chown 失败
    [ -d "$CONFIG_DIR" ] && setup_nowhere_user >/dev/null 2>&1 || true
    [ -d "$SNELL_DIR" ] && snell_ensure_user >/dev/null 2>&1 || true
    [ -d "$XRAY_CONF_DIR" ] && xray_ensure_user >/dev/null 2>&1 || true
    [ -d "$REALM_DIR" ] && realm_ensure_user >/dev/null 2>&1 || true
    [ -d "$CADDY_DIR" ] && caddy_ensure_user >/dev/null 2>&1 || true
    [ -d "$CF_TUNNEL_DIR" ] && cf_tunnel_ensure_user >/dev/null 2>&1 || true
    [ -d "$CONFIG_DIR" ] && nowhere_fix_perms || true
    [ -d "$SNELL_DIR" ] && snell_fix_perms || true
    [ -d "$XRAY_CONF_DIR" ] && xray_fix_perms || true
    [ -d "$REALM_DIR" ] && realm_fix_perms || true
    [ -d "$CADDY_DIR" ] && caddy_fix_perms || true
    [ -d "$CF_TUNNEL_DIR" ] && cf_tunnel_fix_perms || true
    [ -f "$MAINT_ENV" ] && chmod 600 "$MAINT_ENV" 2>/dev/null || true
    [ -f "$NOTIFY_ENV" ] && chmod 600 "$NOTIFY_ENV" 2>/dev/null || true
    [ -f /etc/cloudflare/credentials.ini ] && chmod 600 /etc/cloudflare/credentials.ini 2>/dev/null || true
    # 重新生成可信的证书同步脚本与续期钩子，并同步运行证书副本
    if [ -f "$CONFIG_FILE" ] && [ "$(current_role)" = "portal" ]; then
        (
            load_saved_config 2>/dev/null || exit 0
            if [ "${TLS_MODE:-}" = "2" ]; then
                sync_portal_cert_copy 2>/dev/null || true
                if [ "${CERT_METHOD:-}" = "letsencrypt-http" ] || [ "${CERT_METHOD:-}" = "cloudflare-dns" ]; then
                    setup_certbot_renewal 2>/dev/null || true
                elif [ "${CERT_METHOD:-}" = "acmesh-dns" ]; then
                    setup_acmesh_renewal 2>/dev/null || true
                fi
            fi
        ) || true
    fi
    if [ -x "$XRAY_BIN" ]; then
        xray_sync_certs >/dev/null 2>&1 || true
    fi
    if _systemd_available; then
        # 异机恢复：二进制在位但 unit 缺失时为全部组件自动补齐 unit
        if [ -x "$BIN_PATH" ] && [ ! -f "$SERVICE_FILE" ] && [ -f "$CONFIG_FILE" ]; then
            _nowhere_repair_core quiet >/dev/null 2>&1 || warn "$(L 'Nowhere 服务恢复后重载失败，请检查日志')"
        fi
        if [ -x "$SNELL_BIN" ] && [ ! -f "$SNELL_SERVICE" ] && [ -f "$SNELL_CONF" ]; then
            snell_write_service >/dev/null 2>&1 || true
        fi
        if [ -x "$XRAY_BIN" ] && [ ! -f "$XRAY_SERVICE" ] && [ -f "$XRAY_BASE_CONF" ]; then
            xray_write_service >/dev/null 2>&1 || true
        fi
        systemctl daemon-reload
        for u in nowhere snell adam-xray adam-realm adam-caddy adam-cloudflared; do
            if systemctl is-enabled --quiet "$u" 2>/dev/null; then
                systemctl restart "$u" >/dev/null 2>&1 || warn "${u} $(L '重启失败，请看 journalctl -u') ${u}"
            fi
        done
        if [ -f "$CONFIG_FILE" ] && [ "$(current_role)" = "portal" ]; then
            _CACHED_TLS_FP=""
            save_current_pin >/dev/null 2>&1 || true
        fi
        snell_sync_extras_after_restore || true
        if realm_installed && [ "$(realm_enabled_count)" -gt 0 ]; then
            [ -f "$REALM_SERVICE" ] || realm_write_service
            realm_reload_service >/dev/null 2>&1 || warn "$(L 'Realm 服务恢复后重载失败，请检查日志')"
        fi
        if caddy_installed && [ "$(caddy_enabled_count)" -gt 0 ]; then
            [ -f "$CADDY_SERVICE" ] || caddy_write_service
            caddy_reload_service >/dev/null 2>&1 || warn "$(L 'Caddy 服务恢复后重载失败，请检查日志')"
        fi
        if cf_tunnel_installed && [ -s "$CF_TUNNEL_ENV" ]; then
            [ -f "$CF_TUNNEL_SERVICE" ] || cf_tunnel_write_service
            systemctl daemon-reload
            systemctl enable --now adam-cloudflared >/dev/null 2>&1 || warn "$(L 'cloudflared 服务恢复后启动失败，请检查日志')"
        fi
        if f2b_installed; then systemctl restart fail2ban 2>/dev/null || true; fi
    else
        warn "$(L '当前为非 systemd 环境，已恢复配置与权限，请手动重启相关服务')"
    fi
    reserved_ports_sync || true
    fw_sync_managed >/dev/null 2>&1 || true
    success "$(L '恢复完成（已重启启用的服务）')"
}

# _doctor_check_perm PATH MODE_CLASS [QUIET]
# v8.8（M5）：检查过宽权限、SUID/SGID/sticky（07000）、意外符号链接及（root 下）属主非 root
_doctor_check_perm() {
    local p="$1" cls="${2:-strict}" quiet="${3:-}" mode dec bad=0 uid=""
    if [ -L "$p" ]; then
        if [ "$quiet" != "quiet" ]; then
            warn "$(L '敏感路径为异常符号链接:') ${p}"
        fi
        return 1
    fi
    [ -e "$p" ] || return 0
    mode="$(stat -c '%a' "$p" 2>/dev/null || true)"
    [[ "$mode" =~ ^[0-7]{3,4}$ ]] || return 0
    dec=$((8#$mode))
    if [ $((dec & 07000)) -ne 0 ]; then bad=1; fi
    if [ "$cls" = "strict" ]; then
        # 仅限属主（0600/0700）：组或其他用户有任何位即告警
        if [ $((dec & 077)) -ne 0 ]; then bad=1; fi
    else
        # 属主+只读组（0640/0750）：组写或任何其他用户位即告警
        if [ $((dec & 027)) -ne 0 ]; then bad=1; fi
    fi
    if [ "${EUID:-$(id -u)}" -eq 0 ] && [ "$p" != "$CADDY_DATA_DIR" ]; then
        uid="$(stat -c '%u' "$p" 2>/dev/null || echo 0)"
        if [ "$uid" != "0" ]; then bad=1; fi
    fi
    if [ "$bad" = "1" ]; then
        if [ "$quiet" != "quiet" ]; then
            warn "$(L '敏感文件权限或属主异常:') ${p} (${mode}) — $(L '建议执行 adam repair 收敛权限')"
        fi
        return 1
    fi
    return 0
}

_svc_state_plain() {
    local u="$1" inst="${2:-0}"
    if _systemd_available && systemctl is-active --quiet "$u" 2>/dev/null; then printf 'active';
    elif [ -f "/etc/systemd/system/${u}.service" ]; then printf 'inactive';
    elif [ "$inst" = "1" ]; then printf 'unconfigured';
    else printf 'not-installed'; fi
}

_doctor_json() {
    local host ntp_rc=0 ntp_st="unknown" disk_mb fw_st="not-installed" _pf
    local -a perm_list=()
    host="$(hostname -s 2>/dev/null || echo 'unknown')"
    check_ntp_sync || ntp_rc=$?
    case "$ntp_rc" in 0) ntp_st="synced" ;; 1) ntp_st="unsynced" ;; *) ntp_st="unknown" ;; esac
    disk_mb="$(df -Pm / 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)"
    [[ "$disk_mb" =~ ^[0-9]+$ ]] || disk_mb=0
    if command -v ufw >/dev/null 2>&1; then
        fw_st="$(LC_ALL=C ufw status 2>/dev/null | awk 'NR==1 {print $2}' || true)"
        [ -n "$fw_st" ] || fw_st="unknown"
    fi
    for _pf in "$CONFIG_FILE" "$EGRESS_CONFIG_FILE" "$TLS_PIN_FILE" "${CONFIG_DIR}/config.txt" "$EGRESS_CONFIG_TXT" "$INSTALL_DRAFT_FILE" "$SNELL_STATE_FILE" "$XRAY_NODE_DIR" "$XRAY_FWD_DIR" "$XRAY_STATE_FILE" "$REALM_RULE_DIR" "$CADDY_DATA_DIR" "$CADDY_STATE_FILE" "$CF_TUNNEL_DIR" "$CF_TUNNEL_ENV" "$MAINT_ENV" "$NOTIFY_ENV" "$MAINT_LOG" /etc/cloudflare/credentials.ini; do
        _doctor_check_perm "$_pf" strict quiet || perm_list+=("$_pf")
    done
    for _pf in "$CONFIG_DIR" "${CONFIG_DIR}/certs" "$SNELL_DIR" "$SNELL_CONF" "$SNELL_PORTS_DIR" "$XRAY_CONF_DIR" "$XRAY_CONF_D" "$XRAY_CERT_DIR" "$REALM_DIR" "$REALM_CONF_D" "$CADDY_DIR" "$CADDY_SITES_DIR" "$CADDY_FILE"; do
        _doctor_check_perm "$_pf" group_ro quiet || perm_list+=("$_pf")
    done
    for _pf in "$SNELL_PORTS_DIR"/*.conf "$XRAY_NODE_DIR"/*.env "$XRAY_FWD_DIR"/*.env "$REALM_RULE_DIR"/*.env "$CADDY_SITES_DIR"/*.env "${CONFIG_DIR}/certs"/*.pem "${CONFIG_DIR}/certs/active"/*.pem; do
        [ -e "$_pf" ] || [ -L "$_pf" ] || continue
        case "$_pf" in
            *.conf|*.pem) _doctor_check_perm "$_pf" group_ro quiet || perm_list+=("$_pf") ;;
            *)            _doctor_check_perm "$_pf" strict   quiet || perm_list+=("$_pf") ;;
        esac
    done
    local perm_json="" p_item
    for p_item in "${perm_list[@]}"; do
        perm_json="${perm_json:+${perm_json}, }\"$(_json_escape "$p_item")\""
    done
    local wd_st="inactive" mt_st="inactive"
    if _systemd_available; then
        systemctl is-active --quiet adam-watchdog.timer 2>/dev/null && wd_st="active"
        systemctl is-active --quiet adam-maintain.timer 2>/dev/null && mt_st="active"
    elif [ -f /etc/cron.d/adam-maintain ]; then
        wd_st="cron"; mt_st="cron"
    fi
    local nw_i=0 sn_i=0 xr_i=0 rm_i=0 cd_i=0 cf_i=0
    [ -x "$BIN_PATH" ] && nw_i=1
    [ -x "$SNELL_BIN" ] && sn_i=1
    [ -x "$XRAY_BIN" ] && xr_i=1
    realm_installed && rm_i=1
    caddy_installed && cd_i=1
    cf_tunnel_installed && cf_i=1
    cat << JEOF
{
  "script_version": "$(_json_escape "$SCRIPT_VERSION")",
  "target_nw_version": "$(_json_escape "$TARGET_NW_VERSION")",
  "hostname": "$(_json_escape "$host")",
  "lang": "$(_json_escape "$ADAM_LANG")",
  "ntp_sync": "${ntp_st}",
  "disk_avail_mb": ${disk_mb},
  "firewall": "$(_json_escape "$fw_st")",
  "timers": {
    "watchdog": "${wd_st}",
    "maintain": "${mt_st}"
  },
  "services": {
    "nowhere": { "installed": $([ "$nw_i" = "1" ] && echo true || echo false), "role": "$(_json_escape "$(current_role)")", "state": "$(_svc_state_plain nowhere "$nw_i")" },
    "snell": { "installed": $([ "$sn_i" = "1" ] && echo true || echo false), "state": "$(_svc_state_plain snell "$sn_i")" },
    "xray": { "installed": $([ "$xr_i" = "1" ] && echo true || echo false), "nodes": $(xray_node_count), "state": "$(_svc_state_plain adam-xray "$xr_i")" },
    "realm": { "installed": $([ "$rm_i" = "1" ] && echo true || echo false), "state": "$(_svc_state_plain adam-realm "$rm_i")" },
    "caddy": { "installed": $([ "$cd_i" = "1" ] && echo true || echo false), "state": "$(_svc_state_plain adam-caddy "$cd_i")" },
    "cloudflared": { "installed": $([ "$cf_i" = "1" ] && echo true || echo false), "state": "$(_svc_state_plain adam-cloudflared "$cf_i")" }
  },
  "perm_issue_count": ${#perm_list[@]},
  "perm_issues": [${perm_json}]
}
JEOF
}

_doctor_ss_managed() {
    local proto="$1" flag out mports p lines=""
    case "$proto" in tcp) flag="-tlnp" ;; udp) flag="-ulnp" ;; *) return 1 ;; esac
    out="$(ss "$flag" 2>/dev/null | grep -E 'nowhere|snell|xray|realm|caddy' || true)"
    if [ -n "$out" ]; then
        printf '%s\n' "$out"
        return 0
    fi
    # 容器或 hidepid=2 环境下 ss -p 不显示进程名，回退按已配置托管端口精确匹配
    mports="$(managed_ports 2>/dev/null | awk -F/ -v pr="$proto" '$2 == pr && $1 ~ /^[0-9]+$/ {print $1}' | sort -un || true)"
    if [ -n "$mports" ]; then
        while IFS= read -r p; do
            [ -n "$p" ] || continue
            out="$(ss_port_lines "$proto" "$p" || true)"
            [ -n "$out" ] && lines="${lines:+${lines}$'\n'}${out}"
        done <<< "$mports"
        if [ -n "$lines" ]; then
            printf '%s\n' "$lines" | awk '!seen[$0]++'
            return 0
        fi
    fi
    return 1
}

do_doctor() {
    if [ "${1:-}" = "--json" ] || [ "${1:-}" = "-j" ]; then
        _doctor_json
        return 0
    fi
    step "$(L '一键诊断（只读，不改任何配置）')"
    divider
    echo "  $(L '管理脚本 :') ${SCRIPT_VERSION}$(L '（适配 Nowhere') ${TARGET_NW_VERSION}$(L '） 语言：')${ADAM_LANG}"
    local nw_v xr_v
    if [ -x "$BIN_PATH" ]; then
        nw_v="$(read_installed_version)"
        [ -n "$nw_v" ] || nw_v="$("$BIN_PATH" --version 2>&1 | awk 'NR==1 {print $1}' || true)"
    else
        nw_v="$(L '未安装')"
    fi
    if [ -x "$XRAY_BIN" ]; then
        xr_v="$(xray_installed_version)"
        [ -n "$xr_v" ] || xr_v="$("$XRAY_BIN" version 2>&1 | awk 'NR==1 {print $2}' || true)"
    else
        xr_v="$(L '未安装')"
    fi
    echo "  Nowhere  : ${nw_v} $(L '· 角色') $(current_role) · $(svc_state nowhere)"
    echo "  Snell    : $([ -x "$SNELL_BIN" ] && { snell_installed_version; } || echo "$(L '未安装')") · $(svc_state snell)"
    echo "  Xray     : ${xr_v} · $(svc_state adam-xray)"
    echo "  Realm    : $(realm_state_text)"
    echo "  $(L '域名反代') : $(proxy_state_text)"
    if [ -x /usr/local/bin/adam ] && [ -x "$MANAGER_PATH" ]; then info "$(L '快捷命令 adam：正常（指向') ${MANAGER_PATH}$(L '）')"; else warn "$(L '快捷命令 adam 不可用：请执行') ${MANAGER_PATH} shortcuts $(L '或重新运行安装脚本')"; fi
    echo "  $(L '保活巡检 :') $(maint_timer_state adam-watchdog.timer)    $(L '每日维护 :') $(maint_timer_state adam-maintain.timer)"
    local _ntp_rc=0
    check_ntp_sync || _ntp_rc=$?
    case "$_ntp_rc" in
        0) echo -e "  $(L '时钟同步 :') ${GREEN}NTP $(L '已同步')${NC}" ;;
        1) warn "$(L '系统时钟未 NTP 同步！Xray REALITY maxTimeDiff 仅容忍 ±60s，建议开启 timedatectl set-ntp true')" ;;
        *) echo "  $(L '时钟同步 :') $(L '未知（容器/精简环境）')" ;;
    esac
    echo ""
    info "$(L '监听端口（ss）：')"
    if command -v ss >/dev/null 2>&1; then
        _doctor_ss_managed tcp || echo "  $(L '（无 Nowhere/Snell/Xray/Realm/Caddy 的 TCP 监听）')"
        _doctor_ss_managed udp || echo "  $(L '（无 Nowhere/Snell/Xray/Realm/Caddy 的 UDP 监听）')"
    else
        warn "$(L 'ss 工具缺失，无法列出监听端口（请安装 iproute2）')"
    fi
    echo ""
    if [ -f "$CONFIG_FILE" ] && [ "$(current_role)" = "portal" ]; then
        (
            load_saved_config 2>/dev/null || exit 0
            if [ "${TLS_MODE:-}" = "2" ] && [ -n "${CRT:-}" ]; then
                local days rdays
                days="$(cert_expiry_days "$CRT" 2>/dev/null || echo "")"
                if [ -n "$days" ]; then
                    [ "$days" -lt 0 ] && warn "$(L '证书已过期') $((-days)) $(L '天') (${CRT})" || info "$(L '证书剩余约') ${days} $(L '天') (${CRT})"
                else
                    warn "$(L '证书文件无法读取：')${CRT}"
                fi
                if [ -n "${CRT_RUNTIME:-}" ] && [ "$CRT_RUNTIME" != "$CRT" ]; then
                    if [ ! -f "$CRT_RUNTIME" ]; then
                        warn "$(L '运行证书副本缺失：')${CRT_RUNTIME}"
                    else
                        rdays="$(cert_expiry_days "$CRT_RUNTIME" 2>/dev/null || echo "")"
                        if [ -n "$rdays" ]; then
                            [ "$rdays" -lt 0 ] && warn "$(L '运行证书副本已过期') $((-rdays)) $(L '天') (${CRT_RUNTIME})" || info "$(L '运行证书副本剩余约') ${rdays} $(L '天') (${CRT_RUNTIME})"
                        fi
                        if [ -f "$CRT" ] && ! cmp -s "$CRT" "$CRT_RUNTIME"; then
                            warn "$(L '运行证书副本与源证书不一致，建议执行 adam repair 同步：')${CRT_RUNTIME}"
                        fi
                    fi
                fi
            elif [ "${TLS_MODE:-}" = "1" ]; then
                if [ -f "$TLS_PIN_FILE" ]; then info "$(L 'tls=1 当前指纹见') ${TLS_PIN_FILE}"; else warn "$(L 'tls=1 且无指纹记录文件，请用 Nowhere 菜单 10 生成')"; fi
            fi
        ) || true
    fi
    if [ -x "$XRAY_BIN" ] && [ "$(xray_node_count)" -gt 0 ]; then
        local _dtag _ddays
        while IFS= read -r _dtag; do
            xray_node_load "$_dtag" || continue
            if [ "$N_TYPE" = "xhttp-tls" ] || { [ "$N_TYPE" = "xhttp-cdn" ] && [ "${N_ORIGIN:-tls}" != "plain" ]; }; then
                if [ -f "${XRAY_CERT_DIR}/${_dtag}/fullchain.pem" ]; then
                    _ddays="$(cert_expiry_days "${XRAY_CERT_DIR}/${_dtag}/fullchain.pem" 2>/dev/null || echo "")"
                    if [[ "$_ddays" =~ ^-?[0-9]+$ ]]; then
                        echo "  Xray [${_dtag}] $(L '证书剩余') ${_ddays} $(L '天')"
                    fi
                else
                    warn "$(L '证书文件无法读取：')${XRAY_CERT_DIR}/${_dtag}/fullchain.pem"
                fi
            fi
        done < <(xray_node_tags)
    fi
    # v8.6 / v8.8：敏感配置文件/密钥/证书目录权限巡检
    local _perm_bad=0 _pf
    for _pf in "$CONFIG_FILE" "$EGRESS_CONFIG_FILE" "$TLS_PIN_FILE" "${CONFIG_DIR}/config.txt" "$EGRESS_CONFIG_TXT" "$INSTALL_DRAFT_FILE" "$SNELL_STATE_FILE" "$XRAY_NODE_DIR" "$XRAY_FWD_DIR" "$XRAY_STATE_FILE" "$REALM_RULE_DIR" "$CADDY_DATA_DIR" "$CADDY_STATE_FILE" "$CF_TUNNEL_DIR" "$CF_TUNNEL_ENV" "$MAINT_ENV" "$NOTIFY_ENV" "$MAINT_LOG" /etc/cloudflare/credentials.ini; do
        _doctor_check_perm "$_pf" strict || _perm_bad=$((_perm_bad + 1))
    done
    for _pf in "$CONFIG_DIR" "${CONFIG_DIR}/certs" "$SNELL_DIR" "$SNELL_CONF" "$SNELL_PORTS_DIR" "$XRAY_CONF_DIR" "$XRAY_CONF_D" "$XRAY_CERT_DIR" "$REALM_DIR" "$REALM_CONF_D" "$CADDY_DIR" "$CADDY_SITES_DIR" "$CADDY_FILE"; do
        _doctor_check_perm "$_pf" group_ro || _perm_bad=$((_perm_bad + 1))
    done
    for _pf in "$SNELL_PORTS_DIR"/*.conf "$XRAY_NODE_DIR"/*.env "$XRAY_FWD_DIR"/*.env "$REALM_RULE_DIR"/*.env "$CADDY_SITES_DIR"/*.env "${CONFIG_DIR}/certs"/*.pem "${CONFIG_DIR}/certs/active"/*.pem; do
        [ -e "$_pf" ] || [ -L "$_pf" ] || continue
        case "$_pf" in
            *.conf|*.pem) _doctor_check_perm "$_pf" group_ro || _perm_bad=$((_perm_bad + 1)) ;;
            *)            _doctor_check_perm "$_pf" strict   || _perm_bad=$((_perm_bad + 1)) ;;
        esac
    done
    if [ "$_perm_bad" -eq 0 ]; then
        info "$(L '敏感文件权限巡检：正常')"
    fi
    # Fail2ban SSH 端口漂移检查（支持 port = ssh 语义等价 22，并检测多余旧端口）
    if f2b_installed && [ -f "$F2B_JAIL_FILE" ]; then
        local _f2b_raw _f2b_norm _ssh_norm
        _f2b_raw="$(f2b_get port "")"
        _f2b_norm="$(printf '%s\n' "$_f2b_raw" | tr ', ' '\n' | sed 's/^ssh$/22/i' | grep -v '^$' | sort -un | paste -sd, - || true)"
        _ssh_norm="$(detect_ssh_ports | tr ' ' '\n' | grep -v '^$' | sort -un | paste -sd, - || true)"
        if [ -n "$_ssh_norm" ] && [ "$_f2b_norm" != "$_ssh_norm" ]; then
            warn "$(L 'Fail2ban 监控的 SSH 端口（')${_f2b_raw}$(L '）与当前 SSH 端口（')$(detect_ssh_ports)$(L '）不一致，建议在 Fail2ban 菜单重新应用')"
        fi
    fi
    if command -v ufw >/dev/null 2>&1; then
        local _ufw_line
        _ufw_line="$(ufw status 2>/dev/null | awk 'NR==1' || true)"
        echo "  $(L '防火墙'): ${_ufw_line:-$(L '不可用（容器/内核受限）')}"
    else
        echo "  $(L '防火墙'): $(L '未安装')"
    fi
    echo ""
    info "$(L '磁盘：')$(df -h / 2>/dev/null | tail -1)"
    info "$(L '最近错误日志（nowhere，5 行）：')"
    journalctl -u nowhere -p err -n 5 --no-pager -o cat 2>/dev/null || echo "  $(L '（无）')"
}

# v8.6：全局一键修复（修复全部已安装组件 + 防火墙同步 + 保留端口 + 维护定时器）
do_repair_all() {
    local ok=0 fail=0 total=0
    step "$(L '全局一键修复（全部已安装组件）')"
    divider
    maint_lock_manual || return 1
    if [ -x "$BIN_PATH" ] || [ -f "$SERVICE_FILE" ]; then
        total=$((total + 1))
        info ">>> Nowhere"
        if _nowhere_repair_core; then
            success "Nowhere: $(L '已修复并运行正常')"
            ok=$((ok + 1))
        else
            warn "Nowhere: $(L '修复后仍异常，请查看 journalctl -u nowhere -n 30 --no-pager')"
            fail=$((fail + 1))
        fi
    fi
    if [ -x "$SNELL_BIN" ] || [ -f "$SNELL_SERVICE" ]; then
        total=$((total + 1))
        info ">>> Snell"
        if _snell_repair_core; then
            success "Snell: $(L '已修复并运行正常')"
            ok=$((ok + 1))
        else
            warn "Snell: $(L '修复后仍异常，请查看 journalctl -u snell -n 30 --no-pager')"
            fail=$((fail + 1))
        fi
    fi
    if [ -x "$XRAY_BIN" ] || [ -f "$XRAY_SERVICE" ]; then
        total=$((total + 1))
        info ">>> Xray"
        if _xray_repair_core; then
            success "Xray: $(L '已修复并运行正常')"
            ok=$((ok + 1))
        else
            warn "Xray: $(L '修复后仍异常，请查看 journalctl -u adam-xray -n 30 --no-pager')"
            fail=$((fail + 1))
        fi
    fi
    if realm_installed || [ -f "$REALM_SERVICE" ]; then
        total=$((total + 1))
        info ">>> Realm"
        if _realm_repair_core; then
            success "Realm: $(L '已修复并运行正常')"
            ok=$((ok + 1))
        else
            warn "Realm: $(L '修复后仍异常，请查看 journalctl -u adam-realm -n 30 --no-pager')"
            fail=$((fail + 1))
        fi
    fi
    if caddy_installed || [ -f "$CADDY_SERVICE" ]; then
        total=$((total + 1))
        info ">>> Caddy"
        if _caddy_repair_core; then
            success "Caddy: $(L '已修复并运行正常')"
            ok=$((ok + 1))
        else
            warn "Caddy: $(L '修复后仍异常，请查看 journalctl -u adam-caddy -n 30 --no-pager')"
            fail=$((fail + 1))
        fi
    fi
    if cf_tunnel_installed || [ -f "$CF_TUNNEL_SERVICE" ]; then
        total=$((total + 1))
        info ">>> Cloudflare Tunnel"
        if _cf_tunnel_repair_core; then
            success "Cloudflare Tunnel: $(L '已修复并运行正常')"
            ok=$((ok + 1))
        else
            warn "Cloudflare Tunnel: $(L '修复后仍异常，请查看 journalctl -u adam-cloudflared -n 30 --no-pager')"
            fail=$((fail + 1))
        fi
    fi
    [ -f "$MAINT_ENV" ] && [ ! -L "$MAINT_ENV" ] && chmod 600 "$MAINT_ENV" 2>/dev/null || true
    [ -f "$NOTIFY_ENV" ] && [ ! -L "$NOTIFY_ENV" ] && chmod 600 "$NOTIFY_ENV" 2>/dev/null || true
    [ -f /etc/cloudflare/credentials.ini ] && [ ! -L /etc/cloudflare/credentials.ini ] && chmod 600 /etc/cloudflare/credentials.ini 2>/dev/null || true
    reserved_ports_sync || true
    if ufw_active; then fw_sync_managed >/dev/null 2>&1 || true; fi
    maint_install_timers || true
    divider
    if [ "$total" -eq 0 ]; then
        info "$(L '未检测到已安装的服务组件，已刷新内核保留端口与维护定时器')"
        return 0
    fi
    if [ "$fail" -eq 0 ]; then
        success "$(L '全局修复完成：全部') ${ok}/${total} $(L '个组件正常')"
        return 0
    fi
    warn "$(L '全局修复完成：')${ok}/${total} $(L '正常，')${fail} $(L '个仍异常')"
    return 1
}

do_log_cleanup() {
    step "$(L '清理日志')"
    divider
    if ! command -v journalctl >/dev/null 2>&1; then
        warn "$(L '未找到 journalctl，跳过日志清理')"
        return 1
    fi
    journalctl --disk-usage 2>/dev/null || true
    confirm "$(L '清理 journal 日志，只保留最近 200M？')" n || { info "$(L '已取消')"; return 0; }
    if journalctl --vacuum-size=200M; then
        journalctl --disk-usage 2>/dev/null || true
        success "$(L '日志清理完成')"
        return 0
    fi
    warn "$(L '清理失败')"
    return 1
}

maint_show_log() {
    info "$(L '最近的维护事件（')${MAINT_LOG}$(L '）：')"
    if [ -s "$MAINT_LOG" ]; then tail -n 30 "$MAINT_LOG"; else echo "  $(L '（暂无记录）')"; fi
    echo ""
    info "$(L '最近一次每日任务输出：')"
    journalctl -u adam-maintain --no-pager -n 20 -o cat 2>/dev/null || true
    return 0
}

# 告警通知设置菜单（Telegram / Bark / Webhook）
notify_menu() {
    local ch tok cid url
    notify_load
    step "$(L '运维告警通知设置（Telegram / Bark / Webhook）')"
    divider
    echo -e "  $(L '当前状态:') $(maint_onoff "$NOTIFY_ENABLED")    $(L '通道:') ${NOTIFY_TYPE:-$(L '未配置')}"
    divider
    echo "  1) $(L '配置 Telegram Bot 通知')"
    echo "  2) $(L '配置 Bark 推送（HTTPS）')"
    echo "  3) $(L '配置通用 HTTPS Webhook')"
    echo "  4) $(L '发送测试通知')"
    echo "  5) $(L '开启 / 关闭告警推送')"
    echo "  0) $(L '返回')"
    read -rp "$(L '请选择') [0-5]: " ch || return 0
    case "$ch" in
        1)
            read -rsp "$(L '输入 Telegram Bot Token（格式 123456:ABC...）:') " tok || return 0; echo ""
            tok="$(printf '%s' "$tok" | tr -d ' \r\n')"
            [[ "$tok" =~ ^[0-9]+:[A-Za-z0-9_-]+$ ]] || { warn "$(L 'Bot Token 格式无效')"; return 1; }
            read -rp "$(L '输入 Chat ID（数字，群组可带负号）:') " cid || return 0
            cid="$(printf '%s' "$cid" | tr -d ' \r\n')"
            [[ "$cid" =~ ^-?[0-9]+$ ]] || { warn "$(L 'Chat ID 格式无效')"; return 1; }
            NOTIFY_TYPE="telegram"; NOTIFY_TG_TOKEN="$tok"; NOTIFY_TG_CHAT_ID="$cid"; NOTIFY_ENABLED="1"
            notify_save || { warn "$(L '保存通知配置失败')"; return 1; }
            success "$(L 'Telegram 通知已保存（0600 权限）')"
            ;;
        2)
            read -rsp "$(L '输入 Bark 推送地址（须以 https:// 开头）:') " url || return 0; echo ""
            url="$(printf '%s' "$url" | tr -d ' \r\n')"
            [[ "$url" == https://* ]] && [[ "$url" != *[\"\'\\]* ]] || { warn "$(L '地址必须以 https:// 开头且不含引号或反斜杠')"; return 1; }
            NOTIFY_TYPE="bark"; NOTIFY_BARK_URL="$url"; NOTIFY_ENABLED="1"
            notify_save || { warn "$(L '保存通知配置失败')"; return 1; }
            success "$(L 'Bark 通知已保存（0600 权限）')"
            ;;
        3)
            read -rsp "$(L '输入 Webhook 地址（须以 https:// 开头）:') " url || return 0; echo ""
            url="$(printf '%s' "$url" | tr -d ' \r\n')"
            [[ "$url" == https://* ]] && [[ "$url" != *[\"\'\\]* ]] || { warn "$(L '地址必须以 https:// 开头且不含引号或反斜杠')"; return 1; }
            NOTIFY_TYPE="webhook"; NOTIFY_WEBHOOK_URL="$url"; NOTIFY_ENABLED="1"
            notify_save || { warn "$(L '保存通知配置失败')"; return 1; }
            success "$(L 'Webhook 通知已保存（0600 权限）')"
            ;;
        4)
            if notify_send "Adam Test Alert" "Notification channel (${NOTIFY_TYPE:-unset}) is working." force; then
                success "$(L '测试通知发送成功')"
            else
                warn "$(L '测试通知发送失败，请检查配置与网络')"
                return 1
            fi
            ;;
        5)
            if [ "$NOTIFY_ENABLED" = "1" ]; then NOTIFY_ENABLED="0"; else NOTIFY_ENABLED="1"; fi
            notify_save || { warn "$(L '保存通知配置失败')"; return 1; }
            success "$(L '告警推送已切换为:') $([ "$NOTIFY_ENABLED" = "1" ] && L '开' || L '关')"
            ;;
        0|"") return 0 ;;
        *) warn "$(L '无效选择')" ;;
    esac
    return 0
}

# 配置只读 GITHUB_TOKEN（提升 api.github.com 限额从 60/h 到 5000/h，绝不向第三方域名发送）
maint_set_github_token() {
    local tok=""
    maint_load
    step "$(L '配置只读 GitHub Token（可选）')"
    divider
    info "$(L '仅对 https://api.github.com/ 注入 Bearer Token，避免共享 VPS 出口 IP 触发 60 次/小时匿名限流；留空输入 clear 可清除')"
    if [ -n "${_MAINT_DISK_GH_TOKEN:-}" ]; then
        echo "  $(L '当前状态:') $(L '已配置（长度') ${#_MAINT_DISK_GH_TOKEN}$(L '）')"
    elif [ -n "${GITHUB_TOKEN:-}" ]; then
        echo "  $(L '当前状态:') $(L '来自环境变量（长度') ${#GITHUB_TOKEN}$(L '）')"
    else
        echo "  $(L '当前状态:') $(L '未配置')"
    fi
    read -rsp "$(L '输入只读 GitHub Token（或输入 clear 清除，直接回车取消）:') " tok || return 0
    echo ""
    tok="$(printf '%s' "$tok" | tr -d ' \r\n')"
    if [ -z "$tok" ]; then info "$(L '未修改')"; return 0; fi
    if [ "$tok" = "clear" ]; then
        _MAINT_DISK_GH_TOKEN=""
        GITHUB_TOKEN="${_MAINT_ENV_GH_TOKEN:-}"
        maint_save && success "$(L '已清除 GitHub Token')"
        return 0
    fi
    if [[ ! "$tok" =~ ^[A-Za-z0-9_.-]{10,256}$ ]]; then
        warn "$(L 'Token 格式无效（仅允许字母/数字/_.-，长度 10-256）')"
        return 1
    fi
    _MAINT_DISK_GH_TOKEN="$tok"
    GITHUB_TOKEN="$tok"
    maint_save && success "$(L 'GitHub Token 已保存（0600 权限，仅对 api.github.com 生效）')"
    return 0
}

# 多客户端配置导出：adam export [mihomo|singbox|surge]
do_export_clients() {
    local fmt="${1:-}" host tag port psk mfp first=1
    if [ -z "$fmt" ]; then
        step "$(L '导出多客户端配置片段')"
        divider
        echo "  1) Mihomo / Clash Meta (YAML proxies)"
        echo "  2) sing-box (JSON outbounds)"
        echo "  3) Surge ([Proxy] lines)"
        echo "  0) $(L '取消')"
        read -rp "$(L '选择导出格式') [0-3]: " fmt || return 0
        case "$fmt" in
            1) fmt="mihomo" ;;
            2) fmt="singbox" ;;
            3) fmt="surge" ;;
            0|"") return 0 ;;
            *) warn "$(L '无效选择')"; return 1 ;;
        esac
    fi
    xray_load_state 2>/dev/null || true
    host="${XRAY_PUBLIC_HOST:-$(detect_public_host 2>/dev/null || true)}"
    [ -n "$host" ] || host="YOUR_SERVER_IP"
    case "$fmt" in
        mihomo|clash)
            printf '# Generated by Adam Manager v%s (Mihomo / Clash Meta)\n' "$SCRIPT_VERSION"
            printf 'proxies:\n'
            if [ -x "$XRAY_BIN" ] || [ -d "$XRAY_NODE_DIR" ]; then
                while IFS= read -r tag; do
                    [ -n "$tag" ] || continue
                    (
                        xray_node_load "$tag" || exit 0
                        mfp="${N_FP:-chrome}"
                        case "$N_TYPE" in
                            vision)
                                if [ "$mfp" = "randomized" ] || [ "$mfp" = "edge" ] || [ "$mfp" = "ios" ]; then
                                    printf '  # Note: normalized client-fingerprint from %s -> chrome for Mihomo REALITY compatibility\n' "$mfp"
                                    mfp="chrome"
                                fi
                                printf '  - name: "%s"\n    type: vless\n    server: "%s"\n    port: %s\n    uuid: "%s"\n    network: tcp\n    tls: true\n    udp: true\n    flow: xtls-rprx-vision\n    servername: "%s"\n    client-fingerprint: %s\n    reality-opts:\n      public-key: "%s"\n      short-id: "%s"\n' \
                                    "$(_json_escape "${N_NAME:-$tag}")" "$(_json_escape "$host")" "$N_PORT" "$(_json_escape "$N_UUID")" "$(_json_escape "$N_SNI")" "$mfp" "$(_json_escape "$N_PBK")" "$(_json_escape "$N_SID")"
                                if [ -n "${N_ENC:-}" ] && [ "$N_ENC" != "none" ]; then printf '    # Note: VLESS Encryption active (check client support)\n'; fi
                                if [ -n "${N_PQV:-}" ]; then printf '      # ML-DSA-65 pqv: %s\n' "$N_PQV"; fi
                                ;;
                            xhttp-reality)
                                if [ "$mfp" = "randomized" ] || [ "$mfp" = "edge" ] || [ "$mfp" = "ios" ]; then
                                    printf '  # Note: normalized client-fingerprint from %s -> chrome for Mihomo REALITY compatibility\n' "$mfp"
                                    mfp="chrome"
                                fi
                                printf '  - name: "%s"\n    type: vless\n    server: "%s"\n    port: %s\n    uuid: "%s"\n    network: xhttp\n    tls: true\n    udp: true\n    servername: "%s"\n    client-fingerprint: %s\n    reality-opts:\n      public-key: "%s"\n      short-id: "%s"\n    xhttp-opts:\n      path: "%s"\n      mode: auto\n' \
                                    "$(_json_escape "${N_NAME:-$tag}")" "$(_json_escape "$host")" "$N_PORT" "$(_json_escape "$N_UUID")" "$(_json_escape "$N_SNI")" "$mfp" "$(_json_escape "$N_PBK")" "$(_json_escape "$N_SID")" "$(_json_escape "$N_PATH")"
                                if [ -n "${N_ENC:-}" ] && [ "$N_ENC" != "none" ]; then printf '    # Note: VLESS Encryption active (check client support)\n'; fi
                                if [ -n "${N_XPAD:-}" ]; then printf '      # xPaddingBytes: %s\n' "$N_XPAD"; fi
                                if [ -n "${N_PQV:-}" ]; then printf '    # ML-DSA-65 pqv: %s\n' "$N_PQV"; fi
                                ;;
                            xhttp-tls|xhttp-cdn)
                                local srv="$host" prt="$N_PORT" mode="auto" tls_flag="true"
                                if [ "$N_TYPE" = "xhttp-cdn" ]; then
                                    srv="$N_DOMAIN"; prt="$N_CPORT"; mode="packet-up"
                                    if [ "${N_CSEC:-tls}" = "none" ]; then tls_flag="false"; fi
                                fi
                                printf '  - name: "%s"\n    type: vless\n    server: "%s"\n    port: %s\n    uuid: "%s"\n    network: xhttp\n    tls: %s\n    udp: true\n' \
                                    "$(_json_escape "${N_NAME:-$tag}")" "$(_json_escape "$srv")" "$prt" "$(_json_escape "$N_UUID")" "$tls_flag"
                                if [ "$tls_flag" = "true" ]; then
                                    printf '    servername: "%s"\n    client-fingerprint: %s\n' "$(_json_escape "$N_DOMAIN")" "$mfp"
                                fi
                                printf '    xhttp-opts:\n      host: "%s"\n      path: "%s"\n      mode: %s\n' \
                                    "$(_json_escape "$N_DOMAIN")" "$(_json_escape "$N_PATH")" "$mode"
                                if [ -n "${N_ENC:-}" ] && [ "$N_ENC" != "none" ]; then printf '    # Note: VLESS Encryption active (check client support)\n'; fi
                                if [ -n "${N_XPAD:-}" ]; then printf '      # xPaddingBytes: %s\n' "$N_XPAD"; fi
                                ;;
                            ss2022)
                                printf '  - name: "%s"\n    type: ss\n    server: "%s"\n    port: %s\n    cipher: "%s"\n    password: "%s"\n    udp: true\n' \
                                    "$(_json_escape "${N_NAME:-$tag}")" "$(_json_escape "$host")" "$N_PORT" "$(_json_escape "$N_METHOD")" "$(_json_escape "$N_PASS")"
                                ;;
                        esac
                        exit 0
                    )
                done < <(xray_node_tags)
            fi
            if [ -f "$SNELL_CONF" ]; then
                snell_load_state 2>/dev/null || true
                local shost="${SNELL_PUBLIC_HOST:-$host}"
                if [ "${SNELL_MAJOR:-5}" -ge 6 ] 2>/dev/null; then
                    printf '  # Note: Snell v%s may require Surge or updated Mihomo support\n' "$SNELL_MAJOR"
                fi
                port="$(snell_port 2>/dev/null || true)"
                psk="$(snell_conf_get psk "$SNELL_CONF" 2>/dev/null || true)"
                if [ -n "$port" ] && [ -n "$psk" ]; then
                    printf '  - name: "Snell-%s"\n    type: snell\n    server: "%s"\n    port: %s\n    psk: "%s"\n    version: %s\n' \
                        "$port" "$(_json_escape "$shost")" "$port" "$(_json_escape "$psk")" "$SNELL_MAJOR"
                fi
                while IFS= read -r port; do
                    [ -n "$port" ] || continue
                    psk="$(snell_conf_get psk "${SNELL_PORTS_DIR}/${port}.conf" 2>/dev/null || true)"
                    if [ -n "$psk" ]; then
                        printf '  - name: "Snell-%s"\n    type: snell\n    server: "%s"\n    port: %s\n    psk: "%s"\n    version: %s\n' \
                            "$port" "$(_json_escape "$shost")" "$port" "$(_json_escape "$psk")" "$SNELL_MAJOR"
                    fi
                done < <(snell_extra_ports)
            fi
            if [ -f "$CONFIG_FILE" ] && [ "$(current_role)" = "portal" ]; then
                printf '# Nowhere Portal detected: use `adam config` for Anywhere/Vector NW3 import links.\n'
            fi
            ;;
        singbox|sing-box)
            printf '{\n  "outbounds": [\n'
            if [ -x "$XRAY_BIN" ] || [ -d "$XRAY_NODE_DIR" ]; then
                while IFS= read -r tag; do
                    [ -n "$tag" ] || continue
                    local frag=""
                    frag="$(
                        xray_node_load "$tag" || exit 0
                        [[ "${N_PORT:-}" =~ ^[0-9]+$ ]] || exit 0
                        case "$N_TYPE" in
                            vision)
                                printf '    {"type":"vless","tag":"%s","server":"%s","server_port":%d,"uuid":"%s","flow":"xtls-rprx-vision","tls":{"enabled":true,"server_name":"%s","utls":{"enabled":true,"fingerprint":"%s"},"reality":{"enabled":true,"public_key":"%s","short_id":"%s"}}}' \
                                    "$(_json_escape "${N_NAME:-$tag}")" "$(_json_escape "$host")" "$((10#$N_PORT))" "$(_json_escape "$N_UUID")" "$(_json_escape "$N_SNI")" "$(_json_escape "${N_FP:-chrome}")" "$(_json_escape "$N_PBK")" "$(_json_escape "$N_SID")"
                                ;;
                            ss2022)
                                printf '    {"type":"shadowsocks","tag":"%s","server":"%s","server_port":%d,"method":"%s","password":"%s"}' \
                                    "$(_json_escape "${N_NAME:-$tag}")" "$(_json_escape "$host")" "$((10#$N_PORT))" "$(_json_escape "$N_METHOD")" "$(_json_escape "$N_PASS")"
                                ;;
                        esac
                    )"
                    if [ -n "$frag" ]; then
                        if [ "$first" = "1" ]; then first=0; else printf ',\n'; fi
                        printf '%s' "$frag"
                    fi
                done < <(xray_node_tags)
            fi
            printf '\n  ]\n}\n'
            ;;
        surge)
            printf '# Generated by Adam Manager v%s (Surge [Proxy])\n[Proxy]\n' "$SCRIPT_VERSION"
            if [ -f "$SNELL_CONF" ]; then
                local _sline=""
                port="$(snell_port 2>/dev/null || true)"
                if [ -n "$port" ] && _sline="$(snell_client_line "$port" 2>/dev/null)" && [ -n "$_sline" ]; then
                    printf '%s\n' "$_sline"
                fi
                while IFS= read -r port; do
                    [ -n "$port" ] || continue
                    if _sline="$(snell_client_line "$port" 2>/dev/null)" && [ -n "$_sline" ]; then
                        printf '%s\n' "$_sline"
                    fi
                done < <(snell_extra_ports)
            fi
            if [ -x "$XRAY_BIN" ] || [ -d "$XRAY_NODE_DIR" ]; then
                while IFS= read -r tag; do
                    [ -n "$tag" ] || continue
                    (
                        xray_node_load "$tag" || exit 0
                        if [ "$N_TYPE" = "ss2022" ]; then
                            local _sname="${N_NAME:-$tag}"
                            _sname="${_sname//=/_}"; _sname="${_sname//,/_}"; _sname="${_sname//$'\n'/}"
                            printf '%s = ss, %s, %s, encrypt-method=%s, password=%s, udp-relay=true\n' \
                                "$_sname" "$host" "$N_PORT" "$N_METHOD" "$N_PASS"
                        fi
                        exit 0
                    )
                done < <(xray_node_tags)
            fi
            ;;
        *)
            warn "$(L '不支持的导出格式（可用: mihomo / singbox / surge）:') ${fmt}"
            return 1
            ;;
    esac
    return 0
}

maint_menu() {
    local choice
    while true; do
        clear 2>/dev/null || true
        maint_load; snell_load_state; xray_load_state; notify_load
        echo -e "${BOLD}${CYAN}━━━ $(L '自动维护')$(L '（保活 / 自动更新）') ━━━${NC}"
        echo -e "  $(L '保活巡检定时器'): $(maint_timer_state adam-watchdog.timer)    $(L '每日维护定时器'): $(maint_timer_state adam-maintain.timer)"
        divider
        echo -e "  ${GREEN}1)${NC} $(L '保活巡检（每 5 分钟；服务异常先重启，失败自动二段修复）')  [$(maint_onoff "$MAINT_WATCHDOG")]"
        echo -e "  ${GREEN}2)${NC} $(L '管理脚本自动从仓库拉取更新（每日）')                      [$(maint_onoff "$MAINT_SCRIPT_AUTO")]"
        echo -e "  ${GREEN}3)${NC} Snell $(L '跟随官方发布自动更新')$(L '（')${SNELL_CHANNEL} $(L '通道')$(L '）')                  [$(maint_onoff "$SNELL_AUTO_UPDATE")]"
        echo -e "  ${GREEN}4)${NC} Xray $(L '跟随官方发布自动更新')$(L '（')${XRAY_CHANNEL} $(L '通道')$(L '）')              [$(maint_onoff "$XRAY_AUTO_UPDATE")]"
        echo -e "  ${GREEN}5)${NC} $(L 'Nowhere 跟随官方发布自动更新（仅 NW3 同代）')             [$(maint_onoff "${MAINT_NOWHERE_AUTO:-0}")]"
        echo -e "  ${GREEN}6)${NC} $(L 'Realm 跟随官方发布自动更新')                              [$(maint_onoff "${MAINT_REALM_AUTO:-0}")]"
        echo -e "  ${GREEN}7)${NC} $(L 'Caddy 跟随官方发布自动更新')                              [$(maint_onoff "${MAINT_CADDY_AUTO:-0}")]"
        echo -e "  ${GREEN}8)${NC} $(L '每日定时重启 Snell / Xray / Nowhere / Realm（随每日维护执行）') [$(maint_onoff "$MAINT_DAILY_RESTART")]"
        echo -e "  ${GREEN}9)${NC} $(L '立即执行一次维护与巡检')"
        echo -e "  ${GREEN}10)${NC} $(L '查看维护记录')"
        echo -e "  ${GREEN}11)${NC} $(L '重装定时器（修复）')"
        echo -e "  ${GREEN}12)${NC} ${RED}$(L '移除')${NC}$(L '全部定时器')"
        echo -e "  ${GREEN}13)${NC} $(L '备份全部配置（支持 AES-256-CBC 加密）')"
        echo -e "  ${GREEN}14)${NC} $(L '恢复配置（从 .tgz 或 .tgz.enc 备份文件）')"
        echo -e "  ${GREEN}15)${NC} $(L '一键诊断')"
        echo -e "  ${GREEN}16)${NC} $(L '清理日志（保留 200M）')"
        echo -e "  ${GREEN}17)${NC} ${GREEN}$(L '全局一键修复（全部组件 / 权限 / 证书 / 防火墙）')${NC}"
        echo -e "  ${GREEN}18)${NC} $(L 'cloudflared 跟随官方发布自动更新')                         [$(maint_onoff "${MAINT_CF_TUNNEL_AUTO:-0}")]"
        echo -e "  ${GREEN}19)${NC} $(L '告警通知设置（Telegram / Bark / Webhook）')                [$(maint_onoff "${NOTIFY_ENABLED:-0}")]"
        echo -e "  ${GREEN}20)${NC} $(L '导出多客户端配置（Mihomo / sing-box / Surge）')"
        echo -e "  ${GREEN}21)${NC} $(L '配置只读 GitHub Token（提升 API 限额）')                  [$([ -n "${GITHUB_TOKEN:-}" ] && printf '%s' "${GREEN}$(L '已设')${NC}" || printf '%s' "${YELLOW}$(L '未设')${NC}")]"
        echo -e "  ${GREEN}22)${NC} $(L '脚本自更新强制 SHA-256 校验（推荐开启）')                  [$(maint_onoff "${MAINT_SCRIPT_STRICT_SHA:-1}")]"
        echo -e "  ${GREEN}0)${NC} $(L '返回主菜单')"
        divider
        read -rp "$(L '请选择') [0-22]: " choice || return 0
        case "$choice" in
            1) run_action maint_toggle MAINT_WATCHDOG ;;
            2) run_action maint_toggle MAINT_SCRIPT_AUTO ;;
            3) run_action maint_toggle_snell ;;
            4) run_action maint_toggle_xray ;;
            5) run_action maint_toggle MAINT_NOWHERE_AUTO ;;
            6) run_action maint_toggle MAINT_REALM_AUTO ;;
            7) run_action maint_toggle MAINT_CADDY_AUTO ;;
            8) run_action maint_toggle MAINT_DAILY_RESTART ;;
            9) run_action maint_run_now ;;
            10) run_action maint_show_log ;;
            11) run_action maint_install_timers ;;
            12) run_action maint_remove_timers ;;
            13) run_action do_backup ;;
            14) run_action do_restore ;;
            15) run_action do_doctor ;;
            16) run_action do_log_cleanup ;;
            17) run_action do_repair_all ;;
            18) run_action maint_toggle MAINT_CF_TUNNEL_AUTO ;;
            19) run_action notify_menu ;;
            20) run_action do_export_clients ;;
            21) run_action maint_set_github_token ;;
            22) run_action maint_toggle MAINT_SCRIPT_STRICT_SHA ;;
            0) return 0 ;;
            *) warn "$(L '无效选择')" ;;
        esac
        pause_return
    done
}

