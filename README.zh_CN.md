[English](/README.md) | [简体中文](/README.zh_CN.md)

# Adam VPS 一键管理脚本（v9.0）

[![CI — Build, Lint & Test](https://github.com/siyep/nowhere-/actions/workflows/ci.yml/badge.svg)](https://github.com/siyep/nowhere-/actions/workflows/ci.yml)
[![Release v9.0](https://img.shields.io/badge/release-v9.0-blue)](https://github.com/siyep/nowhere-/releases/tag/nowhereV9.0)

Adam 是面向 Linux VPS 的静态 Go 管理工具，提供交互菜单、命令行子命令和声明式 `adam apply`。它可安装、加固并维护 **Nowhere v3.5.0（NW3）**、**Snell v6**、**Xray（SS2022 / VLESS REALITY / XHTTP / dokodemo-door）**、**Realm 端口转发**、**域名反代（Caddy / Cloudflare Tunnel）**，并集成统一证书/端口/服务注册中心、UFW / `firewalld` 防火墙、Fail2ban、系统网络调优、加密备份恢复、告警推送、多客户端导出与两段式自愈维护。

内置中英双语界面与命令行（`adam lang zh` / `adam lang en`、`adam --lang en ...` 或 `ADAM_LANG=en adam`），自动化部署支持 `--yes` / `-y`、`--non-interactive`、`ADAM_ASSUME_YES=1` 与 `adam apply`。

### 卸载 Adam

在终端运行 `sudo adam uninstall-script`，或从主菜单选择 **11) 脚本卸载**。选择是否清理防火墙规则、Cloudflare 凭证和 `/etc/nowhere`，然后确认执行。Adam 会先停止并卸载受管服务，再删除自己的命令和定时任务。Nowhere 菜单第 16 项卸载 Nowhere 服务，并保留 Adam。

---

## 快速开始与升级

### 安装 v9.0

请以 `root` 身份在 Bash 中运行以下命令。安装脚本会自动识别系统架构，并用预置的 SHA-256 校验值验证下载的引导程序。

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/siyep/nowhere-/main/nowhere-install.sh)
```

引导程序验证核心程序的官方 SHA-256、ELF 架构和内嵌的发行标签，并在 `/usr/local/bin` 安装 `adam-core` 与 `adam`、`zt`、`pz`、`cxpz`、`cq` 入口。运行 `sudo adam menu` 可再次打开菜单。

<details>
<summary>按架构手动下载</summary>

请在新目录中运行以下示例。对于 64 位 ARM、32 位 x86 或 ARMv7，将所有 `amd64` 分别替换为 `arm64`、`386` 或 `arm`。 [v9.0 发行版](https://github.com/siyep/nowhere-/releases/tag/nowhereV9.0)

```sh
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fSLO https://github.com/siyep/nowhere-/releases/download/nowhereV9.0/adam-bootstrap-linux-amd64 && \
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fSLO https://github.com/siyep/nowhere-/releases/download/nowhereV9.0/adam-bootstrap-linux-amd64.sha256 && \
sha256sum -c adam-bootstrap-linux-amd64.sha256 && chmod +x adam-bootstrap-linux-amd64 && \
sudo ./adam-bootstrap-linux-amd64 --tag nowhereV9.0
```

</details>

### 本地构建与安装 Go 管理器

```sh
go -C core run ./cmd/repotool build /tmp/adam-build
sudo /tmp/adam-build/adam-bootstrap-linux-amd64 --from-local /tmp/adam-build/adam-core-linux-amd64
sudo adam menu
```

### 从 v8.9 升级

在已安装 v8.9 的主机上运行 `sudo adam update-script`，然后运行 `sudo adam menu`。过渡脚本会在首次使用时安装经过校验的 v9.0 Go 二进制，再将命令交给 Go 管理器。升级会沿用现有服务标识与配置路径。 [ADR-001](docs/adr-single-binary-core.md)

原有的 v8.9 安装器及校验文件可从旧版发行页下载。 [v8.9 发行版](https://github.com/siyep/nowhere-/releases/tag/nowhereV8.9)

自动部署可使用 `--non-interactive` 或 `adam apply <profile.env|--env> [--dry-run]`。

---

## 系统要求

| 项目 | 要求 |
| --- | --- |
| 系统与初始化 | Debian 11+ / Ubuntu 20.04+（`apt`）、RHEL / Rocky / Alma / Fedora（`dnf`/`yum`，自动引导 EPEL）、Alpine（`apk`）；支持 `systemd`、OpenRC 与无 systemd 容器（cron 兜底） |
| 架构 | `adam-core` 支持 `x86_64`、`arm64`、`i386` 与 `armv7l`。各组件的架构支持以其上游发布为准。 |
| 权限 | `root`（`--version`、`--help`、`caps` 无需 `root`） |
| 网络 | 能访问 GitHub、`dl.nssurge.com`（安装与自动更新需要） |
| 可选 | Cloudflare API Token（DNS-01 证书 / Tunnel）；只读 `GITHUB_TOKEN`（将 GitHub API 限额从 60 次/时提升至 5000 次/时） |

XanMod 内核仅支持 `x86_64` 且不能在 LXC / OpenVZ 等容器类虚拟化中使用。

---

## v9.0 更新内容

- 双语菜单、协议安装、服务维护与 `adam apply` 现由原生 Go 管理器运行。
- 提供 Linux amd64、arm64、386 和 ARMv7 的静态 `adam-core` 与安装器。每个下载文件均提供对应的 SHA-256 校验值，发行版还提供 `SHA256SUMS` 汇总文件。
- v8.9 主机可通过过渡脚本原地升级。后续可通过 `adam update-script` 更新 Go 管理器，更新时会保留上一版二进制以便回滚。

## v8.9 更新内容

以下内容对应已发布的 v8.9。

- Nowhere Portal 向导持有维护锁时仍显示提示，带认证的 Vector SOCKS 输入不会回显。TLS=1 和 TLS=2 的连接报告包含实际的 Anywhere 分享与导入链接，并在信任参数齐全时输出已启用的 Vector 和 Egress 链接。
- systemd 上的 Bash 和 adam-core 共用 Portal 声明式部署流程。应用时校验公网地址与 TLS 证书，默认保留现有共享密钥，服务启动失败时返回错误。请先安装 Nowhere 二进制。本机 Egress 服务通过 `adam install-egress` 安装。
- 二进制安装与升级要求上游 SHA-256 校验值。Nowhere 通过同一次切换发布证书与私钥，服务激活失败时恢复原配置。

## v8.8 更新内容

[Release v8.8（`nowhereV8.8`）](https://github.com/siyep/nowhere-/releases/tag/nowhereV8.8) 已合并至 `main`（`SCRIPT_VERSION="8.8"`、`CoreVersion="8.8-core"`、`TARGET_NW_VERSION="v3.5.0"`），包含 **三步核心升级** 与 **Nowhere v3.5.0 模块更新**：

- **第一步：安全、TLS 与保活全面加固（`C1–C2`、`H1–H17`）**：
  - **恢复期提权与符号链接漏洞修复（`C1`、`C2`）**：解包前通过 Python `tarfile` + 严格 Bash 兜底（`_restore_validate_archive`）与 `nowhere_env_safe` 拦截 `.env` 命令注入、危险 Fail2ban 指令（`action*`/`filter`/`logpath`）、`renewal-hooks/*`、`cert-sync.sh`、`renewal/*.conf` 钩子及 SUID/SGID/sticky 权限；`tar` 解包强制 `--no-same-owner --no-same-permissions`；符号链接仅允许规范化的 Let's Encrypt `live/*.pem -> ../../archive/*/*.pem`（根除 `//`、`/./`、`..` 与 ` -> ` 绕过）。
  - **TLS 与 ACME 证书可靠性（`H1–H7`）**：双栈 IPv4/IPv6 DNS 校验（移除仅 IPv4 的 `--http-01-address 0.0.0.0`）、原子证书校验同步（取消 `0600` 降级兜底）、`$RENEWED_LINEAGE` 作用域 deploy hook、正确处理 `acme.sh` 退出码 `2`（未到期）与 `--ecc`/`--home`、同时巡检源证书与运行副本 `$CRT_RUNTIME` 过期/漂移、显式 `--cert-name`、可原子回滚的 `migrate-tls2`、80 端口续期哨兵（`/run/nowhere-certbot-renewing`）、`tls=1` 重启后指纹刷新与 `adam probe --local` SNI 保留。
  - **保活、并发锁、自更新与各模块加固（`H8–H17`）**：Watchdog 一段重启限频（30 分钟上限 3 次）与 fail-closed 健康检查、BusyBox `flock` + 原子 `mkdir`+PID 回退锁、默认严格 SHA-256 自更新（`MAINT_SCRIPT_STRICT_SHA=1`）防降级与自动回滚、非 `source` 安全加载 `state_load` 且保留环境 `GITHUB_TOKEN`、非 systemd `/etc/cron.d/adam-maintain` 兜底、全局 `--lang zh|en` / `--yes` / `--non-interactive` / 非 root `--version`、`dangerous` 确认保护与重试上限（最多 3 次）、Xray `IPIfNonMatch` 防 SSRF、防火墙防 SSH 锁死、幽灵 Portal 识别修复，以及 Snell / Xray / Realm / Xray-Fwd / Caddy / CF Tunnel / 系统调优模块修复。
- **第二步：统一证书注册中心、服务生命周期、端口注册表与 `adam apply`**：
  - **统一证书注册中心（`adam certs [list|check|sync]`）**：单一 TCP-80 ACME 租约协调器（`cert_reg_acquire_port80` / `cert_reg_release_port80`）、原子校验同步（`cert_reg_sync_copy`）、`$RENEWED_LINEAGE` 作用域续期钩子与跨服务证书过期/漂移检查。
  - **统一服务生命周期与多发行版完整支持（`adam caps`）**：统一识别 `debian` / `rhel` / `alpine` 与 `systemd` / `openrc` / `none` 初始化后端，RHEL/Rocky 自动引导 `epel-release`，提供最小权限 systemd 沙箱模板与 OpenRC 脚本生成，以及带健康检查自动回滚的原子二进制升级。
  - **统一端口注册表（`adam ports [list|check|sync]`）**：汇总 SSH、Nowhere、Snell、Xray、Realm、Caddy 全部 TCP/UDP 端口作为单一真相源，支持冲突检测、UFW / `firewalld` 同步（含 SSH 防锁死保护）及 `net.ipv4.ip_local_reserved_ports` 持久化。
  - **声明式无头部署（`adam apply`）**：非 `source` 安全解析配置档或 `--env`，支持 `--dry-run`、`--lang`、`--yes`、`--non-interactive`，一键复现 Nowhere（`tls=1`/`tls=2`）、Snell、自动维护与防火墙同步。
- **第三步（v8.8）：Go 单二进制核心**：
  - 零外部依赖的 Go 1.24 标准库（`CGO_ENABLED=0`）静态裁剪 ELF 二进制（`adam-core-linux-amd64` / `adam-core-linux-arm64`，`8.8-core`），原生实现 C1/C2 归档校验与 `restore`、OpenSSL 兼容的 AES-256-CBC PBKDF2-HMAC-SHA256（60 万次迭代）归档加密（`backup --encrypt --in/--out`）、`crypto/x509` Nowhere 证书检查/同步、`caps`、`ports [list|check|sync]`、完整 `backup`、声明式 `apply`（支持 `KEY=VAL` 与 `KEY="VAL"` 配置档）及与 Bash 同构的 `doctor [--json]`；交互 `menu` / 裸 `adam`、快捷命令（`zt`/`pz`/`cxpz`/`cq`）、实机 `restore`、`migrate-tls2`、ACME 证书签发续期与全部协议向导透明委派给 `/usr/local/bin/adam-nowhere-manager.sh`（详见 [ADR-001](docs/adr-single-binary-core.md)）。
- **Nowhere `v3.5.0` 模块更新（`TARGET_NW_VERSION="v3.5.0"`）**：
  - 新增 Morph 档位 `grade`（默认 `full` / `core`）与掩码算法 `cipher`（默认 `chacha` / `aes`），贯通 Portal / Egress 安装向导、配置/草稿持久化、`nowhere_env_safe`、独立参数校验、Portal / Vector / Egress / Anywhere 分享链接 / Probe URL 生成、`nowhere fingerprint`（携带 `NOW_MORPH_TCP_PRELUDE`）及 `adam apply`（`APPLY_NOWHERE_MORPH_GRADE`、`APPLY_NOWHERE_MORPH_CIPHER`）。
  - 默认保持 `grade=full` + `cipher=chacha`（默认 URL 不附加冗余参数），现有 URL、密钥与证书保持不变，旧版 `v3.3.0` 配置可直接兼容加载。
  - 扩展 `print_upgrade_notes` 中英双语升级提醒：覆盖 `v3.4.0`（`cipher=aes` 两端一致无协商/回退、QUIC 流控窗口调整为单流 `4 MiB` / 连接接收 `16/16/32 MiB` / 发送 `8/16/32 MiB`、Linux GNU 无 AVX `SIGILL` 修复）与 `v3.5.0`（`grade=core` 两端均须 ≥ `v3.5.0` 且 `grade`/`cipher` 完全一致）。
- **继承 v8.7 体验与运维优化亮点**：
  - 首次进入交互主菜单或安装任意组件（Snell / Xray / Realm / Caddy / Cloudflare Tunnel / Nowhere）均自动安装 `/usr/local/bin/adam`，彻底消除非 Nowhere 场景下的 `adam: command not found`。
  - `adam probe [target] [--local]` 支持命令行传参与非交互默认目标，云厂商 NAT 无回流导致公网探测超时时自动回环 `127.0.0.1` 复测定位故障边界；`tls=1` 指纹读取改为优先按当前 PID 读 journalctl，零 `tls connection failed` 报错污染日志。
  - `adam doctor` 在 `ss -p` 隐藏进程名时按托管端口自动回退识别监听、精简 Xray/Nowhere 版本展示、修复受限内核下 `ufw` 空白输出，`--json` 区分 `unconfigured` 与 `not-installed`；`xray`/`snell` 健康检查对只读 `ip_local_reserved_ports` 自动降级为提示。
  - `xray_add_ss` 加密方式严格循环校验；ML-DSA-65 `pqv` 改为摘要展示且超长链接跳过不可扫二维码；主菜单中英文框线精准对齐并显示脚本版本号；Xray 转发统一 `[::]:PORT` 格式；Caddyfile 改用 Tab 缩进消除格式警告；手动 `adam watchdog` 输出健康反馈。
- **继承 v8.6 全部核心能力**：
  - CSPRNG 随机引擎、Xray REALITY 多 `shortIds` + ML-DSA-65 后量子签名 + RTT SNI 择优 + `adam xray edit` 热轮换、Snell v6 32–48 位变长 PSK、Nowhere `HANDSHAKE_TIMEOUT=auto`、全链路 `secure_curl` + SHA-256/512 + ELF 校验（兼容压缩 GitHub JSON 与 `mawk`）、8 项 systemd 沙箱加固、AES-256-CBC（PBKDF2 600k）加密备份恢复、两段式 Watchdog 自愈（30 分钟冷却）、`adam notify` 告警与 `adam export mihomo|singbox|surge` 多客户端导出。

---

## 主菜单

```
── 协议安装 ──
1) Nowhere     Portal / Egress：安装、配置、连接信息、证书、版本、一键修复
2) Snell v6    安装、多端口、跟随官方测试版自动更新、健康检查、一键修复
3) Xray        SS2022 / VLESS：REALITY Vision、XHTTP REALITY/TLS/CDN、VLESS Encryption、热编辑、端口转发
── 系统与转发 ──
4) 脚本更新    更新本脚本（SHA-256 校验）/ 重装快捷命令
5) 防火墙      ufw / firewalld：安装、放行与删除端口、同步托管端口、启停
6) Fail2ban    SSH 防爆破：封禁时长、被封 IP、启停
7) 系统调优    TCP 调优（tcpfit）/ XanMod 内核 / DNS / IPv4·IPv6 优先级 / 禁用 IPv6
8) 自动维护    两段式保活 / 自动更新 / 加密备份恢复 / 诊断 / 全局修复 / 告警推送 / 客户端导出
9) Realm       TCP/UDP/WS/WSS 端口转发、批量建规、TOML 校验、导入导出、一键修复
10) 域名反代   Caddy 多域名自动 HTTPS 反代与 Cloudflare Tunnel
11) 脚本卸载
```

---

## 命令行用法

```bash
adam                                       # 打开主菜单
adam --version                             # 查看 Adam 版本（无需 root）
adam [--lang zh|en] [--yes] help           # 查看全部子命令
```

| 分类 | 示例 |
| --- | --- |
| Nowhere | `adam nowhere` · `adam install` · `adam config` · `adam status` · `adam update` · `adam rollback` · `adam probe [--local]` · `adam migrate-tls2` · `adam nowhere-repair` |
| Snell | `adam snell` · `adam snell install` · `adam snell add-port` · `adam snell del-port 30002` · `adam snell health` · `adam snell repair` |
| Xray | `adam xray` · `adam xray add` · `adam xray edit [tag]` · `adam xray links` · `adam xray health` · `adam xray repair` · `adam xray fwd` |
| Realm 与反代 | `adam realm` · `adam proxy` · `adam caddy` · `adam tunnel` |
| 统一子系统 | `adam certs [list\|check\|sync\|renew\|issue]` · `adam ports [list\|check\|sync]`· `adam caps [--json]` · `adam apply <profile.env\|--env> [--dry-run]` |
| 防火墙与 Fail2ban | `adam fw allow 443/tcp,8000-8100` · `adam fw sync` · `adam f2b bantime 1h` · `adam f2b banned` |
| 系统调优 | `adam tune tcp` · `adam tune xanmod` · `adam tune dns set` · `adam tune prefer ipv4` · `adam tune ipv6 off` |
| 运维与维护 | `adam repair` · `adam doctor [--json]` · `adam notify` · `adam export mihomo\|singbox\|surge` · `adam backup [--encrypt]`· `adam restore <文件>` · `adam update-script` · `adam lang [zh\|en]` |

**Nowhere 快捷命令**：`zt`（状态）· `pz`（配置）· `cxpz`（重新配置）· `cq`（重启）

---

## 仓库目录结构与开发协作

Go 管理器位于 `core/`，负责菜单、服务配置、维护、证书、备份与实机 `adam apply`。初始化系统、包管理器、Certbot 和 acme.sh 作为外部工具运行。使用 acme.sh 的 DNS 插件前需安装 acme.sh。TCPFit 为可选功能，调用上游发布的程序。Go 生成供 `openrc-run` 读取的服务声明，以及直接调用 Adam 的 crontab 条目。

- `core/cmd/adam/` 包含命令行入口与菜单。
- `core/internal/` 包含协议管理与共享系统模块。
- `core/internal/i18n/en.tsv` 是 Go 内嵌的中英双语词典。
- `core/contract/` 通过 Docker 在 Debian 12、Rocky 9 与 Alpine 3.22 上运行十组黑盒测试。
- `core/cmd/repotool/` 负责构建、格式检查和准备发行文件，包括 v8.9 更新桥接文件。

```sh
go -C core run ./cmd/repotool lint
go -C core vet ./...
go -C core test -race ./...
go -C core run ./cmd/repotool build /tmp/adam-build
ADAM_CONTRACT_IMAGES="debian:12-slim rockylinux:9 alpine:3.22" go -C core test -count=1 -v -timeout=20m ./contract -run '^TestContracts$'
```

---

## 文件位置

| 路径 | 内容 |
| --- | --- |
| `/usr/local/bin/{adam,zt,pz,cxpz,cq}` | 指向 `adam-core` 的入口 |
| `/usr/local/bin/adam-core` | 原生安装器安装的静态 Go 管理器 |
| `/etc/nowhere/` | Nowhere 配置、密钥、证书 |
| `/etc/snell/` | Snell 主配置；附加端口配置在 `ports/` 下 |
| `/opt/adam-xray/`、`/etc/adam-xray/` | 独立 Xray 二进制、节点配置、转发规则与证书 |
| `/etc/adam-realm/` | Realm 合并配置与规则元数据 |
| `/etc/adam-caddy/`、`/etc/adam-cloudflared/` | Caddy 反代站点与 Cloudflare Tunnel 配置 |
| `/etc/adam/` | 自动维护设置、语言偏好、告警推送配置（`notify.env`，`0600`）与调优原始配置备份 |
| `/var/log/adam-maintain.log` | 保活自愈与自动更新事件日志（`0600`） |

---

## 注意事项

- **Nowhere v3.5.0 Morph 兼容性**：Portal、Vector、Egress、分享链接及 `nowhere fingerprint` 两端必须配置完全相同的 `morph`、`grade`（`full`/`core`）与 `cipher`（`chacha`/`aes`），没有协商也没有回退。启用 `cipher=aes` 需两端均 ≥ `v3.4.0`，启用 `grade=core` 需两端均 ≥ `v3.5.0`；默认 `full` + `chacha` 仍与 `v3.3.0` / `v3.4.0` 互通。
- **REALITY 客户端兼容性**：较新的 Xray 版本要求客户端握手带 `X25519MLKEM768`（并支持可选 ML-DSA-65 `pqv` 验签），旧客户端可能超时。请使用较新的 Xray 内核客户端，或在安装 Xray 时固定旧版本。
- **NTP 时钟同步**：REALITY 已启用 `"maxTimeDiff": 60000`（容忍 ±60 秒偏差），可使用 `adam doctor` 检查时钟同步。
- **云厂商安全组**：脚本只管理本机防火墙（`ufw` / `firewalld`），云厂商控制台的安全组需要自行放行端口。

---

## 致谢

本项目基于或参考了以下开源项目：

- [NodePassProject/Nowhere](https://github.com/NodePassProject/Nowhere) — Nowhere 协议
- [NodePassProject/Anywhere](https://github.com/NodePassProject/Anywhere) — Nowhere 客户端
- [chikacya/nowhere-sh](https://github.com/chikacya/nowhere-sh) — Nowhere 部署脚本
- [Surge Snell](https://kb.nssurge.com/surge-knowledge-base/release-notes/snell) — Snell 协议
- [XTLS/Xray-core](https://github.com/XTLS/Xray-core) — Xray 内核
- [zhboner/realm](https://github.com/zhboner/realm) — Realm 端口转发
- [caddyserver/caddy](https://github.com/caddyserver/caddy) & [cloudflare/cloudflared](https://github.com/cloudflare/cloudflared) — 域名反代与内网穿透
- [MHSanaei/3x-ui](https://github.com/MHSanaei/3x-ui) — 防火墙、Fail2ban 与 VLESS 入站的设计参考
- [Eric86777/vps-tcp-tune](https://github.com/Eric86777/vps-tcp-tune) — Snell 保活与系统调优的设计参考
- [Kylin010/tcpfit](https://github.com/Kylin010/tcpfit) — TCP 调优

## 许可证

[AGPL-3.0](LICENSE)

## 免责声明

本脚本仅供学习与合法用途，请遵守所在地区的法律法规。使用本脚本造成的任何后果由使用者自行承担。
