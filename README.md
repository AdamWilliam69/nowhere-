[English](/README.md) | [简体中文](/README.zh_CN.md)

# Adam VPS Manager (v9.0)

[![CI — Build, Lint & Test](https://github.com/siyep/nowhere-/actions/workflows/ci.yml/badge.svg)](https://github.com/siyep/nowhere-/actions/workflows/ci.yml)
[![Release v9.0](https://img.shields.io/badge/release-v9.0-blue)](https://github.com/siyep/nowhere-/releases/tag/nowhereV9.0)

Adam is a static Go VPS manager for Linux with an interactive menu, CLI subcommands, and declarative `adam apply` profiles. It installs, hardens, and maintains **Nowhere v3.5.0 (NW3)**, **Snell v6**, **Xray (SS2022 / VLESS REALITY / XHTTP / dokodemo-door)**, **Realm**, and **Domain Reverse Proxy (Caddy / Cloudflare Tunnel)** — together with unified certificate/port/service registries, UFW / `firewalld`, Fail2ban, system & network tuning, encrypted backup/restore, alert notifications, multi-client config export, and two-stage self-healing maintenance.

The interactive UI and CLI support both **Simplified Chinese** and **English** (`adam lang zh` / `adam lang en`, `adam --lang en ...`, or `ADAM_LANG=en adam`).

### Uninstall Adam

Run `sudo adam uninstall-script` in a terminal or choose **11) Uninstall Adam**. Review the firewall and credential cleanup choices, choose whether to purge `/etc/nowhere`, and confirm. Adam stops and removes its managed services before removing its own commands and timers. Nowhere menu option 16 removes the Nowhere service and keeps Adam.

---

## Quick Start & Upgrade

### Install v9.0

Run this command in Bash as `root`. The installer automatically detects your architecture and verifies the bootstrap download against its pinned SHA-256 checksum.

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/siyep/nowhere-/main/nowhere-install.sh)
```

The bootstrap verifies the core's published SHA-256, native ELF header, and embedded release tag. It installs `adam-core` and the `adam`, `zt`, `pz`, `cxpz`, and `cq` entrypoints in `/usr/local/bin`. Run `sudo adam menu` to reopen the menu.

<details>
<summary>Manual download by architecture</summary>

Run the example in a fresh directory. Replace `amd64` with `arm64`, `386`, or `arm` for 64-bit ARM, 32-bit x86, or ARMv7, respectively. [Release v9.0](https://github.com/siyep/nowhere-/releases/tag/nowhereV9.0)

```sh
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fSLO https://github.com/siyep/nowhere-/releases/download/nowhereV9.0/adam-bootstrap-linux-amd64 && \
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fSLO https://github.com/siyep/nowhere-/releases/download/nowhereV9.0/adam-bootstrap-linux-amd64.sha256 && \
sha256sum -c adam-bootstrap-linux-amd64.sha256 && chmod +x adam-bootstrap-linux-amd64 && \
sudo ./adam-bootstrap-linux-amd64 --tag nowhereV9.0
```

</details>

### Build and install locally

```sh
go -C core run ./cmd/repotool build /tmp/adam-build
sudo /tmp/adam-build/adam-bootstrap-linux-amd64 --from-local /tmp/adam-build/adam-core-linux-amd64
sudo adam menu
```

### Upgrade from v8.9

On an existing v8.9 host, run `sudo adam update-script`, then `sudo adam menu`. The transition script installs the verified v9.0 Go binary on first use and forwards the command to it. Existing service identities and configuration paths carry over. [ADR-001](docs/adr-single-binary-core.md)

The original v8.9 installer and checksum are available from the previous release. [Release v8.9](https://github.com/siyep/nowhere-/releases/tag/nowhereV8.9)

Use `--non-interactive` or `adam apply <profile.env|--env> [--dry-run]` for automated provisioning.

---

## Requirements

| Item | Requirement |
| --- | --- |
| OS & Init | Debian 11+ / Ubuntu 20.04+ (`apt`), RHEL / Rocky / Alma / Fedora (`dnf`/`yum`, auto-EPEL), or Alpine (`apk`); supports `systemd`, OpenRC, and non-systemd containers (cron fallback) |
| Architecture | `adam-core` builds for `x86_64`, `arm64`, `i386`, and `armv7l`. Component availability depends on upstream releases. |
| Privileges | `root` (`--version`, `--help`, and `caps` work without `root`) |
| Network | HTTPS access to GitHub and `dl.nssurge.com` (for installation & auto-updates) |
| Optional | Cloudflare API Token (for DNS-01 certificates / Tunnel), read-only `GITHUB_TOKEN` (raises GitHub API limit from 60/hr to 5000/hr) |

The XanMod kernel is `x86_64` only and cannot be used in container-based virtualization such as LXC or OpenVZ.

---

## What's New in v9.0

- The native Go manager now runs the bilingual menus, protocol installers, service maintenance, and `adam apply`.
- The release ships static `adam-core` and bootstrap binaries for Linux amd64, arm64, 386, and ARMv7. Each download has a SHA-256 checksum, and the release includes a `SHA256SUMS` manifest.
- v8.9 hosts can upgrade in place through the transition script. Go installations can use `adam update-script` for future updates and retain the previous binary for rollback.

## What's New in v8.9

The following describes the published v8.9 release.

- Nowhere's Portal wizard shows prompts while holding its maintenance lock and hides authenticated Vector SOCKS input. TLS=1 and TLS=2 connection reports include concrete Anywhere share and import links, plus enabled Vector and Egress links when their trust settings are available.
- Portal apply on systemd uses the same deployment path from Bash and adam-core. It validates the public address and TLS certificate, retains the existing shared key unless explicitly replaced, and reports activation failures. Install the Nowhere binary before applying. Use `adam install-egress` for a local Egress service.
- Binary installs and updates require an upstream SHA-256 digest. Nowhere stages service changes, switches certificate generations as a pair, and restores the previous deployment when activation fails.

## What's New in v8.8

[Release v8.8 (`nowhereV8.8`)](https://github.com/siyep/nowhere-/releases/tag/nowhereV8.8) is merged directly into `main` (`SCRIPT_VERSION="8.8"`, `CoreVersion="8.8-core"`, `TARGET_NW_VERSION="v3.5.0"`) and brings **three core upgrade steps** plus the **Nowhere v3.5.0 module update**:

- **Step 1 — Security, TLS & Keepalive Hardening (`C1–C2`, `H1–H17`)**:
  - **Restore-Time Security (`C1`, `C2`)**: Pre-extract static & content validation (`_restore_validate_archive` via Python `tarfile` + strict Bash fallback) and `nowhere_env_safe` reject `.env` shell injection, unsafe Fail2ban directives (`action*`, `filter`, `logpath`), `renewal-hooks/*`, `cert-sync.sh`, `renewal/*.conf` hooks, and SUID/SGID/sticky bits; extraction enforces `--no-same-owner --no-same-permissions`; symlinks are restricted to canonical Let's Encrypt `live/*.pem -> ../../archive/*/*.pem` targets only (eliminating `//`, `/./`, `..`, and ` -> ` bypasses).
  - **TLS & ACME Reliability (`H1–H7`)**: Dual-stack IPv4/IPv6 DNS validation (removes IPv4-only `--http-01-address 0.0.0.0`), atomic verified cert sync (no `0600` downgrade fallback), `$RENEWED_LINEAGE`-scoped deploy hooks, `acme.sh` exit code `2` (not due) + `--ecc` + `--home` handling, source + runtime (`$CRT_RUNTIME`) expiry/drift checks, explicit `--cert-name`, hardened `migrate-tls2` with atomic rollback, port-80 renewal sentinel (`/run/nowhere-certbot-renewing`), `tls=1` pin refresh on restart, and `adam probe --local` SNI preservation.
  - **Keepalive, Locking, Self-Update & Module Hardening (`H8–H17`)**: Watchdog Stage-1 restart cap (3/30 min) & fail-closed `nowhere_healthy`, BusyBox `flock` + atomic `mkdir`+PID fallback locking, strict SHA-256 self-update (`MAINT_SCRIPT_STRICT_SHA=1`) with downgrade refusal & rollback, non-`source` `state_load` + env `GITHUB_TOKEN` preservation, non-systemd `/etc/cron.d/adam-maintain` fallback, global `--lang zh|en` / `--yes` / `--non-interactive` / non-root `--version`, `dangerous` confirmation guard & max-3 retry cap, Xray `IPIfNonMatch` SSRF defense, SSH lockout abort guard, ghost-Portal detection fix, and Snell / Xray / Realm / Xray-Fwd / Caddy / CF Tunnel / Tuning fixes.
- **Step 2 — Unified Certificate Registry, Service Lifecycle, Port Registry & `adam apply`**:
  - **Unified Cert Registry (`adam certs [list|check|sync]`)**: Single TCP-80 ACME lease coordinator (`cert_reg_acquire_port80` / `cert_reg_release_port80`), atomic verified cert sync (`cert_reg_sync_copy`), `$RENEWED_LINEAGE`-scoped deploy hooks, and cross-service expiry/drift monitoring.
  - **Unified Service Lifecycle & Multi-Distro Completeness (`adam caps`)**: Unified `debian` / `rhel` / `alpine` detection, `systemd` / `openrc` / `none` init abstraction, automatic RHEL/Rocky `epel-release` bootstrap, minimal systemd sandbox profiles + OpenRC script generator, and atomic binary upgrades with automatic rollback.
  - **Unified Port Registry (`adam ports [list|check|sync]`)**: Single TCP/UDP port truth table across SSH, Nowhere, Snell, Xray, Realm, and Caddy with conflict checks, UFW & `firewalld` synchronization (with SSH lockout guard), and `net.ipv4.ip_local_reserved_ports` persistence.
  - **Declarative / Headless `adam apply`**: Non-`source` answer-file / `--env` deployment engine supporting `--dry-run`, `--lang`, `--yes`, and `--non-interactive` across Nowhere (`tls=1` & `tls=2`), Snell, maintenance timers, and firewall sync.
- **Step 3 — Go Single-Binary Core (`adam-core`, `adam-bootstrap.sh`)**:
  - Zero-dependency Go 1.24 stdlib (`CGO_ENABLED=0`) static stripped ELF binaries for `linux/amd64` and `linux/arm64` (`adam-core 8.8-core`) implementing native C1/C2 tar validation, OpenSSL-interoperable AES-256-CBC PBKDF2-HMAC-SHA256 (600,000-iter) archive encryption (`backup --encrypt --in/--out`) & `restore`, native `crypto/x509` Nowhere cert inspection/sync, `caps`, `ports [list|check]`, declarative `apply` (accepting `KEY=VAL` and `KEY="VAL"` profiles), `doctor [--json]`, and transparent delegation to `/usr/local/bin/adam-nowhere-manager.sh` for interactive `menu` / bare `adam`, shortcuts (`zt`/`pz`/`cxpz`/`cq`), `ports sync`, full `backup`, `migrate-tls2`, ACME cert flows, and protocol wizards (see [ADR-001](docs/adr-single-binary-core.md)).
- **Nowhere `v3.5.0` Module Update (`TARGET_NW_VERSION="v3.5.0"`)**:
  - Added Morph `grade` (`full` default / `core`) and `cipher` (`chacha` default / `aes`) across Portal & Egress wizards, saved config/draft files, `nowhere_env_safe`, independent sanitization, Portal / Vector / Egress / Anywhere share-link / Probe URL builders, `nowhere fingerprint` calls (with `NOW_MORPH_TCP_PRELUDE`), and declarative `adam apply` (`APPLY_NOWHERE_MORPH_GRADE`, `APPLY_NOWHERE_MORPH_CIPHER`).
  - Defaults remain `grade=full` + `cipher=chacha` (omitted from default URLs), keeping existing URLs, keys, and certificates unchanged and ensuring legacy `v3.3.0` configs load cleanly.
  - Extended `print_upgrade_notes` with bilingual `v3.4.0` (`cipher=aes`, no negotiation/fallback, QUIC flow-control windows `4 MiB` stream / `16/16/32 MiB` conn / `8/16/32 MiB` send, Linux GNU non-AVX `SIGILL` fix) and `v3.5.0` (`grade=core`, matching `grade` & `cipher` on both peers) reminders.
- **Included from v8.7**:
  - Automatic `/usr/local/bin/adam` shortcut bootstrap on first interactive menu launch and across every component installer (Snell, Xray, Realm, Caddy, Cloudflare Tunnel, Nowhere).
  - Enhanced `adam probe [target] [--local]` with CLI arguments, non-TTY defaults, and automatic loopback (`127.0.0.1`) diagnosis when cloud NAT lacks hairpinning; journal-first TLS fingerprint lookup eliminating spurious `tls connection failed` log noise.
  - Container / `hidepid` resilient diagnostics: `adam doctor` falls back to managed-port matching when `ss -p` hides process names, formats concise versions, reports restricted `ufw` clearly, and distinguishes `unconfigured` vs `not-installed` in `--json`; `xray`/`snell` health checks downgrade read-only `ip_local_reserved_ports` cleanly.
  - Strict cipher validation in `xray_add_ss`, compact ML-DSA-65 `pqv` summary & QR length guard (`>1200` chars), tab-formatted Caddyfile (0 Caddy format warnings), bracketed `[::]:PORT` Xray forward display, aligned bilingual menu banner with script version, and interactive `adam watchdog` summary.
- **Included from v8.6**:
  - **CSPRNG Engine**: Cryptographic randomness across keys, ports, shortIds, paths, and Snell 32–48 char PSKs.
  - **Protocol Anti-Fingerprinting & Post-Quantum**: Xray REALITY multi-shortIds, CSPRNG `spiderX`, `maxTimeDiff: 60000`, ML-DSA-65 (`&pqv=`), RTT latency-ranked SNI selection, XHTTP `xPaddingBytes`, ECDSA P-256 self-signed certs, and `adam xray edit` hot-rotation; Nowhere `HANDSHAKE_TIMEOUT=auto`.
  - **Supply-Chain & Runtime Security**: `secure_curl` (HTTPS TLS ≥ 1.2), official SHA-256/SHA-512 + native ELF verification (minified GitHub JSON & `mawk` compatible), systemd 8-directive sandbox hardening, `.sha256`-verified self-update, and AES-256-CBC (PBKDF2 600k) encrypted backups.
  - **Observability & Self-Healing**: Two-stage Watchdog self-healing (30-min cooldown), `adam notify` (Telegram/Bark/Webhook), NTP sync check, `adam doctor --json`, and `adam export mihomo|singbox|surge`.

---

## Main Menu

```
── Protocols ──
1) Nowhere     Portal / Egress: install, configure, connection info, certificates, versions, repair
2) Snell v6    Install, multiple ports, follow official betas, health check, repair
3) Xray        SS2022 / VLESS: REALITY Vision, XHTTP REALITY/TLS/CDN, VLESS Encryption, hot-edit, dokodemo-door
── System & Forwarding ──
4) Script      Update this script (SHA-256 verified) / reinstall shortcuts
5) Firewall    ufw / firewalld: install, allow and remove ports, sync managed ports, enable / disable
6) Fail2ban    SSH brute-force protection: ban time, banned IPs, enable / disable
7) Tuning      TCP tuning (tcpfit) / XanMod kernel / DNS / IPv4·IPv6 priority / disable IPv6
8) Maintenance Two-stage watchdog / auto-updates / encrypted backup & restore / doctor / repair-all / notify / export
9) Realm       TCP/UDP/WS/WSS port forwarding, batch rules, TOML validation, export/import, repair
10) Proxy      Domain reverse proxy (Caddy auto-HTTPS multi-site & Cloudflare Tunnel)
11) Uninstall Adam
```

---

## Command-line Usage

```bash
adam                                       # open the main menu
adam --version                             # show the Adam version (non-root OK)
adam [--lang zh|en] [--yes] help           # list every subcommand
```

| Area | Examples |
| --- | --- |
| Nowhere | `adam nowhere` · `adam install` · `adam config` · `adam status` · `adam update` · `adam rollback` · `adam probe [--local]` · `adam migrate-tls2` · `adam nowhere-repair` |
| Snell | `adam snell` · `adam snell install` · `adam snell add-port` · `adam snell del-port 30002` · `adam snell health` · `adam snell repair` |
| Xray | `adam xray` · `adam xray add` · `adam xray edit [tag]` · `adam xray links` · `adam xray health` · `adam xray repair` · `adam xray fwd` |
| Realm & Proxy | `adam realm` · `adam proxy` · `adam caddy` · `adam tunnel` |
| Unified Subsystems | `adam certs [list\|check\|sync\|renew\|issue]` · `adam ports [list\|check\|sync]` · `adam caps [--json]` · `adam apply <profile.env\|--env> [--dry-run]` |
| Firewall & Fail2ban | `adam fw allow 443/tcp,8000-8100` · `adam fw sync` · `adam f2b bantime 1h` · `adam f2b banned` |
| Tuning | `adam tune tcp` · `adam tune xanmod` · `adam tune dns set` · `adam tune prefer ipv4` · `adam tune ipv6 off` |
| Ops & Maintenance | `adam repair` · `adam doctor [--json]` · `adam notify` · `adam export mihomo\|singbox\|surge` · `adam backup [--encrypt]` · `adam restore <file>` · `adam update-script` · `adam lang [zh\|en]` |

**Nowhere shortcuts**: `zt` (status) · `pz` (config) · `cxpz` (reconfigure) · `cq` (restart)

---

## Repository Structure & Development

The Go manager lives in `core/`. It owns the menu, service configuration, maintenance, certificates, backups, and live `adam apply`. Init systems, package managers, Certbot, and acme.sh run as external tools. Install acme.sh before using its DNS plugins. The optional TCPFit integration installs and invokes the upstream TCPFit program. Go renders OpenRC service declarations for `openrc-run` and crontab entries that call Adam directly.

- `core/cmd/adam/` contains the CLI and menus.
- `core/internal/` contains the protocol and shared system packages.
- `core/internal/i18n/en.tsv` provides the embedded Chinese and English message catalog.
- `core/contract/` runs the ten black-box suites with Docker on Debian 12, Rocky 9, and Alpine 3.22.
- `core/cmd/repotool/` builds binaries, checks formatting, and stages release assets including the v8.9 compatibility bridge.

```sh
go -C core run ./cmd/repotool lint
go -C core vet ./...
go -C core test -race ./...
go -C core run ./cmd/repotool build /tmp/adam-build
ADAM_CONTRACT_IMAGES="debian:12-slim rockylinux:9 alpine:3.22" go -C core test -count=1 -v -timeout=20m ./contract -run '^TestContracts$'
```

---

## File Locations

| Path | Contents |
| --- | --- |
| `/usr/local/bin/{adam,zt,pz,cxpz,cq}` | Entry points to `adam-core` |
| `/usr/local/bin/adam-core` | Static Go manager installed by the bootstrap |
| `/etc/nowhere/` | Nowhere configuration, keys, and certificates |
| `/etc/snell/` | Snell main configuration; extra ports under `ports/` |
| `/opt/adam-xray/`, `/etc/adam-xray/` | Isolated Xray binary, node configs, forwards, and certificates |
| `/etc/adam-realm/` | Realm merged TOML config and per-rule metadata |
| `/etc/adam-caddy/`, `/etc/adam-cloudflared/` | Caddy reverse proxy sites and Cloudflare Tunnel env |
| `/etc/adam/` | Maintenance config, language preference, alert notification config (`notify.env`, `0600`), tuning backups |
| `/var/log/adam-maintain.log` | Watchdog self-heal and auto-update event log (`0600`) |

---

## Notes

- **Nowhere v3.5.0 Morph compatibility**: Both peers (Portal, Vector, Egress, share links, and `nowhere fingerprint`) must configure the exact same `morph`, `grade` (`full` / `core`), and `cipher` (`chacha` / `aes`) — there is no negotiation or fallback. Enabling `cipher=aes` requires ≥ `v3.4.0` on both ends; enabling `grade=core` requires ≥ `v3.5.0` on both ends. Default `full` + `chacha` remains compatible with `v3.3.0` and `v3.4.0`.
- **REALITY client compatibility**: Recent Xray versions require clients to offer `X25519MLKEM768` in the handshake (and optional ML-DSA-65 `pqv` verification); older clients may time out. Use a modern Xray-core client or pin an older version during Xray installation.
- **NTP Clock Sync**: REALITY enforces `"maxTimeDiff": 60000` (±60s). Check clock synchronization with `adam doctor`.
- **Cloud security groups**: The script manages the local firewall (`ufw` / `firewalld`) only; open ports in your cloud provider's security group separately.

---

## Acknowledgements

This project builds on or takes ideas from:

- [NodePassProject/Nowhere](https://github.com/NodePassProject/Nowhere) — Nowhere protocol
- [NodePassProject/Anywhere](https://github.com/NodePassProject/Anywhere) — Nowhere client
- [chikacya/nowhere-sh](https://github.com/chikacya/nowhere-sh) — Nowhere deployment script
- [Surge Snell](https://kb.nssurge.com/surge-knowledge-base/release-notes/snell) — Snell protocol
- [XTLS/Xray-core](https://github.com/XTLS/Xray-core) — Xray core
- [zhboner/realm](https://github.com/zhboner/realm) — Realm forwarder
- [caddyserver/caddy](https://github.com/caddyserver/caddy) & [cloudflare/cloudflared](https://github.com/cloudflare/cloudflared) — Reverse proxy & Tunnel
- [MHSanaei/3x-ui](https://github.com/MHSanaei/3x-ui) — Design reference for firewall, Fail2ban, and VLESS inbounds
- [Eric86777/vps-tcp-tune](https://github.com/Eric86777/vps-tcp-tune) — Design reference for Snell keep-alive and system tuning
- [Kylin010/tcpfit](https://github.com/Kylin010/tcpfit) — TCP tuning

## License

[AGPL-3.0](LICENSE)

## Disclaimer

This script is intended for learning and lawful use only. Please comply with the laws and regulations where you live. You are solely responsible for any consequences of using it.
