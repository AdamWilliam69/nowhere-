[English](/README.md) | [简体中文](/README.zh_CN.md)

# Adam VPS Manager (v8.9)

[![CI — Build, Lint & Test](https://github.com/AdamWilliam69/nowhere-/actions/workflows/ci.yml/badge.svg)](https://github.com/AdamWilliam69/nowhere-/actions/workflows/ci.yml)
[![Release v8.9](https://img.shields.io/badge/release-v8.9-blue)](https://github.com/AdamWilliam69/nowhere-/releases/tag/nowhereV8.9)

An all-in-one interactive & declarative VPS management suite for Linux. From a single menu, direct CLI subcommands, headless `adam apply` profiles, or the static single-binary Go core (`adam-core`), it installs, hardens, and maintains **Nowhere v3.5.0 (NW3)**, **Snell v6**, **Xray (SS2022 / VLESS REALITY / XHTTP / dokodemo-door)**, **Realm**, and **Domain Reverse Proxy (Caddy / Cloudflare Tunnel)** — together with unified certificate/port/service registries, UFW / `firewalld`, Fail2ban, system & network tuning, encrypted backup/restore, alert notifications, multi-client config export, and two-stage self-healing maintenance.

The interactive UI and CLI support both **Simplified Chinese** and **English** (`adam lang zh` / `adam lang en`, `adam --lang en ...`, or `ADAM_LANG=en adam`).

---

## Quick Start & Upgrade

### Option 1 — Combined Bash Manager (`nowhere-install.sh`, v8.9)

```bash
curl -fsSL https://raw.githubusercontent.com/AdamWilliam69/nowhere-/main/nowhere-install.sh -o nowhere-install.sh
bash nowhere-install.sh
```

> Run the installer from the downloaded file. This preserves the script used by the wizard when Adam installs its shortcuts.

Or download and SHA-256-verify directly from [Release v8.9 (`nowhereV8.9`)](https://github.com/AdamWilliam69/nowhere-/releases/tag/nowhereV8.9):

```bash
curl -fsSL https://github.com/AdamWilliam69/nowhere-/releases/download/nowhereV8.9/nowhere-install.sh -o nowhere-install.sh
curl -fsSL https://github.com/AdamWilliam69/nowhere-/releases/download/nowhereV8.9/nowhere-install.sh.sha256 -o nowhere-install.sh.sha256
sha256sum -c nowhere-install.sh.sha256 && bash nowhere-install.sh
```

On first run (or after installing any component), the script installs itself as `/usr/local/bin/adam-nowhere-manager.sh` with unified shortcuts `/usr/local/bin/{adam,zt,pz,cxpz,cq}` (preserving `/usr/local/bin/adam-core` if installed). From then on, run:

```bash
adam
```

### Option 2 — Single-Binary Go Core (`adam-core 8.9-core`) via Thin Bootstrap

```bash
bash <(curl -fsSL https://github.com/AdamWilliam69/nowhere-/releases/download/nowhereV8.9/adam-bootstrap.sh)
```

`adam-bootstrap.sh` downloads from a **pinned release tag** (default `nowhereV8.9`, configurable via `--tag <tag>` or `--version <ver>`, never `releases/latest` or `main`), verifies SHA-256 and native ELF headers, and installs **both** `/usr/local/bin/adam-core` and the companion Bash manager `/usr/local/bin/adam-nowhere-manager.sh` together with unified `/usr/local/bin/{adam,zt,pz,cxpz,cq}` entrypoints — so `adam` (or `adam menu`), shortcuts, `ports sync`, full `backup`, and all protocol wizards work right after install. Use `--legacy-bash` to install only the pinned Bash manager.

### Upgrading an Existing Installation

Run `adam` → **Menu 4 (`Script`)** or `adam update-script` to upgrade in place (enforces strict `.sha256` verification, refuses version downgrades, and rolls back on failure). All 9 release artifacts and `SHA256SUMS` are published at [Release v8.9 (`nowhereV8.9`)](https://github.com/AdamWilliam69/nowhere-/releases/tag/nowhereV8.9).

For unattended automation / provisioning, use `--yes` / `-y`, `--non-interactive`, `ADAM_ASSUME_YES=1`, or declarative `adam apply <profile.env|--env> [--dry-run]`.

---

## Requirements

| Item | Requirement |
| --- | --- |
| OS & Init | Debian 11+ / Ubuntu 20.04+ (`apt`), RHEL / Rocky / Alma / Fedora (`dnf`/`yum`, auto-EPEL), or Alpine (`apk`); supports `systemd`, OpenRC, and non-systemd containers (cron fallback) |
| Architecture | `x86_64` / `arm64` (`adam-core` static ELF published for both; Snell and Xray also support `i386` and `armv7l`) |
| Privileges | `root` (`--version`, `--help`, and `caps` work without `root`) |
| Network | HTTPS access to GitHub and `dl.nssurge.com` (for installation & auto-updates) |
| Optional | Cloudflare API Token (for DNS-01 certificates / Tunnel), read-only `GITHUB_TOKEN` (raises GitHub API limit from 60/hr to 5000/hr) |

The XanMod kernel is `x86_64` only and cannot be used in container-based virtualization such as LXC or OpenVZ.

---

## What's New in v8.9

- Nowhere's Portal wizard shows prompts while holding its maintenance lock and hides authenticated Vector SOCKS input. TLS=1 and TLS=2 connection reports include concrete Anywhere share and import links, plus enabled Vector and Egress links when their trust settings are available.
- Portal apply on systemd uses the same deployment path from Bash and adam-core. It validates the public address and TLS certificate, retains the existing shared key unless explicitly replaced, and reports activation failures. Install the Nowhere binary before applying. Use `adam install-egress` for a local Egress service.
- Binary installs and updates require an upstream SHA-256 digest. Nowhere stages service changes, switches certificate generations as a pair, and restores the previous deployment when activation fails.

## What's New in v8.8

[Release v8.8 (`nowhereV8.8`)](https://github.com/AdamWilliam69/nowhere-/releases/tag/nowhereV8.8) is merged directly into `main` (`SCRIPT_VERSION="8.8"`, `CoreVersion="8.8-core"`, `TARGET_NW_VERSION="v3.5.0"`) and brings **three core upgrade steps** plus the **Nowhere v3.5.0 module update**:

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
  - Pinned thin bootstrapper (`adam-bootstrap.sh`, `--tag`/`--version`, default `nowhereV8.8`) with HTTPS + SHA-256 + ELF arch checks that installs both `adam-core` and `/usr/local/bin/adam-nowhere-manager.sh` with unified shortcuts.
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
```

---

## Command-line Usage

```bash
adam                                       # open the main menu (or 'adam menu'; shows help if Bash manager is absent)
adam --version                             # show script / core version (non-root OK)
adam [--lang zh|en] [--yes] help           # list every subcommand
```

| Area | Examples |
| --- | --- |
| Nowhere | `adam nowhere` · `adam install` · `adam config` · `adam status` · `adam update` · `adam rollback` · `adam probe [--local]` · `adam migrate-tls2` · `adam nowhere-repair` |
| Snell | `adam snell` · `adam snell install` · `adam snell add-port` · `adam snell del-port 30002` · `adam snell health` · `adam snell repair` |
| Xray | `adam xray` · `adam xray add` · `adam xray edit [tag]` · `adam xray links` · `adam xray health` · `adam xray repair` · `adam xray fwd` |
| Realm & Proxy | `adam realm` · `adam proxy` · `adam caddy` · `adam tunnel` |
| Unified Subsystems | `adam certs [list\|check\|sync]` (in `adam-core`: Nowhere certs only; ACME & Caddy/Xray use Bash) · `adam ports [list\|check\|sync]` (`sync` delegates to Bash) · `adam caps [--json]` · `adam apply <profile.env\|--env> [--dry-run]` |
| Firewall & Fail2ban | `adam fw allow 443/tcp,8000-8100` · `adam fw sync` · `adam f2b bantime 1h` · `adam f2b banned` |
| Tuning | `adam tune tcp` · `adam tune xanmod` · `adam tune dns set` · `adam tune prefer ipv4` · `adam tune ipv6 off` |
| Ops & Maintenance | `adam repair` · `adam doctor [--json]` · `adam notify` · `adam export mihomo\|singbox\|surge` · `adam backup [--encrypt]` (full backup delegates to Bash; pure-Go encrypt via `--encrypt --in <tgz> --out <enc>`) · `adam restore <file>` · `adam update-script` · `adam lang [zh\|en]` |

**Nowhere shortcuts**: `zt` (status) · `pz` (config) · `cxpz` (reconfigure) · `cq` (restart)

---

## Repository Structure & Development

This repository maintains modular Bash sources under `src/` (assembled into `nowhere-install.sh` + `nowhere-install.sh.sha256` via `scripts/build.sh`) alongside the pure-Go single-binary core under `core/` and thin bootstrapper `adam-bootstrap.sh`, preserving full compatibility with one-line `curl` installation and SHA-256-verified self-updates.

```text
.
├── nowhere-install.sh             # Built single-file release (generated by scripts/build.sh — do not edit directly)
├── nowhere-install.sh.sha256      # Official SHA-256 checksum for script self-update verification
├── adam-bootstrap.sh              # Thin bootstrap installer for static adam-core binaries (with Bash fallback)
├── core/                          # Pure Go 1.24 single-binary core (adam-core 8.9-core, CGO_ENABLED=0)
│   ├── cmd/adam/                  # CLI entrypoint & end-to-end tests
│   └── internal/                  # apply, backup, cert, config, doctor, i18n, ports, service packages
├── docs/
│   └── adr-single-binary-core.md  # ADR-001: Go vs Rust single-binary core architecture decision
├── src/
│   ├── 00-header.sh               # Version metadata (v8.9 / Nowhere v3.5.0), globals, logging, language loader
│   ├── 10-i18n/en.tsv             # Bilingual zh->en dictionary (auto-validated at build time)
│   ├── 20-lib/                    # Core utils, CSPRNG/sec, FW, F2B, maintain, cert/service/port registries, apply
│   ├── 30-modules/                # Nowhere (v3.5.0), Snell, Xray, Tuning, Realm, Xray-Fwd, Caddy/CF-Tunnel
│   └── 99-main.sh                 # usage(), interactive menu, CLI dispatcher
├── scripts/
│   ├── build.sh                   # Assemble src/ -> nowhere-install.sh + .sha256 (--check for CI)
│   └── lint.sh                    # Build sync + bash -n + security invariants + zero-warning ShellCheck
├── tests/                         # 10 automated Bash suites (regressions, security, E2E, v8.7, v8.8, Nowhere v3.5.0)
└── .github/workflows/             # CI gate (ci.yml) & automated release asset uploader (release.yml)
```

### Build, Lint & Test Locally

```bash
./scripts/build.sh                                      # rebuild nowhere-install.sh & .sha256 from src/
./scripts/lint.sh                                       # verify build sync, I18N, security invariants, 0-warning ShellCheck
for t in tests/test_*.sh; do bash "$t"; done            # run all 9 automated Bash test suites
(cd core && go vet ./... && go test -race ./...)        # vet and test the Go single-binary core
```

---

## File Locations

| Path | Contents |
| --- | --- |
| `/usr/local/bin/adam-nowhere-manager.sh` | Combined Bash management script (`SCRIPT_VERSION="8.9"`) |
| `/usr/local/bin/adam-core` | Static single-binary Go core (`adam-core 8.9-core`, when installed via `adam-bootstrap.sh`) |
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
- **NTP Clock Sync**: REALITY enforces `"maxTimeDiff": 60000` (±60s). Keep NTP enabled (`adam doctor` and `adam xray health` verify clock sync automatically).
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
