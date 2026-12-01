# ADR-001: Single-Binary Core Language Selection — Go vs Rust

- **Status:** Accepted
- **Date:** 2026-11-28
- **Target Component:** `adam-core` (single-binary replacement for the 21,600-line Bash management script [`nowhere-install.sh`](../nowhere-install.sh), paired with thin bootstrapper [`adam-bootstrap.sh`](../adam-bootstrap.sh))

---

## 1. Context & Problem Statement

As of v8.8, `nowhere-install.sh` has grown beyond 21,600 lines across 17 modular Bash fragments. While Phase 1 and Phase 2 of v8.8 eliminated critical restore-time root execution bugs (C1/C2), symlink bypasses, TLS renewal races, and cross-distro fragility, Bash remains structurally ill-suited for long-term evolution of a privileged root VPS control plane:

1. **Shell-injection & parsing surface:** Every `.env` load, tar listing, JSON/TOML edit, and subprocess pipeline requires constant vigilance against word-splitting, `set -e` / `pipefail` interactions, SIGPIPE, `eval`/`source` code execution, and GNU vs BusyBox utility divergence (`awk`, `sed`, `flock`, `tar`, `sort -V`).
2. **External interpreter sprawl:** Secure implementations in Bash must shell out to `python3`, `openssl`, `jq`, `awk`, `tar`, and `curl` — any missing tool on a minimal Alpine/Rocky/container image forces error-prone fallback code paths.
3. **Testability & concurrency:** Coordinated port-80 ACME leases, atomic file replacement, and cross-service state management are dramatically simpler and safer in a compiled, strongly typed language with native cryptography, tar/gzip, HTTP/TLS, and unit testing.

We must choose between **Go** and **Rust** for implementing `adam-core` as a single, static, self-contained Linux binary deployed via a thin POSIX/Bash bootstrapper (`adam-bootstrap.sh`).

---

## 2. Evaluation Matrix (Go vs Rust)

| Criterion | Go (1.24, `CGO_ENABLED=0`) | Rust (1.100, `musl` target) | Winner |
| --- | --- | --- | --- |
| **1. Binary Size** | `~2.5–4.5 MB` stripped (`-ldflags="-s -w"`, pure stdlib); `~7–12 MB` with full ACME/SSH/D-Bus deps. Fits trivially in any VPS (even 10 GB disks) and downloads in `<0.5s`. | `~1.5–3.5 MB` with `opt-level = "z"`, `lto = true`, `strip = true`, `panic = "abort"`; `~5–10 MB` with `tokio` + `rustls` + `reqwest`. | **Rust** (slight edge, ~1–2 MB smaller; both are well under 10 MB) |
| **2. Startup Time** | `~3–8 ms` cold start (vs `150–400 ms` for Bash + `python3`/`openssl` spawns). Negligible for CLI, cron, and 5-minute watchdog runs. | `~1–3 ms` cold start (no runtime/GC initialization). | **Rust** (slight edge; both are instantaneous for an admin CLI) |
| **3. Cross-Compilation** | **First-class zero-toolchain cross-compilation:** `CGO_ENABLED=0 GOOS=linux GOARCH=amd64\|arm64\|arm\|386 go build` produces 100% static binaries with zero C linker, zero cross-sysroot, and zero glibc/musl incompatibilities (runs identically on Debian 11, Ubuntu 24.04, Rocky 9, and Alpine musl) in `~1–2s`. | Requires adding `*-unknown-linux-musl` targets, `musl-tools` / `zigbuild` / `cross`, and careful C-crate avoidance (OpenSSL vs `rustls` / `ring`). Full release cross-builds take `~30–120s` in CI. | **Go** (decisive) |
| **4. Stdlib & Ecosystem (ACME, systemd, SSH, TOML, JSON, Crypto)** | **Unmatched stdlib battery pack:** `crypto/tls`, `crypto/x509`, `crypto/aes`, `crypto/pbkdf2` (Go 1.24), `crypto/ecdsa`, `crypto/rsa`, `crypto/ed25519`, `encoding/json`, `archive/tar`, `compress/gzip`, `net/http`, `net/netip` all ship in stdlib — enabling a **zero-external-dependency** core with OpenSSL-compatible PBKDF2 backups, native x509 inspection, and hardened tar validation. Mature first-party/ecosystem extensions: `golang.org/x/crypto/acme` (and Caddy's `certmagic`), `coreos/go-systemd/v22`, `golang.org/x/crypto/ssh`, `BurntSushi/toml`. | Minimal stdlib (no HTTP, TLS, x509, JSON, tar, gzip, PBKDF2, or regex in `std`). Requires assembling and maintaining 15–40+ crates (`serde`, `serde_json`, `toml`, `tar`, `flate2`, `rustls`, `x509-parser`, `instant-acme`, `aes`/`cbc`/`pbkdf2`, `zbus`, `russh`, `tokio`), expanding supply-chain audit surface and Cargo lockfile churn. | **Go** (decisive) |
| **5. Memory Safety** | Memory-safe with garbage collection, bounds checking, and built-in `-race` detector. Eliminates buffer overflows, use-after-free, and C memory bugs. Minor GC overhead is irrelevant for a short-lived CLI/watchdog. | Compile-time memory safety and data-race freedom via ownership/borrow checker with zero GC pauses. Superior for long-running high-throughput packet-forwarding data planes. | **Rust** (stronger static guarantees; Go is already fully sufficient for a control-plane CLI) |
| **6. Long-Term Maintenance** | Minimal orthogonal language spec, backward-compatibility guarantee (Go 1 compatibility promise), ~1s edit-test cycle (`go test ./...`), built-in `go vet`/`gofmt`, and **exact ecosystem alignment**: almost every managed proxy/service in this repo (`Xray-core`, `Caddy`, `cloudflared`, `sing-box`, `mihomo`) is written in Go. Contributors and VPS operators can read, audit, and patch `core/` immediately. | Steeper learning curve (lifetimes, async runtime split `tokio` vs sync, proc-macro compile times). Better justified for the data plane (e.g. `realm`) than a root configuration/orchestration CLI. | **Go** (decisive) |

---

## 3. Decision

We select **Go (`go 1.24+`, `CGO_ENABLED=0`)** for `adam-core`.

### Key Reasons

1. **Zero-dependency security-critical core:** Using Go 1.24's standard library alone (`archive/tar`, `compress/gzip`, `crypto/x509`, `crypto/aes`, `crypto/pbkdf2`, `encoding/json`, `net/netip`, `os/exec`), `adam-core` implements C1/C2-safe archive validation, byte-for-byte OpenSSL-compatible AES-256-CBC PBKDF2 (600,000-iter) backup encryption/decryption, native X.509 certificate/keypair verification and expiry inspection, non-shell `.env` parsing, and structured `doctor --json` output with **zero third-party dependencies** to audit or vendor.
2. **Effortless static multi-distro/multi-arch builds:** One `go build` invocation cross-compiles completely static ELF binaries for `linux/amd64`, `linux/arm64`, `linux/arm`, and `linux/386` that execute identically across Debian, Ubuntu, RHEL/Rocky, and Alpine musl without libc mismatches.
3. **Ecosystem & ACME/systemd alignment:** When adding embedded ACME (HTTP-01 / DNS-01) or native D-Bus systemd management in follow-up milestones, Go provides battle-tested libraries (`golang.org/x/crypto/acme`, `certmagic`, `coreos/go-systemd/v22`, `golang.org/x/crypto/ssh`, `BurntSushi/toml`) written in the same language as the managed proxy ecosystem (`Xray-core`, `Caddy`, `cloudflared`).
4. **Right tool for the control plane:** Rust's advantages (zero-GC predictable tail latency and ~1–2 MB smaller stripped binaries) are vital for a high-PPS packet forwarder like `realm`, but bring disproportionate cross-compilation, crate-graph, and contributor-onboarding overhead to an administrative CLI and 5-minute watchdog.

---

## 4. Architecture & Compatibility Strategy

- **Binary layout (`core/`):**
  - `core/cmd/adam`: CLI entrypoint supporting `--lang zh|en`, `--yes`/`-y`, `--non-interactive`, `--version`/`-V`, `help`, `lang`, `caps`, `certs [list|check|sync]` (Nowhere certs only), `cert-status`, `ports [list|check|sync]`, `doctor [--json]`, `generate-key`, `apply`, sandbox `restore`, and managed configuration backups with optional OpenSSL-compatible encryption. Bare `adam` (when `/usr/local/bin/adam-nowhere-manager.sh` is present), `menu`, `migrate-tls2`, live `restore`, ACME issuance/renewal (and Caddy/Xray certs), shortcuts (`zt`/`pz`/`cxpz`/`cq`), and all interactive protocol wizards delegate transparently to `/usr/local/bin/adam-nowhere-manager.sh` (printing an actionable bilingual install hint if the Bash manager is absent).
  - `core/internal/i18n`: bilingual `zh`/`en` resolver (`--lang` > `ADAM_LANG` > `/etc/adam/lang` > `zh`).
  - `core/internal/config`: non-shell `.env` parser/validator (strict double-quoted for `/etc/nowhere/nowhere.env`, plus safe unquoted `KEY=VAL` profile parser for `adam apply`) and atomic `0600` writer matching `nowhere_env_safe`.
  - `core/internal/cert`: native `crypto/x509` verification, keypair matching, expiry/drift checks, atomic Nowhere certificate generation swaps with `0640` runtime files, and `$RENEWED_LINEAGE`-scoped deploy hook generator for Nowhere certs.
  - `core/internal/backup`: C1/C2 hardened tar validator & extractor + OpenSSL-interoperable AES-256-CBC PBKDF2-HMAC-SHA256 encrypt/decrypt.
  - `core/internal/service`: multi-distro/init (`systemd`/`openrc`/`none`) capability detection, minimal sandbox unit generation, and atomic binary upgrade with automatic rollback.
  - `core/internal/ports`: unified TCP/UDP port registry, conflict checker, UFW and `firewalld` synchronization with SSH lockout protection, and an `ip_local_reserved_ports` writer.
  - `core/internal/apply` validates and stages profiles under an isolated root. Live `adam apply --dry-run` validates profiles and listeners in Go. Live configuration changes delegate to the Bash manager for certificate issuance, maintenance locking, firewall changes, and verified activation.
  - `core/internal/doctor`: structured diagnostics emitting the same JSON schema as Bash `adam doctor --json`, plus per-service plain-text status output.
- **Thin bootstrapper (`adam-bootstrap.sh`):**
  - Pins a tagged GitHub release by default (`--tag` / `--version`, default `nowhereV8.9`; never uses `releases/latest` or `main`), verifies HTTPS download + SHA-256 + ELF architecture header, installs **both** `/usr/local/bin/adam-core` and the companion Bash manager `/usr/local/bin/adam-nowhere-manager.sh` from the same pinned tag, and writes unified `/usr/local/bin/{adam,zt,pz,cxpz,cq}` wrappers (shared with `nowhere-install.sh` so neither installer clobbers the other). Supports `--from-local`, `--legacy-local`, `--build-from-source`, and `--legacy-bash` (pinned to the same tag), returning a clear error if the requested tagged asset is missing.

---

## 5. Consequences & Future Evolution

- **Positive:** Eliminates entire classes of shell-injection and BusyBox/GNU portability bugs; cuts CLI startup & backup-validation latency by >10x; enables fast, hermetic `go test ./...` testing across all modules.
- **Trade-offs:** Releases will publish prebuilt `adam-core-linux-{amd64,arm64}` binaries + `.sha256` alongside `nowhere-install.sh` during the transition period until interactive TUI menus are fully ported into `core/`.
