# ADR-001: Single-Binary Core Language Selection — Go vs Rust

- **Status:** Accepted
- **Date:** 2026-11-28
- **Target Component:** `adam-core` (single-binary replacement for the 21,600-line Bash management script [`nowhere-install.sh`](https://github.com/siyep/nowhere-/blob/nowhereV8.9/nowhere-install.sh), paired with the [native bootstrapper](../core/cmd/adam-bootstrap/))

---

## 1. Context & Problem Statement

As of v8.8, `nowhere-install.sh` has grown beyond 21,600 lines across 17 modular Bash fragments. While Phase 1 and Phase 2 of v8.8 eliminated critical restore-time root execution bugs (C1/C2), symlink bypasses, TLS renewal races, and cross-distro fragility, Bash remains structurally ill-suited for long-term evolution of a privileged root VPS control plane:

1. **Shell-injection & parsing surface:** Every `.env` load, tar listing, JSON/TOML edit, and subprocess pipeline requires constant vigilance against word-splitting, `set -e` / `pipefail` interactions, SIGPIPE, `eval`/`source` code execution, and GNU vs BusyBox utility divergence (`awk`, `sed`, `flock`, `tar`, `sort -V`).
2. **External interpreter sprawl:** Secure implementations in Bash must shell out to `python3`, `openssl`, `jq`, `awk`, `tar`, and `curl` — any missing tool on a minimal Alpine/Rocky/container image forces error-prone fallback code paths.
3. **Testability & concurrency:** Coordinated port-80 ACME leases, atomic file replacement, and cross-service state management are dramatically simpler and safer in a compiled, strongly typed language with native cryptography, tar/gzip, HTTP/TLS, and unit testing.

We must choose between **Go** and **Rust** for implementing `adam-core` as a single, static, self-contained Linux binary deployed via the native `adam-bootstrap` executable.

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

`adam-core` is built with Go 1.24 and `CGO_ENABLED=0`. The CLI owns menus, profiles, persisted state, transactions, service health, and repair. It invokes the host init system, package managers, ACME clients, and network tools with explicit argument lists.

- **Configuration and state.** The Go manager reads existing `.env` and service files without sourcing them. Each module stages its configuration and recovers the previous files and service state when activation fails. The port registry supplies conflict detection, firewall rules, and kernel reservations.
- **Certificates and backups.** Native certificate checks validate the hostname, validity interval, and key pairing. Nowhere publishes runtime certificate generations and recovers the previous generation on failure. Certbot and acme.sh perform issuance and renewal as external tools. Restore validates archive paths, permissions, and contents before publishing data.
- **Nowhere and apply.** The Portal, Egress, ACME, probe, and share-link packages implement the NW3 configuration and client workflow. Production `adam apply` validates the whole profile under the maintenance lock and uses the same native service operations as the CLI. `--dry-run` only checks the plan.
- **Bootstrap and updates.** `adam-bootstrap` verifies a tagged download, a published SHA-256 checksum, and the native executable before installing it and its shortcuts. `adam update-script` verifies and replaces the installed Go binary. The previous executable remains available at `adam-core.previous`.

## 5. Preparing the v8.9 Transition

The v8.9 updater fetches `nowhere-install.sh` and its checksum from fixed raw URLs on `main`. The updater validates the shell syntax and expects a `SCRIPT_VERSION` header and an action dispatch. The Go staging tool generates this compatibility artifact outside the checkout and pins each native bootstrap binary by SHA-256. Operators can also upgrade directly with the native bootstrapper.

```sh
go -C core run ./cmd/repotool stage "$TAG" "$OUT"
```

At release approval, the tagged release must serve the verified binaries before the raw endpoints serve the staged bridge and matching checksum. The bridge passes the old updater's syntax and version checks. Its version check has no side effects. The first regular `adam` command after the old updater installs the native executable, switches the shortcuts and maintenance schedule, then dispatches that command. If v8.9's daily updater stages the bridge, scheduled jobs keep using the backed-up Bash manager until that first command. Keep the two raw files available for users who upgrade later. The original published v8.9 files remain available from their existing tag. [v8.9 release](https://github.com/siyep/nowhere-/releases/tag/nowhereV8.9)

## 6. Regression Coverage

The distro matrix invokes `adam-core` in isolated Debian 12, Rocky 9, and Alpine 3.22 containers. The reference v8.9 updater in the transition test comes from the original commit. The test groups and fixtures live in [core/contract](../core/contract/).

| Historical suite | Native coverage |
| --- | --- |
| `test_v85_regressions.sh` | Go entropy, environment parsing, verified ELF and downloads, Xray certificates and fingerprints, watchdog and doctor |
| `test_r2_security.sh` | Backup and restore, installer and repair permissions, Xray, Caddy, Nowhere, port ownership |
| `test_v86_enhancements.sh` | Native transition and checksum rollback, encrypted backup, token scoping, alerts, REALITY and client export |
| `test_e2e_install_flows.sh` | Nowhere Portal and Egress, Snell, Xray, forwarding, Realm, Caddy, Tunnel, and native repair |
| `test_r3_bugfixes.sh` | Restore, tuning, verified updates, permissions, and native command routing |
| `test_v87_ux_fixes.sh` | Menus, shortcuts, language, doctor, maintenance, notifications, and exports |
| `test_v88_hardening.sh` | Archive validation, certificate generations, ACME, watchdog, timers, ports, and live restore confirmation |
| `test_v90_subsystems.sh` | Certificate, service and port registries, live profiles including Alpine with OpenRC, TLS migration and rollback |
| `test_nowhere_v350.sh` | NW3 configuration, Morph parameters, portal and client URL parity, fingerprints and local probes |
| `test_nowhere_audit_fixes.sh` | Portal install and draft resume, scoped credentials, private files, ACME exit 2, listener conflicts and recovery |
