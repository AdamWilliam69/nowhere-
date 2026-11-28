#!/usr/bin/env bash
# Adam VPS Manager — Thin Bootstrap Installer for single-binary adam-core (Go)
# Verifies HTTPS TLS>=1.2 + SHA-256 + ELF arch, installs /usr/local/bin/adam-core & shortcuts,
# and falls back cleanly to nowhere-install.sh when a prebuilt binary is not published.
set -euo pipefail

REPO="${ADAM_REPO:-AdamWilliam69/nowhere-}"
BRANCH="${ADAM_BRANCH:-main}"
INSTALL_DIR="${ADAM_INSTALL_DIR:-/usr/local/bin}"
CORE_BIN="${INSTALL_DIR}/adam-core"
LEGACY_BIN="${INSTALL_DIR}/adam-nowhere-manager.sh"
LOCAL_BIN=""
BUILD_SRC=0
FORCE_LEGACY=0

usage() {
    cat << 'EOF'
Usage: adam-bootstrap.sh [OPTIONS] [-- adam-args...]

Options:
  --from-local <path>     Install a locally compiled adam-core ELF binary
  --build-from-source     Build core/ locally with Go (CGO_ENABLED=0) and install
  --legacy-bash           Install nowhere-install.sh directly instead of adam-core
  --install-dir <dir>     Target directory (default: /usr/local/bin)
  -h, --help              Show this help message
EOF
}

secure_fetch() {
    curl --proto '=https' --tlsv1.2 -fsSL --max-time 60 "$@"
}

detect_goarch() {
    case "$(uname -m)" in
        x86_64|amd64)   printf 'amd64' ;;
        aarch64|arm64)  printf 'arm64' ;;
        armv7l|armv6l)  printf 'arm' ;;
        i386|i686)      printf '386' ;;
        *)              return 1 ;;
    esac
}

verify_elf_arch() {
    local f="$1" hdr want_em em
    [ -f "$f" ] && [ ! -L "$f" ] && [ -s "$f" ] || return 1
    hdr="$(od -An -tx1 -N 20 "$f" 2>/dev/null | tr -s ' \t\r\n' ' ' | sed 's/^ //; s/ $//' || true)"
    case "$hdr" in "7f 45 4c 46 "*) ;; *) return 1 ;; esac
    case "$(uname -m)" in
        x86_64|amd64)  want_em="3e 00" ;;
        aarch64|arm64) want_em="b7 00" ;;
        armv7l|armv6l) want_em="28 00" ;;
        i386|i686)     want_em="03 00" ;;
        *)             return 0 ;;
    esac
    em="$(printf '%s\n' "$hdr" | awk '{print $19, $20}')"
    [ "$em" = "$want_em" ]
}

install_shortcuts() {
    local target="$1" name
    install -d -m 755 "$INSTALL_DIR"
    ln -sf "$target" "${INSTALL_DIR}/adam"
    for name in zt pz cxpz cq; do
        local sub=""
        case "$name" in
            zt)   sub="status" ;;
            pz)   sub="config" ;;
            cxpz) sub="reconfig" ;;
            cq)   sub="restart" ;;
        esac
        cat > "${INSTALL_DIR}/${name}" << EOF
#!/usr/bin/env bash
exec "${target}" "${sub}" "\$@"
EOF
        chmod 755 "${INSTALL_DIR}/${name}"
    done
}

install_legacy_bash() {
    local tmp_dir="$1"
    local url="https://raw.githubusercontent.com/${REPO}/${BRANCH}/nowhere-install.sh"
    local sha_url="${url}.sha256"
    echo "[info] Installing legacy Bash manager from ${url} ..."
    secure_fetch -o "${tmp_dir}/nowhere-install.sh" "$url"
    secure_fetch -o "${tmp_dir}/nowhere-install.sh.sha256" "$sha_url"
    local expected actual
    expected="$(awk '{print tolower($1); exit}' "${tmp_dir}/nowhere-install.sh.sha256")"
    actual="$(sha256sum "${tmp_dir}/nowhere-install.sh" | awk '{print $1}')"
    [ -n "$expected" ] && [ "$expected" = "$actual" ] || { echo "[error] SHA-256 mismatch for nowhere-install.sh" >&2; return 1; }
    bash -n "${tmp_dir}/nowhere-install.sh"
    install -d -m 755 "$INSTALL_DIR"
    install -m 755 "${tmp_dir}/nowhere-install.sh" "$LEGACY_BIN"
    install_shortcuts "$LEGACY_BIN"
    echo "[ok] Installed ${LEGACY_BIN} and shortcuts in ${INSTALL_DIR}"
}

PASS_ARGS=()
while [ "$#" -gt 0 ]; do
    case "$1" in
        --from-local)        LOCAL_BIN="${2:-}"; shift 2 ;;
        --build-from-source) BUILD_SRC=1; shift ;;
        --legacy-bash)       FORCE_LEGACY=1; shift ;;
        --install-dir)       INSTALL_DIR="${2:-}"; CORE_BIN="${INSTALL_DIR}/adam-core"; LEGACY_BIN="${INSTALL_DIR}/adam-nowhere-manager.sh"; shift 2 ;;
        -h|--help)           usage; exit 0 ;;
        --)                  shift; PASS_ARGS+=("$@"); break ;;
        *)                   PASS_ARGS+=("$1"); shift ;;
    esac
done

TMP_DIR="$(mktemp -d /tmp/adam-bootstrap.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [ "$FORCE_LEGACY" = "1" ]; then
    install_legacy_bash "$TMP_DIR"
elif [ -n "$LOCAL_BIN" ]; then
    verify_elf_arch "$LOCAL_BIN" || { echo "[error] Invalid or wrong-architecture ELF binary: ${LOCAL_BIN}" >&2; exit 1; }
    install -d -m 755 "$INSTALL_DIR"
    install -m 755 "$LOCAL_BIN" "$CORE_BIN"
    install_shortcuts "$CORE_BIN"
    echo "[ok] Installed adam-core from local binary: ${CORE_BIN}"
elif [ "$BUILD_SRC" = "1" ]; then
    command -v go >/dev/null 2>&1 || { echo "[error] Go toolchain not found for --build-from-source" >&2; exit 1; }
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    [ -f "${SCRIPT_DIR}/core/go.mod" ] || { echo "[error] core/go.mod not found next to adam-bootstrap.sh" >&2; exit 1; }
    (
        cd "${SCRIPT_DIR}/core"
        CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${TMP_DIR}/adam-core" ./cmd/adam
    )
    verify_elf_arch "${TMP_DIR}/adam-core" || { echo "[error] Built binary failed ELF verification" >&2; exit 1; }
    install -d -m 755 "$INSTALL_DIR"
    install -m 755 "${TMP_DIR}/adam-core" "$CORE_BIN"
    install_shortcuts "$CORE_BIN"
    echo "[ok] Built and installed adam-core: ${CORE_BIN}"
else
    ARCH="$(detect_goarch)" || { echo "[warn] Unsupported arch $(uname -m), falling back to Bash script" >&2; install_legacy_bash "$TMP_DIR"; exit 0; }
    ASSET="adam-core-linux-${ARCH}"
    BIN_URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
    SHA_URL="${BIN_URL}.sha256"
    if secure_fetch -o "${TMP_DIR}/${ASSET}" "$BIN_URL" 2>/dev/null && secure_fetch -o "${TMP_DIR}/${ASSET}.sha256" "$SHA_URL" 2>/dev/null; then
        expected="$(awk '{print tolower($1); exit}' "${TMP_DIR}/${ASSET}.sha256")"
        actual="$(sha256sum "${TMP_DIR}/${ASSET}" | awk '{print $1}')"
        if [ -n "$expected" ] && [ "$expected" = "$actual" ] && verify_elf_arch "${TMP_DIR}/${ASSET}"; then
            install -d -m 755 "$INSTALL_DIR"
            install -m 755 "${TMP_DIR}/${ASSET}" "$CORE_BIN"
            install_shortcuts "$CORE_BIN"
            echo "[ok] Installed verified ${CORE_BIN} (${ARCH})"
        else
            echo "[error] Downloaded adam-core failed SHA-256 or ELF verification" >&2
            exit 1
        fi
    else
        echo "[warn] Prebuilt ${ASSET} not available on latest release; falling back to nowhere-install.sh" >&2
        install_legacy_bash "$TMP_DIR"
    fi
fi

if [ "${#PASS_ARGS[@]}" -gt 0 ]; then
    exec "${INSTALL_DIR}/adam" "${PASS_ARGS[@]}"
fi
