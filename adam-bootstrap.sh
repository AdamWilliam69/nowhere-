#!/usr/bin/env bash
# Adam VPS Manager — Thin Bootstrap Installer for single-binary adam-core (Go) + Bash manager
# Pins a tagged GitHub release by default (never releases/latest or main), verifies HTTPS TLS>=1.2 +
# SHA-256 + native ELF arch, installs BOTH /usr/local/bin/adam-core and /usr/local/bin/adam-nowhere-manager.sh,
# and creates unified /usr/local/bin/{adam,zt,pz,cxpz,cq} entrypoints compatible with nowhere-install.sh.
set -euo pipefail

REPO="${ADAM_REPO:-siyep/nowhere-}"
DEFAULT_TAG="nowhereV8.9"
TAG="${ADAM_TAG:-$DEFAULT_TAG}"
INSTALL_DIR="${ADAM_INSTALL_DIR:-/usr/local/bin}"
CORE_BIN="${INSTALL_DIR}/adam-core"
LEGACY_BIN="${INSTALL_DIR}/adam-nowhere-manager.sh"
LOCAL_BIN=""
LOCAL_MANAGER="${ADAM_LOCAL_MANAGER:-}"
BUILD_SRC=0
FORCE_LEGACY=0

usage() {
    cat << EOF
Usage: adam-bootstrap.sh [OPTIONS] [-- adam-args...]

Options:
  --tag <tag>             Pin GitHub release tag (default: ${DEFAULT_TAG})
  --version <ver>         Pin release version (e.g. 8.9 or v8.9 -> nowhereV8.9)
  --from-local <path>     Install a locally compiled adam-core ELF binary
  --legacy-local <path>   Install a local nowhere-install.sh as companion Bash manager
  --build-from-source     Build core/ locally with Go (CGO_ENABLED=0) and install
  --legacy-bash           Install Bash manager (nowhere-install.sh) only from the pinned tag
  --install-dir <dir>     Target directory (default: /usr/local/bin)
  -h, --help              Show this help message
EOF
}

normalize_version_to_tag() {
    local v="$1"
    v="${v#v}"
    v="${v#V}"
    case "$v" in
        nowhereV*) printf '%s' "$v" ;;
        *)         printf 'nowhereV%s' "$v" ;;
    esac
}

validate_tag() {
    local t="$1"
    if [ -z "$t" ] || [[ ! "$t" =~ ^[A-Za-z0-9._-]+$ ]]; then
        echo "[error] Invalid release tag: '${t}' (allowed: letters, digits, '.', '_', '-')" >&2
        exit 1
    fi
}

secure_fetch() {
    curl --proto '=https' --tlsv1.2 -fsSL --max-time 60 "$@"
}

fetch_release_asset() {
    local asset="$1" dest="$2"
    local url="https://github.com/${REPO}/releases/download/${TAG}/${asset}"
    if ! secure_fetch -o "$dest" "$url" 2>/dev/null; then
        echo "[error] Release asset '${asset}' is missing or unreachable for tag '${TAG}'." >&2
        echo "[error] URL: ${url}" >&2
        echo "[hint]  Verify tag '${TAG}' exists and publishes '${asset}': https://github.com/${REPO}/releases/tag/${TAG}" >&2
        return 1
    fi
}

verify_sha256_file() {
    local file="$1" sha_file="$2" label="$3"
    local expected actual
    expected="$(awk '{print tolower($1); exit}' "$sha_file")"
    actual="$(sha256sum "$file" | awk '{print tolower($1)}')"
    if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
        echo "[error] SHA-256 mismatch for ${label} (expected=${expected:-empty}, actual=${actual:-empty})" >&2
        return 1
    fi
}

detect_core_arch() {
    case "$(uname -m)" in
        x86_64|amd64)  printf 'amd64' ;;
        aarch64|arm64) printf 'arm64' ;;
        i386|i486|i586|i686) printf '386' ;;
        armv7l)       printf 'arm' ;;
        *)             return 1 ;;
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
        i386|i486|i586|i686) want_em="03 00" ;;
        *)             return 0 ;;
    esac
    em="$(printf '%s\n' "$hdr" | awk '{print $19, $20}')"
    [ "$em" = "$want_em" ]
}

install_shortcuts() {
    local spec name args stmp
    local bootstrap_url="https://github.com/${REPO}/releases/download/${TAG}/adam-bootstrap.sh"
    install -d -m 755 "$INSTALL_DIR"
    for spec in "adam:" "zt:status" "pz:config" "cxpz:reconfig" "cq:restart"; do
        name="${spec%%:*}"
        args="${spec#*:}"
        stmp="$(mktemp "${INSTALL_DIR}/.${name}.XXXXXX")"
        if [ -n "$args" ]; then
            cat > "$stmp" << EOF
#!/usr/bin/env bash
# Shortcut: ${name} -> adam ${args}
if [ -x "${CORE_BIN}" ]; then
    exec "${CORE_BIN}" ${args} "\$@"
fi
if [ -x "${LEGACY_BIN}" ]; then
    exec "${LEGACY_BIN}" ${args} "\$@"
fi
echo "Adam manager missing / 管理程序缺失: ${CORE_BIN} & ${LEGACY_BIN}" >&2
echo "Fix / 修复: bash <(curl -fsSL ${bootstrap_url})" >&2
exit 1
EOF
        else
            cat > "$stmp" << EOF
#!/usr/bin/env bash
# Unified adam entrypoint: prefers adam-core when present, otherwise runs Bash manager directly
if [ -x "${CORE_BIN}" ]; then
    exec "${CORE_BIN}" "\$@"
fi
if [ -x "${LEGACY_BIN}" ]; then
    exec "${LEGACY_BIN}" "\$@"
fi
echo "Adam manager missing / 管理程序缺失: ${CORE_BIN} & ${LEGACY_BIN}" >&2
echo "Fix / 修复: bash <(curl -fsSL ${bootstrap_url})" >&2
exit 1
EOF
        fi
        chmod 755 "$stmp"
        mv -f "$stmp" "${INSTALL_DIR}/${name}"
    done
}

resolve_script_dir() {
    local src="${BASH_SOURCE[0]:-$0}" dir
    dir="$(dirname "$src" 2>/dev/null || true)"
    if [ -n "$dir" ] && [ -d "$dir" ]; then
        (cd "$dir" 2>/dev/null && pwd) || true
    fi
}

install_bash_manager_from_file() {
    local src_file="$1"
    if [ ! -f "$src_file" ] || [ ! -s "$src_file" ]; then
        echo "[error] Local Bash manager script not found or empty: ${src_file}" >&2
        return 1
    fi
    bash -n "$src_file"
    install -d -m 755 "$INSTALL_DIR"
    install -m 755 "$src_file" "$LEGACY_BIN"
    echo "[ok] Installed Bash manager from local file: ${LEGACY_BIN}"
}

install_bash_manager_from_tag() {
    local tmp_dir="$1"
    echo "[info] Downloading Bash manager nowhere-install.sh from pinned tag '${TAG}' ..."
    fetch_release_asset "nowhere-install.sh" "${tmp_dir}/nowhere-install.sh" || return 1
    fetch_release_asset "nowhere-install.sh.sha256" "${tmp_dir}/nowhere-install.sh.sha256" || return 1
    verify_sha256_file "${tmp_dir}/nowhere-install.sh" "${tmp_dir}/nowhere-install.sh.sha256" "nowhere-install.sh (${TAG})" || return 1
    bash -n "${tmp_dir}/nowhere-install.sh"
    install -d -m 755 "$INSTALL_DIR"
    install -m 755 "${tmp_dir}/nowhere-install.sh" "$LEGACY_BIN"
    echo "[ok] Installed verified Bash manager (${TAG}): ${LEGACY_BIN}"
}

install_companion_bash_manager() {
    local tmp_dir="$1" prefer_local="${2:-0}" script_dir=""
    if [ -n "$LOCAL_MANAGER" ]; then
        install_bash_manager_from_file "$LOCAL_MANAGER"
        return $?
    fi
    if [ "$prefer_local" = "1" ]; then
        script_dir="$(resolve_script_dir)"
        if [ -n "$script_dir" ] && [ -f "${script_dir}/nowhere-install.sh" ]; then
            install_bash_manager_from_file "${script_dir}/nowhere-install.sh"
            return $?
        fi
    fi
    install_bash_manager_from_tag "$tmp_dir"
}

PASS_ARGS=()
while [ "$#" -gt 0 ]; do
    case "$1" in
        --tag)
            [ "$#" -ge 2 ] || { echo "[error] --tag requires a value (e.g. --tag ${DEFAULT_TAG})" >&2; exit 1; }
            TAG="$2"; shift 2 ;;
        --tag=*)
            TAG="${1#--tag=}"; shift ;;
        --version)
            [ "$#" -ge 2 ] || { echo "[error] --version requires a value (e.g. --version 8.9)" >&2; exit 1; }
            TAG="$(normalize_version_to_tag "$2")"; shift 2 ;;
        --version=*)
            TAG="$(normalize_version_to_tag "${1#--version=}")"; shift ;;
        --from-local)
            [ "$#" -ge 2 ] || { echo "[error] --from-local requires a binary path" >&2; exit 1; }
            LOCAL_BIN="$2"; shift 2 ;;
        --legacy-local)
            [ "$#" -ge 2 ] || { echo "[error] --legacy-local requires a script path" >&2; exit 1; }
            LOCAL_MANAGER="$2"; shift 2 ;;
        --build-from-source)
            BUILD_SRC=1; shift ;;
        --legacy-bash)
            FORCE_LEGACY=1; shift ;;
        --install-dir)
            [ "$#" -ge 2 ] || { echo "[error] --install-dir requires a directory path" >&2; exit 1; }
            INSTALL_DIR="$2"
            CORE_BIN="${INSTALL_DIR}/adam-core"
            LEGACY_BIN="${INSTALL_DIR}/adam-nowhere-manager.sh"
            shift 2 ;;
        -h|--help)
            usage; exit 0 ;;
        --)
            shift; PASS_ARGS+=("$@"); break ;;
        *)
            PASS_ARGS+=("$1"); shift ;;
    esac
done

validate_tag "$TAG"

TMP_DIR="$(mktemp -d /tmp/adam-bootstrap.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

if [ "$FORCE_LEGACY" = "1" ]; then
    if [ -n "$LOCAL_MANAGER" ]; then
        install_bash_manager_from_file "$LOCAL_MANAGER"
    else
        install_bash_manager_from_tag "$TMP_DIR"
    fi
    install_shortcuts
    echo "[ok] Installed Bash manager and unified shortcuts in ${INSTALL_DIR} (tag: ${TAG})"
elif [ -n "$LOCAL_BIN" ]; then
    verify_elf_arch "$LOCAL_BIN" || { echo "[error] Invalid or wrong-architecture ELF binary: ${LOCAL_BIN}" >&2; exit 1; }
    install -d -m 755 "$INSTALL_DIR"
    install -m 755 "$LOCAL_BIN" "$CORE_BIN"
    echo "[ok] Installed adam-core from local binary: ${CORE_BIN}"
    install_companion_bash_manager "$TMP_DIR" 1
    install_shortcuts
    echo "[ok] Unified shortcuts ready in ${INSTALL_DIR}: adam, zt, pz, cxpz, cq"
elif [ "$BUILD_SRC" = "1" ]; then
    command -v go >/dev/null 2>&1 || { echo "[error] Go toolchain not found for --build-from-source" >&2; exit 1; }
    SCRIPT_DIR="$(resolve_script_dir)"
    [ -n "$SCRIPT_DIR" ] && [ -f "${SCRIPT_DIR}/core/go.mod" ] || { echo "[error] core/go.mod not found next to adam-bootstrap.sh" >&2; exit 1; }
    (
        cd "${SCRIPT_DIR}/core"
        CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${TMP_DIR}/adam-core" ./cmd/adam
    )
    verify_elf_arch "${TMP_DIR}/adam-core" || { echo "[error] Built binary failed ELF verification" >&2; exit 1; }
    install -d -m 755 "$INSTALL_DIR"
    install -m 755 "${TMP_DIR}/adam-core" "$CORE_BIN"
    echo "[ok] Built and installed adam-core: ${CORE_BIN}"
    install_companion_bash_manager "$TMP_DIR" 1
    install_shortcuts
    echo "[ok] Unified shortcuts ready in ${INSTALL_DIR}: adam, zt, pz, cxpz, cq"
else
    # v8.9 predates the 32-bit release assets. Keep its existing Bash fallback.
    if ! ARCH="$(detect_core_arch)" || { [ "$TAG" = "$DEFAULT_TAG" ] && { [ "$ARCH" = 386 ] || [ "$ARCH" = arm ]; }; }; then
        echo "[warn] No prebuilt adam-core binary for architecture '$(uname -m)' on tag '${TAG}'; installing pinned Bash manager instead." >&2
        install_bash_manager_from_tag "$TMP_DIR"
        install_shortcuts
        echo "[ok] Installed Bash manager (${TAG}) and unified shortcuts in ${INSTALL_DIR}"
    else
        ASSET="adam-core-linux-${ARCH}"
        echo "[info] Downloading ${ASSET} from pinned tag '${TAG}' ..."
        fetch_release_asset "$ASSET" "${TMP_DIR}/${ASSET}" || {
            echo "[hint]  To install only the Bash manager from '${TAG}', run: adam-bootstrap.sh --legacy-bash --tag ${TAG}" >&2
            exit 1
        }
        fetch_release_asset "${ASSET}.sha256" "${TMP_DIR}/${ASSET}.sha256" || exit 1
        verify_sha256_file "${TMP_DIR}/${ASSET}" "${TMP_DIR}/${ASSET}.sha256" "${ASSET} (${TAG})" || exit 1
        verify_elf_arch "${TMP_DIR}/${ASSET}" || {
            echo "[error] Downloaded ${ASSET} failed ELF architecture verification for $(uname -m)" >&2
            exit 1
        }
        install -d -m 755 "$INSTALL_DIR"
        install -m 755 "${TMP_DIR}/${ASSET}" "$CORE_BIN"
        echo "[ok] Installed verified ${CORE_BIN} (${ARCH}, tag: ${TAG})"
        install_companion_bash_manager "$TMP_DIR" 0
        install_shortcuts
        echo "[ok] Unified shortcuts ready in ${INSTALL_DIR}: adam, zt, pz, cxpz, cq"
    fi
fi

if [ "${#PASS_ARGS[@]}" -gt 0 ]; then
    exec "${INSTALL_DIR}/adam" "${PASS_ARGS[@]}"
fi
