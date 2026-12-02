#!/bin/sh
# Adam Nowhere single-binary bootstrap and staged legacy update entrypoint.
set -eu

SCRIPT_VERSION=""
PINNED_TAG=""
BRIDGE=0
ACTION=${1:-}
REPO=siyep/nowhere-
INSTALL_DIR=${ADAM_INSTALL_DIR:-/usr/local/bin}
TAG=${ADAM_TAG:-$PINNED_TAG}
LOCAL=
RUN=0

usage() {
    cat <<'HELP'
Usage: adam-bootstrap.sh --tag nowhereV<VERSION> [--install-dir DIR] [-- adam-args...]
       adam-bootstrap.sh --from-local /path/to/adam-core [--install-dir DIR]
HELP
}

fail() { printf '%s\n' "$*" >&2; exit 1; }

if [ "$BRIDGE" = 1 ]; then
case "$ACTION" in
        --version|-V) printf 'nowhere-install.sh %s\n' "$SCRIPT_VERSION"; exit 0 ;;
        *) RUN=1; TAG=$PINNED_TAG; INSTALL_DIR=/usr/local/bin ;;
esac
    existing="$INSTALL_DIR/adam-core"
    if [ -x "$existing" ]; then
        identity=$(ADAM_LEGACY_SCRIPT=/nonexistent "$existing" internal-release 2>/dev/null || true)
        case "$identity" in
            'adam-core-native nowhereV'*) exec "$existing" "$@" ;;
        esac
    fi
    # v8.9 timers can stage and re-exec this file during maintenance. Keep
    # running the previous scheduler until an operator invokes another command.
    case "$0:$ACTION" in
        /usr/local/bin/adam-nowhere-manager.sh:maintain|/usr/local/bin/adam-nowhere-manager.sh:watchdog)
            backup="$0.bak"
            [ -f "$backup" ] && [ -x "$backup" ] ||
                fail "Legacy maintenance backup is missing. Run adam to finish the migration."
            export ADAM_REEXEC=1
            exec "$backup" "$@"
            ;;
    esac
else
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --tag|--version|--from-local|--install-dir)
                [ "$#" -ge 2 ] || fail "$1 requires an argument"
                case "$1" in
                    --tag) TAG=$2 ;;
                    --version) TAG="nowhereV${2#v}" ;;
                    --from-local) LOCAL=$2 ;;
                    --install-dir) INSTALL_DIR=$2 ;;
                esac
                shift 2 ;;
            -h|--help) usage; exit 0 ;;
            --) shift; RUN=1; break ;;
            *) usage >&2; exit 2 ;;
        esac
    done
fi

case "$INSTALL_DIR" in
    /*) ;;
    *) fail "Installation directory must be absolute." ;;
esac

case "$(uname -m)" in
    x86_64|amd64) arch=amd64; machine=3e; class=02 ;;
    aarch64|arm64) arch=arm64; machine=b7; class=02 ;;
    i386|i486|i586|i686) arch=386; machine=03; class=01 ;;
    armv7l) arch=arm; machine=28; class=01 ;;
    *) fail "Unsupported architecture." ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' 0
trap 'exit 1' HUP INT TERM
candidate="$work/adam-core"
asset="adam-core-linux-$arch"

fetch() {
    curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL \
        --max-filesize "$1" --max-time 120 --output "$2" -- "$3"
}

if [ -n "$LOCAL" ]; then
    [ -f "$LOCAL" ] || fail "Local adam-core file is missing."
    cp -- "$LOCAL" "$candidate"
    TAG=
else
    printf '%s\n' "$TAG" | grep -Eq '^nowhereV[0-9]+(\.[0-9]+){1,3}$' ||
        fail "Supply a tagged Adam release with --tag."
    base="https://github.com/$REPO/releases/download/$TAG"
    if ! fetch 65536 "$work/sums" "$base/$asset.sha256"; then
        fetch 65536 "$work/sums" "$base/SHA256SUMS" || fail "Release checksum is unavailable."
    fi
    expected=$(awk -v name="$asset" '$2 == name && length($1) == 64 && $1 !~ /[^0-9a-fA-F]/ {print tolower($1); exit}' "$work/sums")
    [ -n "$expected" ] || fail "No SHA-256 checksum for $asset."
    fetch 33554432 "$candidate" "$base/$asset" || fail "Release binary is unavailable."
    actual=$(sha256sum "$candidate" | awk '{print $1}')
    [ "$actual" = "$expected" ] || fail "Adam binary checksum mismatch."
fi

header=$(od -An -tx1 -N20 "$candidate" | tr -d ' \n')
case "$header" in
    "7f454c46${class}01"????????????????????"02""00""${machine}""00") ;;
    "7f454c46${class}01"????????????????????"03""00""${machine}""00") ;;
    *) fail "Adam binary is not a native Linux ELF." ;;
esac
chmod 755 "$candidate"
identity=$(ADAM_LEGACY_SCRIPT=/nonexistent "$candidate" internal-release)
case "$identity" in
    'adam-core-native '*) ;;
    *) fail "The binary did not pass the native Adam smoke test." ;;
esac
if [ -n "$TAG" ]; then
    [ "$identity" = "adam-core-native $TAG" ] || fail "Adam release tag mismatch."
fi
"$candidate" install-core --dir "$INSTALL_DIR" --tag "$TAG"
if [ "$RUN" = 1 ]; then
    rm -rf "$work"
    trap - 0 HUP INT TERM
    exec "$INSTALL_DIR/adam-core" "$@"
fi
