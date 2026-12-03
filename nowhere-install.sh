#!/bin/sh
# Adam Nowhere v8.9 update bridge
set -eu
SCRIPT_VERSION="9.0"
ACTION=${1:-}
case "$ACTION" in
    --version|-V) printf 'nowhere-install.sh %s\n' "$SCRIPT_VERSION"; exit 0 ;;
esac
if [ -x /usr/local/bin/adam-core ] &&
    /usr/local/bin/adam-core internal-release 2>/dev/null | grep -q '^adam-core-native nowhereV'; then
    exec /usr/local/bin/adam-core "$@"
fi
case "$0:$ACTION" in
    /usr/local/bin/adam-nowhere-manager.sh:maintain|/usr/local/bin/adam-nowhere-manager.sh:watchdog)
        if [ -x "$0.bak" ]; then export ADAM_REEXEC=1; exec "$0.bak" "$@"; fi;;
esac
case "$(uname -m)" in
    x86_64|amd64) asset=adam-bootstrap-linux-amd64; digest=3b8724bca195d0102e161f924f898f5aac1855477895c96a79270e0725eab4eb ;;
    aarch64|arm64) asset=adam-bootstrap-linux-arm64; digest=05d650fdc62463b761b60b8da614bede72ef57bf53297ae44b796cadf885f053 ;;
    i386|i486|i586|i686) asset=adam-bootstrap-linux-386; digest=67d7fb1b73f18d117d1610d5d66150928cb90481e22e8f8a33b4c59f4964d557 ;;
    armv7l|armv7|armv8l) asset=adam-bootstrap-linux-arm; digest=cb98aa23dedbb2aff6af817c7c1f9b9bc5f44e37ca7fed920f0c29cd57cda415 ;;
    *) echo 'Unsupported architecture.' >&2; exit 1 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --max-filesize 33554432 --max-time 120 \
    -o "$work/$asset" "https://github.com/siyep/nowhere-/releases/download/nowhereV9.0/$asset"
(cd "$work" && printf '%s  %s\n' "$digest" "$asset" | sha256sum -c -)
chmod 755 "$work/$asset"
"$work/$asset" --tag nowhereV9.0 --install-dir /usr/local/bin -- "$@"
