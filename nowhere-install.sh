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
    x86_64|amd64) asset=adam-bootstrap-linux-amd64; digest=ad7f9c565bf308ea2e0a418e5975afeae36addcef72cb3e2d8272897b4b19b67 ;;
    aarch64|arm64) asset=adam-bootstrap-linux-arm64; digest=8287dc7da0f20da7c5afe1f37f0e0dea64520f5179474e0c9ec976ef0ca21b5e ;;
    i386|i486|i586|i686) asset=adam-bootstrap-linux-386; digest=82a195d282221aa543c04981b6ee846d0592dadf7cad995c63c8a3b6e8422009 ;;
    armv7l|armv7|armv8l) asset=adam-bootstrap-linux-arm; digest=b6661157e43c59f442c6aa95dbe2cbc3f541a41ff1220562b864cd6d563616a8 ;;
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
