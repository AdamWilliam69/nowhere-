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
    x86_64|amd64) asset=adam-bootstrap-linux-amd64; digest=defac9007a5180a98bca9599c385b24badf8688226de704095ccde8c5397ba5d ;;
    aarch64|arm64) asset=adam-bootstrap-linux-arm64; digest=51870c0a566925a7b6b282c31d3abde0e4c383fd08a518872995335dec760382 ;;
    i386|i486|i586|i686) asset=adam-bootstrap-linux-386; digest=f188cd8f979ed7c11b04929e5b2eb01f51f0897584224f5331dd288d2abf8d09 ;;
    armv7l|armv7|armv8l) asset=adam-bootstrap-linux-arm; digest=4b355ba6376b76d53d9c59d5e887698d3168f05511706ddfe657cab93b3f1adf ;;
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
