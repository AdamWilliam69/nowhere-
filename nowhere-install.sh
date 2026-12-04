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
    x86_64|amd64) asset=adam-bootstrap-linux-amd64; digest=57aaad7247b929eebfbfd07149544f3c6d2ed92af09f27c191ee2e09a4149f03 ;;
    aarch64|arm64) asset=adam-bootstrap-linux-arm64; digest=9405ef7c122142876231e842d3b3c96b1fd8de5ff0d81252077cf46eb01be2ff ;;
    i386|i486|i586|i686) asset=adam-bootstrap-linux-386; digest=e877edd90fa266cd2c84035a7114bc3c29f32f83e52bf82609ad241bccdbbe00 ;;
    armv7l|armv7|armv8l) asset=adam-bootstrap-linux-arm; digest=cfc8de40677c20927be9bbdb90fd7733cdb82b658c15b8be4e7baa4a48ac4357 ;;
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
