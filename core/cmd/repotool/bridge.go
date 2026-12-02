package main

import (
	"fmt"
	"path/filepath"
	"strings"
)

// Only the v8.9 updater consumes this compatibility artifact. It validates
// SCRIPT_VERSION and the ACTION case before executing the response with Bash.
func stageLegacyBridge(out, tag string) error {
	var cases strings.Builder
	for _, arch := range architectures {
		sum, err := fileSum(filepath.Join(out, "adam-bootstrap-linux-"+arch.goarch))
		if err != nil {
			return err
		}
		fmt.Fprintf(&cases, "    %s) asset=adam-bootstrap-linux-%s; digest=%s ;;\n", arch.uname, arch.goarch, sum)
	}
	bridge := strings.NewReplacer(
		"@VERSION@", strings.TrimPrefix(tag, "nowhereV"),
		"@TAG@", tag,
		"@ARCHES@\n", cases.String(),
	).Replace(legacyBridge)
	return newFile(filepath.Join(out, legacyBridgeName), strings.NewReader(bridge), 0o755)
}

const legacyBridge = `#!/bin/sh
# Adam Nowhere v8.9 update bridge
set -eu
SCRIPT_VERSION="@VERSION@"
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
@ARCHES@
    *) echo 'Unsupported architecture.' >&2; exit 1 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --max-filesize 33554432 --max-time 120 \
    -o "$work/$asset" "https://github.com/siyep/nowhere-/releases/download/@TAG@/$asset"
(cd "$work" && printf '%s  %s\n' "$digest" "$asset" | sha256sum -c -)
chmod 755 "$work/$asset"
"$work/$asset" --tag @TAG@ --install-dir /usr/local/bin -- "$@"
`
