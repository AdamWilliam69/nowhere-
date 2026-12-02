#!/bin/sh
set -eu
test -e /.dockerenv
ADAM=${1:?pass the path to adam-core}
fixture=${2:?pass the release proxy fixture}
tmp=$(mktemp -d)
proxy_pid=
cleanup() {
    if test -n "$proxy_pid"; then kill "$proxy_pid" 2>/dev/null || true; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT="$tmp/manager.sh" SVC_INIT_OVERRIDE=none
unset ADAM_ROOT_PREFIX GITHUB_TOKEN HTTP_PROXY NO_PROXY no_proxy
mkdir -p "$tmp/bin" /etc/adam
export PATH="$tmp/bin:$PATH" TEST_CALLS="$tmp/calls"
"$fixture" "$tmp" > "$tmp/proxy.log" 2>&1 &
proxy_pid=$!
i=0
until test -s "$tmp/address"; do
    kill -0 "$proxy_pid"
    i=$((i + 1))
    test "$i" -lt 100
    sleep 0.1
done
HTTPS_PROXY="http://$(cat "$tmp/address")"
export HTTPS_PROXY SSL_CERT_FILE="$tmp/ca.pem"
cat > "$ADAM_LEGACY_SCRIPT" <<'TOOL'
#!/bin/sh
# Adam Nowhere manager fixture
SCRIPT_VERSION="8.9"
ACTION=${1:-}
case "$ACTION" in
    --version) printf '%s\n' "$SCRIPT_VERSION" ;;
    *) exit 19 ;;
esac
TOOL
printf 'MAINT_SCRIPT_AUTO="1"\nMAINT_SCRIPT_STRICT_SHA="1"\n' > /etc/adam/maintain.env
cat > "$tmp/bin/bash" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$TEST_CALLS"
shift 2
if test "$1" = "-n"; then
    shift 2
    exec /bin/sh -n "$@"
fi
test "$1" = "--"
shift
test "${2-}" = "--version"
if test "${REJECT_NEW_SCRIPT-0}" = 1 && test "$1" = "$ADAM_LEGACY_SCRIPT" &&
        grep -Fq 'SCRIPT_VERSION="8.91"' "$1"; then
    exit 1
fi
exec /bin/sh "$@"
TOOL
chmod +x "$tmp/bin/bash" "$ADAM_LEGACY_SCRIPT"
REJECT_NEW_SCRIPT=1 "$ADAM" maintain
test "$("$ADAM_LEGACY_SCRIPT" --version)" = 8.9
grep -Fq 'Companion update: rolled back to the previous binary' /var/log/adam-maintain.log
"$ADAM" maintain
test "$("$ADAM_LEGACY_SCRIPT" --version)" = 8.91
test "$("$ADAM_LEGACY_SCRIPT.bak" --version)" = 8.9
grep -Fq 'Companion updated to 8.91' /var/log/adam-maintain.log
printf 'PASS scheduled companion update without maintenance delegation\n'
