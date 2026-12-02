#!/bin/sh
set -eu
test -e /.dockerenv
ADAM=$1
proxy=$2
stage=$3
legacy=$4
tmp=$(mktemp -d)
proxy_pid=
cleanup() {
    if test -n "$proxy_pid"; then kill "$proxy_pid" 2>/dev/null || true; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
export ADAM_LANG=en SVC_INIT_OVERRIDE=none ADAM_LEGACY_SCRIPT=/nonexistent
unset ADAM_ROOT_PREFIX GITHUB_TOKEN GH_TOKEN HTTP_PROXY NO_PROXY no_proxy
mkdir -p "$tmp/bin" "$tmp/assets"
export PATH="$tmp/bin:$PATH" TEST_ASSETS="$tmp/assets" TEST_STAGE="$stage" TEST_CALLS="$tmp/calls"
cp "$stage/adam-core-linux-amd64" "$TEST_ASSETS/adam-core-linux-amd64"
(cd "$TEST_ASSETS" && sha256sum adam-core-linux-amd64 > adam-core-linux-amd64.sha256)
export TEST_ADAM_CANDIDATE="$TEST_ASSETS/adam-core-linux-amd64"
cat > "$tmp/bin/curl" <<'TOOL'
#!/bin/sh
set -eu
url=
output=
while test "$#" -gt 0; do
    case "$1" in
        -o|--output) output=$2; shift ;;
        https://*) url=$1 ;;
    esac
    shift
done
test -n "$url"
printf '%s\n' "$url" >> "$TEST_CALLS"
case "$url" in
    https://raw.githubusercontent.com/siyep/nowhere-/main/nowhere-install.sh.sha256*)
        source="$TEST_STAGE/nowhere-install.sh.sha256" ;;
    https://raw.githubusercontent.com/siyep/nowhere-/main/nowhere-install.sh*)
        source="$TEST_STAGE/nowhere-install.sh" ;;
    https://github.com/siyep/nowhere-/releases/download/nowhereV8.91/*)
        source="$TEST_ASSETS/${url##*/}" ;;
    *) exit 1 ;;
esac
if test -n "$output"; then cp "$source" "$output"; else cat "$source"; fi
TOOL
chmod +x "$tmp/bin/curl"
sh "$stage/nowhere-install.sh" --version | grep -Fx 'nowhere-install.sh 8.91'
test ! -e "$TEST_CALLS"
sh "$stage/adam-bootstrap.sh" --from-local "$ADAM" --install-dir "$tmp/local"
test "$("$tmp/local/adam" internal-release)" = 'adam-core-native development'

start_proxy() {
    rm -f "$tmp/address"
    "$proxy" "$tmp" > "$tmp/proxy.log" 2>&1 &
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
}
export TEST_BAD_ADAM_DIGEST=1
start_proxy
if "$tmp/local/adam" update-script --tag nowhereV8.91; then exit 1; fi
test "$("$tmp/local/adam" internal-release)" = 'adam-core-native development'
test ! -e "$tmp/local/adam-core.previous"
kill "$proxy_pid"
wait "$proxy_pid" || true
proxy_pid=
unset TEST_BAD_ADAM_DIGEST
start_proxy
"$tmp/local/adam" update-script --tag nowhereV8.91
test "$("$tmp/local/adam" internal-release)" = 'adam-core-native nowhereV8.91'
test "$("$tmp/local/adam-core.previous" internal-release)" = 'adam-core-native development'
"$tmp/local/adam" update-script | grep -Fx 'Adam is up to date'

mkdir "$tmp/conflict"
mkdir "$tmp/conflict/pz"
if sh "$stage/adam-bootstrap.sh" --install-dir "$tmp/conflict"; then exit 1; fi
test ! -e "$tmp/conflict/adam-core"
test ! -e "$tmp/conflict/adam"
test ! -e "$tmp/conflict/zt"
test -d "$tmp/conflict/pz"

if command -v bash >/dev/null 2>&1; then
    mkdir -p /usr/local/bin
    install -m 755 "$legacy" /usr/local/bin/adam-nowhere-manager.sh
    cat > /usr/local/bin/adam <<'TOOL'
#!/bin/sh
if test -x /usr/local/bin/adam-core; then
    exec /usr/local/bin/adam-core "$@"
fi
exec /usr/local/bin/adam-nowhere-manager.sh "$@"
TOOL
    chmod +x /usr/local/bin/adam
    /usr/local/bin/adam --non-interactive update-script
    test ! -e /usr/local/bin/adam-core
    test "$(sha256sum < /usr/local/bin/adam-nowhere-manager.sh.bak)" = "$(sha256sum < "$legacy")"
    test "$(sha256sum < /usr/local/bin/adam-nowhere-manager.sh)" = "$(sha256sum < "$stage/nowhere-install.sh")"
    /usr/local/bin/adam --non-interactive help | grep -Fq Usage
else
    sh "$stage/nowhere-install.sh" --non-interactive help | grep -Fq Usage
fi
test "$(/usr/local/bin/adam internal-release)" = 'adam-core-native nowhereV8.91'
test "$(readlink /usr/local/bin/zt)" = adam-core
printf 'PASS SHA-verified bootstrap, legacy updater bridge and native update rollback\n'
