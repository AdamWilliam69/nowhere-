#!/bin/sh
set -eu
test -e /.dockerenv
ADAM=${1:?pass the path to adam-core}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent
export SSH_CONNECTION='192.0.2.4 40500 192.0.2.1 2255'
export PATH="$tmp/bin:$PATH" FW_CALLS="$tmp/calls" FW_RULES="$tmp/rules" FW_ACTIVE="$tmp/active"
unset ADAM_ROOT_PREFIX ADAM_ASSUME_YES ADAM_NON_INTERACTIVE
mkdir "$tmp/bin"
cat > "$tmp/bin/ufw" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$FW_CALLS"
case "$*" in
    status|'status verbose')
        if test -e "$FW_ACTIVE"; then echo 'Status: active'; else echo 'Status: inactive'; fi ;;
    'show added') if test -e "$FW_RULES"; then cat "$FW_RULES"; fi ;;
    'status numbered')
        printf '%s\n' '[ 1] 443/tcp      ALLOW IN    Anywhere' \
            '[ 2] 2254:2256/tcp LIMIT IN    Anywhere' \
            '[ 3] 9090/udp     ALLOW IN    Anywhere' ;;
    'allow 2255/tcp')
        test "${REJECT_SSH-0}" != 1 || exit 1
        printf '%s\n' 'ufw limit in log from any to any port 2255 proto tcp comment "SSH login"' >> "$FW_RULES" ;;
    '--force enable') touch "$FW_ACTIVE" ;;
    disable) rm -f "$FW_ACTIVE" ;;
esac
TOOL
cat > "$tmp/bin/ss" <<'TOOL'
#!/bin/sh
case "$*" in
    '-H -tulnp')
        printf '%s\n' 'tcp LISTEN 0 50 0.0.0.0:8443 0.0.0.0:*' \
            'tcp LISTEN 0 50 127.0.0.1:9999 0.0.0.0:*' ;;
esac
TOOL
chmod +x "$tmp/bin/"*
"$ADAM" firewall status | grep -Fx 'Status: inactive'
if "$ADAM" --yes fw allow 443 '8000-9000/udp,invalid'; then exit 1; fi
if grep -q '^allow ' "$FW_CALLS"; then exit 1; fi
"$ADAM" fw allow 443 '8000-8001' '9000:9001/udp'
grep -Fx 'allow 443' "$FW_CALLS"
grep -Fx 'allow 8000:8001/tcp' "$FW_CALLS"
grep -Fx 'allow 8000:8001/udp' "$FW_CALLS"
grep -Fx 'allow 9000:9001/udp' "$FW_CALLS"
: > "$FW_CALLS"
if REJECT_SSH=1 "$ADAM" --yes fw on; then exit 1; fi
test ! -e "$FW_ACTIVE"
grep -Fx 'allow 2255/tcp' "$FW_CALLS"
"$ADAM" --non-interactive fw on > "$tmp/enable"
grep -Fq '8443/tcp' "$tmp/enable"
if grep -Fq '9999/tcp' "$tmp/enable"; then exit 1; fi
test ! -e "$FW_ACTIVE"
"$ADAM" fw list | grep -Fq 'proto tcp comment "SSH login"'
"$ADAM" --yes fw on
test -e "$FW_ACTIVE"
: > "$FW_CALLS"
"$ADAM" --yes fw deny '2254-2256,2255/udp'
grep -Fx 'delete allow 2254:2256/udp' "$FW_CALLS"
grep -Fx 'delete allow 2255/udp' "$FW_CALLS"
if grep -Fxq 'delete allow 2254:2256/tcp' "$FW_CALLS"; then exit 1; fi
: > "$FW_CALLS"
"$ADAM" --non-interactive fw delete-number 1,2,3,3
test "$(sed -n 's/^--force delete //p' "$FW_CALLS")" = "$(printf '3\n1')"
"$ADAM" --yes fw off
test ! -e "$FW_ACTIVE"
printf 'PASS firewall management contract\n'
