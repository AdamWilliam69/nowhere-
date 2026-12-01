#!/bin/sh
# Run only in a disposable container with simulated package and init tools.
set -eu
test -e /.dockerenv
ADAM=${1:?pass the path to adam-core}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent SVC_INIT_OVERRIDE=systemd
unset ADAM_ROOT_PREFIX
export TEST_LOG="$tmp/log" TEST_UPGRADED="$tmp/upgraded"
export SSH_CONNECTION='2001:db8::12 47339 2001:db8::13 2022'
package_manager=$("$ADAM" caps | sed -n 's/^pkg_mgr=//p')
case "$package_manager" in
    apt) package_manager=apt-get; expected='apt-get install -y -qq --only-upgrade fail2ban' ;;
    dnf|yum) expected="$package_manager upgrade -y -q fail2ban" ;;
    apk) expected='apk upgrade fail2ban' ;;
    *) echo "unsupported test package manager $package_manager" >&2; exit 1 ;;
esac
mkdir -p "$tmp/bin" /etc/fail2ban/jail.d
export PATH="$tmp/bin:$PATH"
cat > /etc/fail2ban/jail.d/adam-sshd.local <<'JAIL'
[sshd]
enabled = true
port = 22
backend = systemd
banaction = nftables[type=multiport]
bantime = 30m
findtime = 10m
maxretry = 5
ignoreip = 127.0.0.1/8 ::1
JAIL
cat > "$tmp/bin/$package_manager" <<'TOOL'
#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TEST_LOG"
case "$*" in *upgrade*fail2ban*) touch "$TEST_UPGRADED" ;; esac
TOOL
cat > "$tmp/bin/systemctl" <<'TOOL'
#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TEST_LOG"
if [ "$*" = 'restart -- fail2ban' ] && [ ! -e "$TEST_UPGRADED" ]; then
    exit 1
fi
TOOL
cat > "$tmp/bin/journalctl" <<'TOOL'
#!/bin/sh
printf "ModuleNotFoundError: No module named 'asynchat'\n"
TOOL
cat > "$tmp/bin/fail2ban-client" <<'TOOL'
#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> "$TEST_LOG"
case "$*" in
    status) printf 'Jail list: sshd\n' ;;
    'status sshd') printf 'Currently banned: 0\n' ;;
esac
TOOL
chmod +x "$tmp/bin/"*
"$ADAM" f2b restart
grep -Fxq "$expected" "$TEST_LOG"
test "$(grep -c '^systemctl restart -- fail2ban$' "$TEST_LOG")" -eq 2
grep -q '^port = 2022$' /etc/fail2ban/jail.d/adam-sshd.local
"$ADAM" f2b bantime 35
grep -q '^bantime = 35m$' /etc/fail2ban/jail.d/adam-sshd.local
if "$ADAM" f2b ban 2001:0DB8:0000:0000:0000:0000:0000:0012 > "$tmp/out" 2>&1; then
    echo 'Fail2ban accepted the current SSH client address' >&2
    exit 1
fi
grep -q 'current SSH client' "$tmp/out"
"$ADAM" f2b ban 192.0.2.55
grep -q '^fail2ban-client set sshd banip 192.0.2.55$' "$TEST_LOG"
"$ADAM" f2b banned | grep -q 'Currently banned: 0'
echo "PASS Fail2ban contract"
