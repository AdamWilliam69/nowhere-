#!/bin/sh
# Backup and isolated restore contract for the compiled CLI.
set -eu

ADAM=${1:?pass the path to adam-core}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent
export ADAM_ROOT_PREFIX="$tmp/source" ADAM_BACKUP_DIR="$tmp/backups"
unset ADAM_BACKUP_PASSPHRASE
mkdir -p "$ADAM_ROOT_PREFIX/etc/adam" "$ADAM_ROOT_PREFIX/etc/nowhere/certs/.pair.abc123" \
    "$ADAM_ROOT_PREFIX/etc/adam-xray/forward" "$ADAM_ROOT_PREFIX/etc/letsencrypt/archive/site.example.com" \
    "$ADAM_ROOT_PREFIX/etc/letsencrypt/live/site.example.com"
printf 'en\n' > "$ADAM_ROOT_PREFIX/etc/adam/lang"
printf 'portal\n' > "$ADAM_ROOT_PREFIX/etc/nowhere/role"
printf 'PORT_VALUE="443"\n' > "$ADAM_ROOT_PREFIX/etc/nowhere/nowhere.env"
printf 'FWD_ENABLED="1"\nFWD_LPORT="12000"\n' > "$ADAM_ROOT_PREFIX/etc/adam-xray/forward/f01.env"
printf 'certificate\n' > "$ADAM_ROOT_PREFIX/etc/letsencrypt/archive/site.example.com/fullchain1.pem"
printf 'runtime certificate\n' > "$ADAM_ROOT_PREFIX/etc/nowhere/certs/.pair.abc123/fullchain.pem"
printf '#!/bin/sh\n' > "$ADAM_ROOT_PREFIX/etc/nowhere/cert-sync.sh"
ln -s ../../archive/site.example.com/fullchain1.pem "$ADAM_ROOT_PREFIX/etc/letsencrypt/live/site.example.com/fullchain.pem"
ln -s .pair.abc123 "$ADAM_ROOT_PREFIX/etc/nowhere/certs/active"

"$ADAM" --non-interactive backup
set -- "$ADAM_BACKUP_DIR"/*.tgz
test "$#" -eq 1
plain=$1
test "$(stat -c %a "$plain")" = 600
"$ADAM" restore "$plain" --validate-only
head -c "$(($(stat -c %s "$plain") - 8))" "$plain" > "$tmp/truncated.tgz"
if "$ADAM" restore "$tmp/truncated.tgz" --root "$tmp/truncated" > "$tmp/out" 2>&1; then
    echo 'restore accepted a truncated gzip stream' >&2
    exit 1
fi
test ! -e "$tmp/truncated"
restored="$tmp/restored"
"$ADAM" restore "$plain" --root "$restored"
test "$(cat "$ADAM_ROOT_PREFIX/etc/adam-xray/forward/f01.env")" = "$(cat "$restored/etc/adam-xray/forward/f01.env")"
test "$(cat "$restored/etc/nowhere/nowhere.env")" = 'PORT_VALUE="443"'
test ! -e "$restored/etc/nowhere/cert-sync.sh"
test "$(cat "$restored/etc/letsencrypt/live/site.example.com/fullchain.pem")" = certificate
test "$(cat "$restored/etc/nowhere/certs/active/fullchain.pem")" = 'runtime certificate'
printf 'egress\n' > "$restored/etc/nowhere/role"
if "$ADAM" restore "$plain" --root "$restored" > "$tmp/out" 2>&1; then
    echo 'restore accepted a backup for a different Nowhere role' >&2
    exit 1
fi
test "$(cat "$restored/etc/nowhere/role")" = egress

mkdir -p "$tmp/rollback/etc/nowhere/nowhere.env" "$tmp/rollback/etc/adam"
printf 'zh\n' > "$tmp/rollback/etc/adam/lang"
# The current role is absent when validation runs. A later path conflict must undo the first write.
tar -C "$ADAM_ROOT_PREFIX" -czf "$tmp/rollback.tgz" etc/adam/lang etc/nowhere/nowhere.env
if "$ADAM" restore "$tmp/rollback.tgz" --root "$tmp/rollback" > "$tmp/out" 2>&1; then
    echo 'restore accepted a directory where a configuration file was expected' >&2
    exit 1
fi
test "$(cat "$tmp/rollback/etc/adam/lang")" = zh
test -d "$tmp/rollback/etc/nowhere/nowhere.env"

mkdir -p "$tmp/unsafe/etc/fail2ban/jail.d" "$tmp/unsafe/etc/nowhere/certs"
printf '[sshd]\naction = custom-action\n' > "$tmp/unsafe/etc/fail2ban/jail.d/adam-sshd.local"
tar -C "$tmp/unsafe" -czf "$tmp/unsafe-jail.tgz" etc/fail2ban/jail.d/adam-sshd.local
if "$ADAM" restore "$tmp/unsafe-jail.tgz" --root "$tmp/rejected-jail" > "$tmp/out" 2>&1; then
    echo 'restore accepted an arbitrary Fail2ban action directive' >&2
    exit 1
fi
test ! -e "$tmp/rejected-jail"
ln -s ../../../tmp "$tmp/unsafe/etc/nowhere/certs/active"
tar -C "$tmp/unsafe" -czf "$tmp/unsafe-link.tgz" etc/nowhere/certs/active
if "$ADAM" restore "$tmp/unsafe-link.tgz" --root "$tmp/rejected-link" > "$tmp/out" 2>&1; then
    echo 'restore accepted a certificate link outside its managed directory' >&2
    exit 1
fi
test ! -e "$tmp/rejected-link"

export ADAM_BACKUP_PASSPHRASE='backup-test-password'
"$ADAM" --non-interactive backup --encrypt
set -- "$ADAM_BACKUP_DIR"/*.tgz.enc
test "$#" -eq 1
encrypted=$1
test "$(head -c 8 "$encrypted")" = Salted__
test "$(stat -c %a "$encrypted")" = 600
"$ADAM" --non-interactive restore "$encrypted" --validate-only
if ADAM_BACKUP_PASSPHRASE=incorrect "$ADAM" restore "$encrypted" --validate-only > "$tmp/out" 2>&1; then
    echo 'encrypted restore accepted an incorrect passphrase' >&2
    exit 1
fi
"$ADAM" restore "$encrypted" --root "$tmp/encrypted-restored"
test "$(cat "$tmp/encrypted-restored/etc/nowhere/nowhere.env")" = 'PORT_VALUE="443"'
unset ADAM_BACKUP_PASSPHRASE
if "$ADAM" --non-interactive backup --encrypt > "$tmp/out" 2>&1; then
    echo 'headless encryption accepted a missing passphrase' >&2
    exit 1
fi

# Rotation covers the older timestamp format without touching unrelated files.
touch "$ADAM_BACKUP_DIR/unrelated.tgz"
i=1
while [ "$i" -le 6 ]; do
    old="$ADAM_BACKUP_DIR/adam-backup-2020010$i-000000.tgz"
    touch -t "2020010${i}0000" "$old"
    i=$((i + 1))
done
"$ADAM" backup
set -- "$ADAM_BACKUP_DIR"/adam-backup-*.tgz*
test "$#" -eq 5
test -f "$ADAM_BACKUP_DIR/unrelated.tgz"
echo "PASS backup contract"
