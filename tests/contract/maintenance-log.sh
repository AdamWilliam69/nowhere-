#!/bin/sh
# Run against adam-core in a disposable container with a mock journal.
set -eu
test -e /.dockerenv
ADAM=${1:?pass the path to adam-core}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent JOURNAL_CALLS="$tmp/calls"
unset ADAM_ROOT_PREFIX ADAM_ASSUME_YES ADAM_NON_INTERACTIVE
mkdir -p "$tmp/bin" /var/log
export PATH="$tmp/bin:$PATH"
cat > "$tmp/bin/journalctl" <<'TOOL'
#!/bin/sh
printf '%s\n' "$*" >> "$JOURNAL_CALLS"
case "$*" in
    '-u adam-maintain --no-pager -n 20 -o cat') printf 'last daily output\n' ;;
esac
TOOL
chmod +x "$tmp/bin/journalctl"
i=1
while [ "$i" -le 35 ]; do
    printf 'event %s\n' "$i"
    i=$((i+1))
done > /var/log/adam-maintain.log
"$ADAM" maintain-log > "$tmp/results"
grep -Fxq 'event 6' "$tmp/results"
grep -Fxq 'event 35' "$tmp/results"
grep -Fxq 'last daily output' "$tmp/results"
if grep -Fxq 'event 5' "$tmp/results"; then
    echo 'maintenance log displayed more than 30 entries' >&2
    exit 1
fi
"$ADAM" --non-interactive log-cleanup > "$tmp/results"
if grep -Fxqe '--vacuum-size=200M' "$JOURNAL_CALLS"; then
    echo 'journal vacuum ran without confirmation' >&2
    exit 1
fi
"$ADAM" --yes log-cleanup > "$tmp/results"
grep -Fxqe '--vacuum-size=200M' "$JOURNAL_CALLS"
grep -q 'Log cleanup' "$tmp/results" || grep -iq 'cleanup complete' "$tmp/results"
printf 'PASS maintenance log contract\n'
