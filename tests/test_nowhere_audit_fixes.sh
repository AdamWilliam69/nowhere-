#!/usr/bin/env bash
# shellcheck disable=SC1090,SC1091,SC2034
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
test_root="$(mktemp -d)"
trap 'rm -rf -- "$test_root"' EXIT
sed '/^\[ "\$EUID" -ne 0 \]/d; /^case "\$ACTION" in/,$d' "$repo/nowhere-install.sh" > "$test_root/manager"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj /CN=portal.example.invalid -addext subjectAltName=DNS:portal.example.invalid \
    -out "$test_root/cert.pem" -keyout "$test_root/key.pem" >/dev/null 2>&1
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj /CN=wrong.example.invalid -addext subjectAltName=DNS:wrong.example.invalid \
    -out "$test_root/wrong.pem" -keyout "$test_root/wrong.key" >/dev/null 2>&1
cat > "$test_root/binary" <<'BINARY'
#!/bin/bash
case "$1" in --version) echo 'Nowhere v3.5.0' ;; esac
BINARY
chmod 700 "$test_root/binary"
export ADAM_LANG=en

sandbox() {
    root="$test_root/$1"
    mkdir -p "$root"
    CONFIG_DIR="$root/config"; CONFIG_FILE="$CONFIG_DIR/nowhere.env"
    ROLE_FILE="$CONFIG_DIR/role"; INSTALL_DRAFT_FILE="$CONFIG_DIR/.draft"
    TLS_PIN_FILE="$CONFIG_DIR/tls-pin.txt"; VERSION_FILE="$CONFIG_DIR/version.txt"
    PREV_VERSION_FILE="$CONFIG_DIR/version.previous.txt"
    EGRESS_CONFIG_FILE="$CONFIG_DIR/egress.env"; EGRESS_CONFIG_TXT="$CONFIG_DIR/egress-config.txt"
    BIN_PATH="$root/nowhere"; BIN_BACKUP_PATH="$root/nowhere.previous"
    SERVICE_FILE="$root/nowhere.service"; MAINT_LOCK="$root/maint.lock"
    MAINT_LOG="$root/maint.log"; LANG_FILE="$root/lang"; CERT_REG_HOOK_DIR="$root/hooks"

    ensure_prereqs() { :; }
    preflight_install_check() { :; }
    apt_install() { :; }
    fw_conflict_detected() { return 0; }
    fw_allow_for_service() { :; }
    reserved_ports_sync() { :; }
    nowhere_configure_renewal() { :; }
    install_shortcuts() { :; }
    verify_shortcuts() { :; }
    maint_install_timers() { :; }
    setup_nowhere_user() { NOWHERE_USER=root; }
    chown() { :; }
    systemctl() {
        if [ "$1" = restart ] && [ -f "$root/fail-restart" ]; then
            rm -- "$root/fail-restart"
            return 1
        fi
    }
    _systemd_available() { :; }
    tcp_listening() { :; }
    udp_listening() { :; }
    journalctl() { :; }
    check_port_occupied_by_other() { :; }
    port_reg_check_conflict() { return 1; }
    detect_public_host() { echo 203.0.113.10; }
    check_domain_dns() { :; }
    check_public_host() { :; }
    ensure_ipv4_preference() { :; }
    get_latest_tag() { echo v3.5.0; }
    fetch_nowhere_release() { DL_BINARY="$test_root/binary"; }
    obtain_portal_cert() { CRT="$test_root/cert.pem"; KEY_PEM="$test_root/key.pem"; }
    get_tls_fingerprint() { printf '%064d\n' 1; }
    sleep() { :; }
    qrencode() { :; }
}

links() { awk '/^(nowhere|anywhere|vector|egress):\/\//' "$1" | sort -u; }
for mode in tls2-vector tls2-egress tls2-both tls2-neither tls1-both; do
    (
        source "$test_root/manager"
        sandbox "$mode"
        answers=()
        if [[ "$mode" == tls2-* ]]; then
            answers+=(2 portal.example.invalid audit@example.invalid)
        else
            answers+=(1 203.0.113.10)
        fi
        answers+=(1 443 1 n '' '' y 1 1 1 '')
        case "$mode" in *egress|*both) answers+=(3) ;; *) answers+=(1 '' n) ;; esac
        answers+=(0 0)
        case "$mode" in *vector|*both) answers+=(y 1 '') ;; *) answers+=(n) ;; esac
        case "$mode" in *egress|*both) answers+=(y 1 '' n) ;; esac
        answers+=(y)
        do_install < <(printf '%s\n' "${answers[@]}") > "$root/install"
        ACTION=config
        source "$repo/src/99-main.sh" > "$root/view"
        grep -q '^nowhere://' "$CONFIG_DIR/config.txt"
        grep -q '^anywhere://add-proxy?' "$CONFIG_DIR/config.txt"
        grep -q '^nowhere://.*net=udp' "$CONFIG_DIR/config.txt"
        cmp <(links "$root/install") <(links "$CONFIG_DIR/config.txt")
        cmp <(links "$root/install") <(links "$root/view")
        if [[ "$mode" == *vector || "$mode" == *both ]]; then grep -q '^vector://' "$root/view"; fi
        if [[ "$mode" == *egress || "$mode" == *both ]]; then grep -q '^egress://' "$root/view"; fi
        [ "$(stat -c '%a' "$CONFIG_DIR/config.txt")" = 600 ]
        sed -i 's/$/\r/' "$CONFIG_FILE"
        do_show_config > "$root/crlf"
        cmp <(links "$root/view") <(links "$root/crlf")
        if [[ "$mode" == tls1-* ]]; then
            get_tls_fingerprint() { return 1; }
            if do_show_config > "$root/no-pin"; then exit 1; fi
            grep -q 'pin is unavailable' "$root/no-pin"
            [ -z "$(links "$root/no-pin")" ]
        fi
    )
    printf 'PASS %s install, report, view, CRLF\n' "$mode"
done

(
    source "$test_root/manager"
    sandbox apply
    cp "$test_root/binary" "$BIN_PATH"
    APPLY_NOWHERE_ENABLE=1
    detect_public_host() { :; }
    if do_apply --env > "$root/missing"; then exit 1; fi
    grep -q 'Could not determine the public address' "$root/missing"
    [ ! -e "$CONFIG_FILE" ]
    APPLY_NOWHERE_PUBLIC_HOST=portal.example.invalid
    APPLY_NOWHERE_NET=tcp
    APPLY_NOWHERE_OUT_TYPE=egress
    APPLY_NOWHERE_MORPH_GRADE=core
    APPLY_NOWHERE_MORPH_CIPHER=aes
    do_apply --env > "$root/apply"
    (nowhere_env_safe "$CONFIG_FILE" load && [[ "$NOWHERE_PORTAL" == *'@*/tcp:443?'*'&out=egress'* ]])
    grep -Fq '${NOWHERE_PORTAL}' "$SERVICE_FILE"
    ! grep -Eq 'portal://|[0-9a-f]{32}@' "$SERVICE_FILE"
    cp "$CONFIG_FILE" "$root/saved"
    do_apply --env > "$root/reapply"
    cmp "$root/saved" "$CONFIG_FILE"
    APPLY_NOWHERE_PORT=8443
    touch "$root/fail-restart"
    if do_apply --env > "$root/failed"; then exit 1; fi
    cmp "$root/saved" "$CONFIG_FILE"
    ! grep -q 'declarative configuration applied' "$root/failed"
    if APPLY_NOWHERE_ROLE=egress do_apply --env --dry-run >/dev/null; then exit 1; fi
    APPLY_NOWHERE_TLS_MODE=2
    APPLY_NOWHERE_DOMAIN=portal.example.invalid
    APPLY_NOWHERE_CRT="$test_root/wrong.pem"
    APPLY_NOWHERE_KEY_PEM="$test_root/wrong.key"
    if do_apply --env --dry-run > "$root/wrong-san"; then exit 1; fi
    grep -q 'Manual TLS requires a matching' "$root/wrong-san"
    APPLY_NOWHERE_CRT="$test_root/cert.pem"
    APPLY_NOWHERE_KEY_PEM="$test_root/key.pem"
    do_apply --env > "$root/tls2"
    [ -L "$CONFIG_DIR/certs/active" ]
    [ -s "$CONFIG_DIR/certs/active/fullchain.pem" ]
    [ -s "$CONFIG_DIR/certs/active/privkey.pem" ]
)
printf 'PASS apply address, unit secret, role, net/out, key reuse, failure rollback, manual TLS validation\n'

(
    source "$test_root/manager"
    sandbox failures
    touch "$root/nowhere.tar.gz"
    github_asset_sha256() { :; }
    secure_curl() { return 1; }
    if verify_release_checksum v3.5.0 "$root" >/dev/null 2>&1; then exit 1; fi
    if upgrade_binary_finish nowhere false true '' '' 0 0 > /dev/null; then exit 1; fi
    if nowhere_require_version v3.4.0 1 core aes; then exit 1; fi
    if MAINT_LOCK="$root/missing/lock" ADAM_ASSUME_YES=1 maint_lock_manual; then exit 1; fi
    maint_lock 0
    if (ADAM_ASSUME_YES=1 maint_lock_manual); then exit 1; fi
    is_safe_host portal.example.invalid
    if parse_egress_url "egress://$(printf '%032d' 1)@[:::]/udp:443?morph=7"; then exit 1; fi
    if parse_egress_url "egress://$(printf '%032d' 1)@portal.example.invalid/udp:443?morph=7"; then exit 1; fi
    mkdir -p "$CONFIG_DIR"
    printf 'fingerprint=%064d\nupdated=fixture\nnote=fixture\n' 1 > "$TLS_PIN_FILE"
    [ "$(read_nowhere_pin)" = "$(printf '%064d' 1)" ]
    dest="$root/pair"
    cert_reg_sync_copy "$test_root/cert.pem" "$test_root/key.pem" "$dest/fullchain.pem" "$dest/privkey.pem"
    mv() { if [ "${!#}" = "$dest/privkey.pem" ]; then return 1; fi; command mv "$@"; }
    if cert_reg_sync_copy "$test_root/wrong.pem" "$test_root/wrong.key" "$dest/fullchain.pem" "$dest/privkey.pem"; then exit 1; fi
    cmp "$test_root/cert.pem" "$dest/fullchain.pem"
    cmp "$test_root/key.pem" "$dest/privkey.pem"
)
printf 'PASS fail-closed digest, restart, version and locking, malformed inputs, pin parsing, certificate rollback\n'

(
    source "$test_root/manager"
    sandbox state
    long_key="$(printf '%032d' 5)"
    previous_url="egress://$long_key@old.example.invalid/udp:443?morph=1"
    current_url="egress://$long_key@new.example.invalid/udp:443?morph=1"
    mkdir -p "$CONFIG_DIR"
    printf 'egress\n' > "$ROLE_FILE"
    : > "$SERVICE_FILE"
    printf '%s\n' "$previous_url" > "$EGRESS_CONFIG_TXT"
    printf 'NOWHERE_EGRESS="%s"\r\n' "$current_url" > "$EGRESS_CONFIG_FILE"
    do_show_config > "$root/view"
    grep -Fxq "$current_url" "$root/view"
    grep -Fxq "$current_url" "$EGRESS_CONFIG_TXT"

    validate_socks_input() {
        NET=tcp; PORT_MODE=same; OUT_TYPE=direct
        _nw_prompt_clients < <(printf '%s\n' y 'user:fixture-secret@127.0.0.1:1080')
    }
    validate_socks_input > "$root/socks"
    ! grep -q 'fixture-secret' "$root/socks"

    unset -f port_reg_check_conflict check_port_occupied_by_other
    source <(sed -n '/^port_reg_check_conflict() {/,/^}/p' "$test_root/manager")
    source <(sed -n '/^check_port_occupied_by_other() {/,/^}/p' "$repo/src/30-modules/01-nowhere.sh")
    port_reg_list_all() { :; }
    ss() {
        echo 'State Recv-Q Send-Q Local Address:Port Peer Address:Port'
        echo 'UNCONN 0 0 0.0.0.0:443 0.0.0.0:* users:(("other",pid=1,fd=1))'
    }
    port_reg_check_conflict 443 udp nowhere >/dev/null

    MANAGER_PATH="$root/manager-installed"
    printf '%s\n' original-manager > "$MANAGER_PATH"
    script_fetch_remote() { touch "$root/unexpected-fetch"; return 1; }
    if ensure_manager_copy > "$root/copy"; then exit 1; fi
    [ ! -e "$root/unexpected-fetch" ]
    grep -Fxq original-manager "$MANAGER_PATH"
)
printf 'PASS Egress URL refresh, Vector secret handling, live UDP conflict and manager source preservation\n'

(
    source "$test_root/manager"
    sandbox activation
    mkdir -p "$CONFIG_DIR"
    cp "$test_root/binary" "$BIN_PATH"
    printf 'portal\n' > "$ROLE_FILE"
    printf 'v3.5.0\n' > "$VERSION_FILE"
    printf '[Service]\n' > "$SERVICE_FILE"
    cat > "$CONFIG_FILE" <<'STATE'
TLS_MODE_VALUE="1"
PORT_VALUE="443"
PUBLIC_HOST_VALUE="portal.example.invalid"
SHARED_KEY_VALUE="00000000000000000000000000000001"
STATE
    sed 's/v3\.5\.0/v3.5.1/' "$test_root/binary" > "$root/candidate"
    chmod 700 "$root/candidate"
    fetch_nowhere_release() { DL_BINARY="$root/candidate"; }
    touch "$root/fail-restart"
    if install_nowhere_version v3.5.1 >/dev/null; then exit 1; fi
    [ "$(cat "$VERSION_FILE")" = v3.5.0 ]
    cmp "$test_root/binary" "$BIN_PATH"
    if mkdir "$BIN_BACKUP_PATH"; then
        if install_nowhere_version v3.5.1 >/dev/null 2>&1; then exit 1; fi
    fi
    [ "$(cat "$VERSION_FILE")" = v3.5.0 ]
    cmp "$test_root/binary" "$BIN_PATH"
)
printf 'PASS upgrade restores the binary and version after backup or restart failure\n'

(
    source "$test_root/manager"
    sandbox renewal
    unset -f nowhere_configure_renewal obtain_portal_cert
    source <(sed -n '/^nowhere_configure_renewal() {/,/^}/p; /^obtain_portal_cert() {/,/^}/p' "$repo/src/30-modules/01-nowhere.sh")
    export FIXTURE_CERT="$test_root/cert.pem" FIXTURE_KEY="$test_root/key.pem" ACME_LOG="$root/acme.log"
    ACME_HOME="$root/acme"
    mkdir -p "$ACME_HOME"
    cat > "$ACME_HOME/acme.sh" <<'ACME'
#!/bin/bash
set -eu
printf '%s\n' "$*" >> "$ACME_LOG"
case " $* " in
    *" --issue "*) [ ! -f "$ACME_LOG.fail" ]; exit $? ;;
    *" --install-cert "*)
        while [ "$#" -gt 1 ]; do
            case "$1" in
                --fullchain-file) cp "$FIXTURE_CERT" "$2"; shift ;;
                --key-file) cp "$FIXTURE_KEY" "$2"; shift ;;
            esac
            shift
        done ;;
esac
ACME
    chmod 700 "$ACME_HOME/acme.sh"
    setup_acmesh_renewal() { :; }
    cp "$test_root/binary" "$BIN_PATH"
    APPLY_NOWHERE_ENABLE=1
    APPLY_NOWHERE_TLS_MODE=2
    APPLY_NOWHERE_CERT_METHOD=letsencrypt-dns
    APPLY_NOWHERE_DOMAIN=portal.example.invalid
    APPLY_NOWHERE_EMAIL=audit@example.invalid
    APPLY_NOWHERE_DNS_API=dns_cf
    touch "$ACME_LOG.fail"
    if do_apply --env > "$root/failed"; then exit 1; fi
    [ ! -e "$CONFIG_FILE" ]
    rm "$ACME_LOG.fail"
    do_apply --env > "$root/deployed"
    grep -q -- '--issue --server letsencrypt .* --dns dns_cf' "$ACME_LOG"
    grep -q -- '--reloadcmd .*cert-sync.sh' "$ACME_LOG"
    bash -n "$CONFIG_DIR/cert-sync.sh"
    cert_key_matches "$CONFIG_DIR/certs/active/fullchain.pem" "$CONFIG_DIR/certs/active/privkey.pem"
)
printf 'PASS DNS-01 failed issuance aborts apply and successful issuance installs renewal\n'
