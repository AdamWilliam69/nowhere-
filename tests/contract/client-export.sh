#!/bin/sh
set -eu
ADAM=${1:?pass the path to adam-core}
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export ADAM_ROOT_PREFIX="$root" ADAM_LANG=en ADAM_LEGACY_SCRIPT=/nonexistent
mkdir -p "$root/etc/adam-xray/nodes" "$root/etc/snell/ports"
printf 'XRAY_PUBLIC_HOST="edge.example.test"\n' > "$root/etc/adam-xray/adam-xray.env"
cat > "$root/etc/adam-xray/nodes/vision.env" <<'ENV'
N_TYPE="vision"
N_PORT="8443"
N_NAME="Test Vision"
N_UUID="11111111-2222-3333-4444-555555555555"
N_SNI="reality.example.test"
N_FP="ios"
N_PBK="fixture-pub"
N_SID="1234abcd"
ENV
cat > "$root/etc/adam-xray/nodes/cdn.env" <<'ENV'
N_TYPE="xhttp-cdn"
N_PORT="8444"
N_CPORT="443"
N_DOMAIN="cdn.example.test"
N_PATH="/some/route"
N_CSEC="none"
ENV
cat > "$root/etc/adam-xray/nodes/ss.env" <<'ENV'
N_TYPE="ss2022"
N_PORT="9443"
N_NAME="Test=SS,primary"
N_METHOD="2022-blake3-aes-128-gcm"
N_PASS="fixture"
ENV
printf 'SNELL_PUBLIC_HOST="snell.example.test"\nSNELL_MAJOR="5"\n' > "$root/etc/snell/adam-snell.env"
printf 'v6.0.0\n' > "$root/etc/snell/version.txt"
printf '[snell]\nlisten = [::]:18000\npsk = synthetic-passphrase\n' > "$root/etc/snell/snell-server.conf"
printf '[snell]\nlisten = 0.0.0.0:18001\npsk = extra-passphrase\nmode = unshaped\n' > "$root/etc/snell/ports/18001.conf"
"$ADAM" export mihomo > "$root/yaml"
grep -q 'flow: xtls-rprx-vision' "$root/yaml"
grep -q 'client-fingerprint: "chrome"' "$root/yaml"
grep -q 'server: "cdn.example.test"' "$root/yaml"
grep -q 'mode: packet-up' "$root/yaml"
grep -q 'tls: false' "$root/yaml"
test "$(grep -c 'version: 6' "$root/yaml")" -eq 2
"$ADAM" export sing-box > "$root/box"
grep -q '"outbounds":' "$root/box"
grep -q '"type": "shadowsocks"' "$root/box"
grep -q '"server_port": 8443' "$root/box"
if grep -q 'cdn.example.test' "$root/box"; then
    echo 'unexpected CDN export in legacy sing-box format' >&2
    exit 1
fi
"$ADAM" export surge > "$root/surge"
grep -Fxq '[Proxy]' "$root/surge"
grep -q 'Test_SS_primary = ss,' "$root/surge"
grep -q '18001, psk=extra-passphrase, version=6, mode=unshaped, reuse=true' "$root/surge"
printf 'PASS client export contract\n'
