package contract

import (
	"testing"
)

func contractClientExport(t *testing.T, args []string) {
	f := newFixture(t)
	adam := argument(args, 0)
	root := t.TempDir()
	f.setenv("ADAM_ROOT_PREFIX", root)
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.mkdirAll(root+"/etc/adam-xray/nodes", root+"/etc/snell/ports")
	f.write(root+"/etc/adam-xray/adam-xray.env", "XRAY_PUBLIC_HOST=\"edge.example.test\"\n")
	f.write(root+"/etc/adam-xray/nodes/vision.env", "N_TYPE=\"vision\"\nN_PORT=\"8443\"\nN_NAME=\"Test Vision\"\nN_UUID=\"11111111-2222-3333-4444-555555555555\"\nN_SNI=\"reality.example.test\"\nN_FP=\"ios\"\nN_PBK=\"fixture-pub\"\nN_SID=\"1234abcd\"\n")
	f.write(root+"/etc/adam-xray/nodes/cdn.env", "N_TYPE=\"xhttp-cdn\"\nN_PORT=\"8444\"\nN_CPORT=\"443\"\nN_DOMAIN=\"cdn.example.test\"\nN_PATH=\"/some/route\"\nN_CSEC=\"none\"\n")
	f.write(root+"/etc/adam-xray/nodes/ss.env", "N_TYPE=\"ss2022\"\nN_PORT=\"9443\"\nN_NAME=\"Test=SS,primary\"\nN_METHOD=\"2022-blake3-aes-128-gcm\"\nN_PASS=\"fixture\"\n")
	f.write(root+"/etc/snell/adam-snell.env", "SNELL_PUBLIC_HOST=\"snell.example.test\"\nSNELL_MAJOR=\"5\"\n")
	f.write(root+"/etc/snell/version.txt", "v6.0.0\n")
	f.write(root+"/etc/snell/snell-server.conf", "[snell]\nlisten = [::]:18000\npsk = synthetic-passphrase\n")
	f.write(root+"/etc/snell/ports/18001.conf", "[snell]\nlisten = 0.0.0.0:18001\npsk = extra-passphrase\nmode = unshaped\n")
	f.success(f.save(root+"/yaml", false, f.command(adam, "export", "mihomo")))
	f.success(f.grep("", "-q", "flow: xtls-rprx-vision", root+"/yaml"))
	f.success(f.grep("", "-q", "client-fingerprint: \"chrome\"", root+"/yaml"))
	f.success(f.grep("", "-q", "server: \"cdn.example.test\"", root+"/yaml"))
	f.success(f.grep("", "-q", "mode: packet-up", root+"/yaml"))
	f.success(f.grep("", "-q", "tls: false", root+"/yaml"))
	equal(f, number(f.grep("", "-c", "version: 6", root+"/yaml").text()), 2)
	f.success(f.save(root+"/box", false, f.command(adam, "export", "sing-box")))
	f.success(f.grep("", "-q", "\"outbounds\":", root+"/box"))
	f.success(f.grep("", "-q", "\"type\": \"shadowsocks\"", root+"/box"))
	f.success(f.grep("", "-q", "\"server_port\": 8443", root+"/box"))
	f.reject(f.grep("", "-q", "cdn.example.test", root+"/box"), "unexpected CDN export in legacy sing-box format")
	f.success(f.save(root+"/surge", false, f.command(adam, "export", "surge")))
	f.success(f.grep("", "-Fxq", "[Proxy]", root+"/surge"))
	f.success(f.grep("", "-q", "Test_SS_primary = ss,", root+"/surge"))
	f.success(f.grep("", "-q", "18001, psk=extra-passphrase, version=6, mode=unshaped, reuse=true", root+"/surge"))
}
