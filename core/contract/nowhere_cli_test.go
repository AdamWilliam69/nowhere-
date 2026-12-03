package contract

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func contractNowhereCli(t *testing.T, args []string) {
	f := newFixture(t)
	var active string
	adam := argument(args, 0)
	fixture := argument(args, 1)
	pems := argument(args, 2)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.setenv("TEST_ACTIVE", tmp+"/active")
	f.setenv("TEST_ENABLED", tmp+"/enabled")
	f.setenv("TEST_FAIL", tmp+"/fail")
	f.setenv("TEST_CALLS", tmp+"/calls")
	f.setenv("ACME_HOME", tmp+"/acme")
	f.setenv("TEST_PEMS", pems)
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.unsetenv("GITHUB_TOKEN")
	f.unsetenv("GH_TOKEN")
	f.unsetenv("HTTP_PROXY")
	f.unsetenv("NO_PROXY")
	f.unsetenv("no_proxy")
	f.mkdirAll(tmp+"/bin", os.Getenv("ACME_HOME")+"/portal.example.test_ecc")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	proxyPID := f.start(fixture, tmp)
	i := "0"
	for !(fileIs(tmp+"/address", "-s")) {
		f.require(processAlive(proxyPID), "release proxy exited")
		i = strconv.Itoa(number(i) + 1)
		f.require(number(i) < 100, "test \"$i\" -lt 100")
		time.Sleep(100 * time.Millisecond)
	}
	f.setenv("HTTPS_PROXY", "http://"+f.readText(tmp+"/address"))
	f.setenv("SSL_CERT_FILE", tmp+"/ca.pem")
	f.stub(tmp+"/bin/systemctl", "nowhere-cli-systemctl")
	f.stub(tmp+"/bin/journalctl", "nowhere-cli-journalctl")
	f.stub(tmp+"/bin/ss", "nowhere-cli-ss")
	f.stub(os.Getenv("ACME_HOME")+"/acme.sh", "nowhere-cli-acme.sh")
	f.stub(tmp+"/bin/certbot", "nowhere-cli-certbot")
	f.executable(append([]string{os.Getenv("ACME_HOME") + "/acme.sh"}, glob(tmp+"/bin/"+"*")...)...)
	syscall.Umask(0077)
	key := "1234567890abcdef1234567890abcdef"
	f.write(tmp+"/key", newlineLines(key))
	runWithEnv := func(env []string, args ...string) result {
		return f.commandWith(env, "", false, append([]string{adam, "--yes", "--non-interactive", "nowhere"}, args...)...)
	}
	run := func(args ...string) result { return runWithEnv(nil, args...) }
	nw := "/etc/nowhere"
	f.success(run("install", "--host", "public.example.test", "--port-mode", "split", "--tcp-port", "19666", "--udp-port", "19667", "--tcp-family", "6", "--udp-family", "4", "--grade", "core", "--cipher", "aes", "--out", "egress", "--egress-carrier", "udp", "--egress-dial-mode", "dual", "--egress-dial4", "192.0.2.9", "--key-file", tmp+"/key"))
	equal(f, f.readText(nw+"/role"), "portal")
	equal(f, f.readText(nw+"/version.txt"), "v3.5.2")
	f.checkFile(os.Getenv("TEST_ENABLED"), "-e", true)
	f.checkFile("/etc/systemd/system/adam-maintain.timer", "-f", true)
	f.success(f.grep("", "-Fqx", "NOWHERE_PORTAL=\"portal://"+key+"@*/tcp6:19666/udp4:19667?tls=1&morph=1&grade=core&cipher=aes&out=egress\"", nw+"/nowhere.env"))
	f.success(f.grep("", "-Fq", "/usr/local/bin/nowhere ${NOWHERE_PORTAL}", "/etc/systemd/system/nowhere.service"))
	equal(f, f.mode(nw+"/.service.env"), "600")
	pin := run("fingerprint").text()
	equal(f, pin, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	f.success(f.grep("", "-Fq", "_SYSTEMD_INVOCATION_ID=112233445566778899aabbccddeeff00", os.Getenv("TEST_CALLS")))
	f.success(f.save(tmp+"/links", false, run("config")))
	f.success(f.grep("", "-Fq", "net=udp&morph=1&grade=core&cipher=aes", tmp+"/links"))
	f.success(f.grep("", "-Fq", "vector://"+key+"@public.example.test/tcp6:19666?", tmp+"/links"))
	f.success(f.grep("", "-Fq", "egress://"+key+"@public.example.test/udp4:19667?", tmp+"/links"))
	f.success(f.grep("", "-Fq", "pin="+pin+"&dial4=192.0.2.9", tmp+"/links"))
	f.success(f.save(tmp+"/probe", false, runWithEnv([]string{"NOW_HANDSHAKE_TIMEOUT=auto"}, "probe", "example.com:443")))
	f.success(f.grep("", "-Fq", "@[::1]/tcp6:19666?", tmp+"/probe"))
	f.success(f.grep("", "-Fq", "OK example.com:443", tmp+"/probe"))
	f.reject(f.grep("", "-Fq", key, tmp+"/probe"), "unexpected result for grep -Fq \"$key\" \"$tmp/probe\";")
	before := f.hash(nw + "/nowhere.env")
	f.touch(os.Getenv("TEST_FAIL"))
	f.reject(run("reconfig", "--morph", "0"), "unexpected result for run reconfig --morph 0;")
	f.checkFile(os.Getenv("TEST_ACTIVE"), "-e", true)
	equal(f, f.hash(nw+"/nowhere.env"), before)
	f.success(run("migrate-tls2", "--domain", "portal.example.test", "--cert-method", "letsencrypt-dns", "--dns-plugin", "dns_cf", "--email", "admin@example.test"))
	f.checkFile(nw+"/tls-pin.txt", "-e", false)
	f.success(f.grep("", "-Fq", "tls=2&crt=/etc/nowhere/certs/active/fullchain.pem", nw+"/.service.env"))
	f.success(f.grep("", "-Fq", "--", "--issue --server letsencrypt", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fq", "--", "--install-cert -d portal.example.test", os.Getenv("TEST_CALLS")))
	f.success(f.grep(run("config").stdout, "-Fq", "sni=portal.example.test"))
	f.success(f.save(tmp+"/tls-probe", false, run("probe", "--local", "example.com:443")))
	f.success(f.grep("", "-Fq", "@[::1]/tcp6:19666?", tmp+"/tls-probe"))
	f.success(f.grep("", "-Fq", "sni=portal.example.test", tmp+"/tls-probe"))
	f.success(f.save(tmp+"/tls-nat-probe", false, run("probe", "example.com:443")))
	f.success(f.grep("", "-Fq", "TRANSPORT_FAILED", tmp+"/tls-nat-probe"))
	f.success(f.grep("", "-Fq", "@[::1]/tcp6:19666?", tmp+"/tls-nat-probe"))
	f.success(f.grep("", "-Fq", "sni=portal.example.test", tmp+"/tls-nat-probe"))
	f.success(f.grep("", "-Fq", "OK example.com:443", tmp+"/tls-nat-probe"))
	active = f.readLink(nw + "/certs/active")
	f.write(tmp+"/new-chain.pem", f.read(pems+"/fullchain.pem")+f.read(pems+"/fullchain.pem"))
	f.touch(os.Getenv("TEST_FAIL"))
	f.reject(run("reconfig", "--cert-method", "manual", "--cert", tmp+"/new-chain.pem", "--cert-key", pems+"/privkey.pem"), "unexpected result for run reconfig --cert-method manual --cert \"$tmp/new-chain.pem\" --cert-key \"$pems/privkey.pem\";")
	equal(f, f.readLink(nw+"/certs/active"), active)
	f.checkFile(os.Getenv("TEST_ACTIVE"), "-e", true)
	f.write(tmp+"/cf", "cloudflare_fixture_token_1\n")
	f.success(run("reconfig", "--cert-method", "cloudflare-dns", "--email", "admin@example.test", "--cloudflare-token-file", tmp+"/cf"))
	equal(f, f.mode("/etc/cloudflare/credentials.ini"), "600")
	tokenhash := f.hash("/etc/cloudflare/credentials.ini")
	f.write(tmp+"/cf", "cloudflare_fixture_token_2\n")
	f.reject(runWithEnv([]string{"FAIL_CLOUDFLARE=1"}, "reconfig", "--cert-method", "cloudflare-dns", "--email", "admin@example.test", "--cloudflare-token-file", tmp+"/cf"), "unexpected result for FAIL_CLOUDFLARE=1 run reconfig --cert-method cloudflare-dns --email admin@example.test --cloudflare-token-file \"$tmp/cf\";")
	equal(f, f.hash("/etc/cloudflare/credentials.ini"), tokenhash)
	f.reject(f.grep("", "-Fq", "cloudflare_fixture_token", nw+"/nowhere.env"), "unexpected result for grep -Fq 'cloudflare_fixture_token' \"$nw/nowhere.env\";")
	f.write(nw+"/.install-draft.env", "MORPH=\"1\"\nMORPH_GRADE=\"core\"\nMORPH_CIPHER=\"aes\"\n")
	f.success(run("install", "--resume"))
	f.checkFile(nw+"/.install-draft.env", "-e", false)
	f.success(run("select-version", "--tag", "v3.5.2"))
	f.checkFile("/usr/local/bin/nowhere.previous", "-x", true)
	f.success(f.grep(run("rollback").stdout, "-Fx", "v3.5.2"))
	f.success(f.save(tmp+"/egress", false, f.grep("", "^egress://", tmp+"/links")))
	installOldNowhere := func() {
		f.stub("/usr/local/bin/nowhere", "nowhere-cli-nowhere")
		f.write(nw+"/version.txt", "v3.4.0\n")
	}
	installOldNowhere()
	f.success(f.grep(f.saveError(tmp+"/upgrade-notes", run("select-version", "--tag", "v3.5.2")).stdout, "-Fx", "v3.5.2"))
	f.success(f.grep("", "-Fq", "both ends", tmp+"/upgrade-notes"))
	f.success(f.grep("", "-Fq", "no negotiation, no fallback", tmp+"/upgrade-notes"))
	f.reject(f.grep("", "-Fq", "QUIC flow-control change", tmp+"/upgrade-notes"), "unexpected result for grep -Fq 'QUIC flow-control change' \"$tmp/upgrade-notes\";")
	installOldNowhere()
	f.success(run("install-egress", "--url-file", tmp+"/egress", "--prelude", "low7", "--handshake-timeout", "11s"))
	equal(f, f.readText(nw+"/role"), "egress")
	equal(f, f.readText(nw+"/version.txt"), "v3.5.2")
	equal(f, f.readText(nw+"/version.previous.txt"), "v3.4.0")
	f.success(f.grep("", "-Fq", "morph=1&grade=core&cipher=aes", nw+"/.service.env"))
	f.reject(run("rollback"), "unexpected result for run rollback;")
	equal(f, f.readText(nw+"/version.txt"), "v3.5.2")
	f.success(f.grep("", "-Fx", "NOW_HANDSHAKE_TIMEOUT=\"11s\"", nw+"/.service.env"))
	f.success(f.grep("", "-Fx", "NOW_MORPH_UDP_PRELUDE=\"low7\"", nw+"/.service.env"))
	f.success(f.grep(run("config").stdout, "-Fq", "/udp4:19667?"))
	f.success(run("reconfig", "--handshake-timeout", "17s"))
	equal(f, f.readText(nw+"/role"), "egress")
	f.success(f.grep("", "-Fx", "NOW_MORPH_UDP_PRELUDE=\"low7\"", nw+"/.service.env"))
	f.success(f.grep("", "-Fx", "NOW_HANDSHAKE_TIMEOUT=\"17s\"", nw+"/.service.env"))
	f.reject(run("uninstall", "--purge"), "unexpected result for run uninstall --purge;")
	f.checkFile(nw+"/egress.env", "-e", true)
	f.checkFile("/usr/local/bin/nowhere", "-x", true)
	f.checkFile(os.Getenv("TEST_ACTIVE"), "-e", true)
	f.success(f.terminal("yes\ny\nn\n", adam, "nowhere", "uninstall", "--purge"))
	f.checkFile(nw, "-e", false)
	f.checkFile("/etc/cloudflare/credentials.ini", "-e", false)
	f.checkFile("/usr/local/bin/nowhere", "-e", false)
	f.checkFile(os.Getenv("TEST_ACTIVE"), "-e", false)
}

func stubNowhereCliSystemctl(f *fixture, program string, args []string) int {
	switch subject := " " + strings.Join(args, " ") + " "; {
	case wildcard("*"+" nowhere "+"*", subject):
	default:
		return 0
	}
	switch subject := argument(args, 0); {
	case subject == "is-active":
		f.checkFile(os.Getenv("TEST_ACTIVE"), "-e", true)
	case subject == "is-enabled":
		f.checkFile(os.Getenv("TEST_ENABLED"), "-e", true)
	case subject == "restart":
		if fileIs(os.Getenv("TEST_FAIL"), "-e") {
			f.removeAll(os.Getenv("TEST_FAIL"), os.Getenv("TEST_ACTIVE"))
			return 1
		}
		f.touch(os.Getenv("TEST_ACTIVE"))
	case subject == "start":
		f.touch(os.Getenv("TEST_ACTIVE"))
	case subject == "stop":
		f.removeAll(os.Getenv("TEST_ACTIVE"))
	case subject == "enable":
		f.touch(os.Getenv("TEST_ENABLED"))
	case subject == "disable":
		f.removeAll(os.Getenv("TEST_ENABLED"), os.Getenv("TEST_ACTIVE"))
	case subject == "show":
		switch subject := argument(args, 2); {
		case subject == "MainPID":
			f.success(output(strings.Join([]string{"421"}, " ") + "\n"))
		case subject == "InvocationID":
			f.success(output(strings.Join([]string{"112233445566778899aabbccddeeff00"}, " ") + "\n"))
		}
	}
	return 0
}

func stubNowhereCliJournalctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), newlineLines(strings.Join(args, " ")))
	f.success(output(newlineLines("TLS fingerprint aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")))
	return 0
}

func stubNowhereCliSs(f *fixture, program string, args []string) int {
	var key string
	if fileIs(os.Getenv("TEST_ACTIVE"), "-e") {
	} else {
		return 0
	}
	if f.readText("/etc/nowhere/role") == "portal" {
	} else {
		return 0
	}
	switch subject := argument(args, 1); {
	case wildcard("-tln*", subject):
		key = "TCP_PORT"
	case wildcard("-uln*", subject):
		key = "UDP_PORT"
	default:
		return 0
	}
	port := f.sed("", "-n", "s/^"+key+"_VALUE=\"\\(.*\\)\"$/\\1/p", "/etc/nowhere/nowhere.env").text()
	f.require(port != "", "test -n \"$port\"")
	f.success(output(fmt.Sprintf("LISTEN 0 100 [::]:%s [::]:* users:((\"nowhere\",pid=421,fd=4))\n", port)))
	return 0
}

func stubNowhereCliAcmeSh(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), newlineLines(strings.Join(args, " ")))
	switch subject := argument(args, 2); {
	case subject == "--issue":
		equal(f, argument(args, 7), "--dns")
		equal(f, argument(args, 8), "dns_cf")
		return 2
	case subject == "--install-cert":
		equal(f, argument(args, 9), "--ecc")
		f.copy(os.Getenv("TEST_PEMS")+"/fullchain.pem", argument(args, 6))
		f.copy(os.Getenv("TEST_PEMS")+"/privkey.pem", argument(args, 8))
	default:
		return 1
	}
	return 0
}

func stubNowhereCliCertbot(f *fixture, program string, args []string) int {
	equal(f, f.mode("/etc/cloudflare/credentials.ini"), "600")
	if defaultValue(os.Getenv("FAIL_CLOUDFLARE"), "0") == "1" {
		return 1
	}
	f.mkdirAll("/etc/letsencrypt/live/portal.example.test")
	f.success(f.command("cp", os.Getenv("TEST_PEMS")+"/fullchain.pem", os.Getenv("TEST_PEMS")+"/privkey.pem", "/etc/letsencrypt/live/portal.example.test"))
	return 0
}

func stubNowhereCliNowhere(f *fixture, program string, args []string) int {
	f.success(output("nowhere 3.4.0\n"))
	return 0
}

func init() {
	stubHandlers["nowhere-cli-systemctl"] = stubNowhereCliSystemctl
	stubHandlers["nowhere-cli-journalctl"] = stubNowhereCliJournalctl
	stubHandlers["nowhere-cli-ss"] = stubNowhereCliSs
	stubHandlers["nowhere-cli-acme.sh"] = stubNowhereCliAcmeSh
	stubHandlers["nowhere-cli-certbot"] = stubNowhereCliCertbot
	stubHandlers["nowhere-cli-nowhere"] = stubNowhereCliNowhere
}
