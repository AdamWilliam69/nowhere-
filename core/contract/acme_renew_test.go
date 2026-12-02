package contract

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func contractAcmeRenew(t *testing.T, args []string) {
	f := newFixture(t)
	adam := argument(args, 0)
	fixture := argument(args, 1)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.setenv("ACME_HOME", tmp+"/acme")
	f.setenv("FIXTURE", fixture)
	f.setenv("TEST_CALLS", tmp+"/calls")
	f.setenv("TEST_STOP", tmp+"/stopped")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.unsetenv("ADAM_NOWHERE_DIR")
	f.mkdirAll(tmp+"/bin", os.Getenv("ACME_HOME")+"/portal.example.test_ecc", "/etc/nowhere/certs", "/usr/local/bin")
	f.write("/etc/nowhere/role", "portal\n")
	f.stub("/usr/local/bin/nowhere", "noop")
	f.executable("/usr/local/bin/nowhere")
	f.stub(os.Getenv("ACME_HOME")+"/acme.sh", "acme-renew-acme.sh")
	f.stub(tmp+"/bin/systemctl", "acme-renew-systemctl")
	f.stub(tmp+"/bin/ss", "acme-renew-ss")
	f.stub(tmp+"/bin/certbot", "acme-renew-certbot")
	f.executable(append([]string{os.Getenv("ACME_HOME") + "/acme.sh"}, glob(tmp+"/bin/"+"*")...)...)
	f.write("/etc/nowhere/nowhere.env", "DOMAIN_VALUE=\"portal.example.test\"\nPORT_VALUE=\"80\"\nNET_VALUE=\"tcp\"\nTLS_MODE_VALUE=\"2\"\nCERT_METHOD_VALUE=\"letsencrypt-dns\"\nCRT_VALUE=\"/etc/nowhere/certs/portal.example.test/fullchain.pem\"\nKEY_PEM_VALUE=\"/etc/nowhere/certs/portal.example.test/privkey.pem\"\nCRT_RUNTIME_VALUE=\"/etc/nowhere/certs/active/fullchain.pem\"\nKEY_PEM_RUNTIME_VALUE=\"/etc/nowhere/certs/active/privkey.pem\"\n")
	f.success(f.save(tmp+"/cert", false, f.command(adam, "certs", "renew", "--json")))
	f.success(f.grep("", "-Fq", "\"sync_state\": \"ok\"", tmp+"/cert"))
	f.success(f.grep("", "-Fq", " --renew -d portal.example.test --ecc", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fq", " --install-cert -d portal.example.test ", os.Getenv("TEST_CALLS")))
	equal(f, f.hash(fixture+"/fullchain.pem"), f.hash("/etc/nowhere/certs/active/fullchain.pem"))

	f.success(f.save(tmp+"/http.env", false, f.sed("", "s/letsencrypt-dns/letsencrypt-http/", "/etc/nowhere/nowhere.env")))
	f.rename(tmp+"/http.env", "/etc/nowhere/nowhere.env")
	f.write(os.Getenv("TEST_CALLS"), "")
	f.reject(f.commandWith([]string{"OTHER_PORT_80=1"}, "", false, adam, "certs", "renew"), "unexpected result for OTHER_PORT_80=1 \"$ADAM\" certs renew;")
	f.checkFile(os.Getenv("TEST_STOP"), "-e", false)
	f.checkFile("/run/nowhere-certbot-renewing", "-e", false)
	f.reject(f.grep("", "-q", "^certbot ", os.Getenv("TEST_CALLS")), "unexpected result for grep -q '^certbot ' \"$TEST_CALLS\";")
	f.success(f.grep("", "-Fxq", "stop -- nowhere", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fxq", "start -- nowhere", os.Getenv("TEST_CALLS")))
	f.write(os.Getenv("TEST_CALLS"), "")
	f.reject(f.commandWith([]string{"FAIL_CERTBOT=1"}, "", false, adam, "certs", "renew"), "unexpected result for FAIL_CERTBOT=1 \"$ADAM\" certs renew;")
	f.success(f.grep("", "-Fxq", "certbot renew --cert-name portal.example.test --non-interactive", os.Getenv("TEST_CALLS")))
	f.checkFile(os.Getenv("TEST_STOP"), "-e", false)
	f.checkFile("/run/nowhere-certbot-renewing", "-e", false)
	f.success(f.command(adam, "certs", "renew"))
	f.success(f.save(tmp+"/issued", false, f.command(adam, "certs", "issue", "letsencrypt-http", "portal.example.test", "admin@example.test")))
	f.success(f.grep("", "-Fxq", "/etc/letsencrypt/live/portal.example.test/fullchain.pem", tmp+"/issued"))
	f.success(f.grep("", "-Fxq", "certbot certonly --non-interactive --agree-tos --email admin@example.test --cert-name portal.example.test -d portal.example.test --standalone --preferred-challenges http", os.Getenv("TEST_CALLS")))
	f.checkFile(os.Getenv("TEST_STOP"), "-e", false)
	f.checkFile("/run/nowhere-certbot-renewing", "-e", false)

	// The daily job refreshes a due managed source through the same external client.
	f.write(os.Getenv("TEST_CALLS"), "")
	f.success(f.save(tmp+"/dns.env", false, f.sed("", "s/letsencrypt-http/letsencrypt-dns/", "/etc/nowhere/nowhere.env")))
	f.rename(tmp+"/dns.env", "/etc/nowhere/nowhere.env")
	f.remove("/etc/nowhere/certs/portal.example.test/fullchain.pem")
	f.success(f.command(adam, "maintain"))
	f.success(f.grep("", "-Fq", " --renew -d portal.example.test --ecc", os.Getenv("TEST_CALLS")))
	f.checkFile("/etc/nowhere/certs/portal.example.test/fullchain.pem", "-f", true)
}

func stubAcmeRenewAcmeSh(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), fmt.Sprintf("acme %s\n", strings.Join(args, " ")))
	equal(f, argument(args, 1), os.Getenv("ACME_HOME"))
	equal(f, argument(args, 4), "portal.example.test")
	switch subject := argument(args, 2); {
	case subject == "--renew":
		equal(f, argument(args, 5), "--ecc")
		return 2
	case subject == "--install-cert":
		equal(f, argument(args, 9), "--ecc")
		f.copy(os.Getenv("FIXTURE")+"/fullchain.pem", argument(args, 6))
		f.copy(os.Getenv("FIXTURE")+"/privkey.pem", argument(args, 8))
	default:
		return 1
	}
	return 0
}

func stubAcmeRenewSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), newlineLines(strings.Join(args, " ")))
	switch subject := strings.Join(args, " "); {
	case subject == "is-active --quiet -- nowhere":
		f.checkFile(os.Getenv("TEST_STOP"), "-e", false)
	case subject == "stop -- nowhere":
		f.touch(os.Getenv("TEST_STOP"))
	case subject == "start -- nowhere", subject == "restart -- nowhere":
		f.removeAll(os.Getenv("TEST_STOP"))
	}
	return 0
}

func stubAcmeRenewSs(f *fixture, program string, args []string) int {
	if (strings.Join(args, " ") == "-H -tln") && ((!(fileIs(os.Getenv("TEST_STOP"), "-e"))) || (defaultValue(os.Getenv("OTHER_PORT_80"), "0") == "1")) {
		f.success(output(newlineLines("LISTEN 0 50 0.0.0.0:80 0.0.0.0:*")))
	}
	return 0
}

func stubAcmeRenewCertbot(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), fmt.Sprintf("certbot %s\n", strings.Join(args, " ")))
	f.checkFile(os.Getenv("TEST_STOP"), "-e", true)
	f.checkFile("/run/nowhere-certbot-renewing", "-e", true)
	f.require(defaultValue(os.Getenv("FAIL_CERTBOT"), "0") != "1", "test \"${FAIL_CERTBOT-0}\" != 1")
	if argument(args, 0) == "certonly" {
		f.mkdirAll("/etc/letsencrypt/live/portal.example.test")
		f.success(f.command("cp", os.Getenv("FIXTURE")+"/fullchain.pem", os.Getenv("FIXTURE")+"/privkey.pem", "/etc/letsencrypt/live/portal.example.test"))
	}
	return 0
}

func init() {
	stubHandlers["acme-renew-acme.sh"] = stubAcmeRenewAcmeSh
	stubHandlers["acme-renew-systemctl"] = stubAcmeRenewSystemctl
	stubHandlers["acme-renew-ss"] = stubAcmeRenewSs
	stubHandlers["acme-renew-certbot"] = stubAcmeRenewCertbot
}
