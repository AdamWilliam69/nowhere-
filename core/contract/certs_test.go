package contract

import (
	"os"
	"strings"
	"testing"
)

func contractCerts(t *testing.T, args []string) {
	f := newFixture(t)
	var active string
	var fixture string
	// Run in a disposable container with the certificate fixture mounted read-only.
	adam := argument(args, 0)
	fixture = argument(args, 1)
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.unsetenv("ADAM_NOWHERE_DIR")
	tmp := t.TempDir()
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.setenv("TEST_LOG", tmp+"/restarts")
	f.mkdirAll(tmp+"/bin", "/etc/nowhere/certs")
	f.stub(tmp+"/bin/systemctl", "certs-systemctl")
	f.executable(tmp + "/bin/systemctl")
	f.write("/etc/nowhere/role", "portal\n")
	f.write("/etc/nowhere/nowhere.env", "DOMAIN_VALUE=\"portal.example.test\"\nTLS_MODE_VALUE=\"2\"\nCERT_METHOD_VALUE=\"manual\"\nCRT_VALUE=\""+fixture+"/fullchain.pem\"\nKEY_PEM_VALUE=\""+fixture+"/privkey.pem\"\nCRT_RUNTIME_VALUE=\"/etc/nowhere/certs/active/fullchain.pem\"\nKEY_PEM_RUNTIME_VALUE=\"/etc/nowhere/certs/active/privkey.pem\"\n")
	f.reject(f.save(tmp+"/out", false, f.commandWith([]string{"FAIL_RESTART=1"}, "", true, adam, "certs", "sync")), "certificate sync accepted a failed service restart")
	f.checkFile("/etc/nowhere/.cert-restart-pending", "-f", true)
	active = f.readLink("/etc/nowhere/certs/active")
	f.require(active != "", "test -n \"$active\"")
	equal(f, f.mode("/etc/nowhere/certs/active/privkey.pem"), "640")
	equal(f, f.hash(fixture+"/fullchain.pem"), f.hash("/etc/nowhere/certs/active/fullchain.pem"))
	f.success(f.save(tmp+"/out", false, f.command(adam, "certs", "sync", "--json")))
	f.success(f.grep("", "-q", "\"sync_state\": \"ok\"", tmp+"/out"))
	f.checkFile("/etc/nowhere/.cert-restart-pending", "-e", false)
	equal(f, active, f.readLink("/etc/nowhere/certs/active"))
	f.success(f.command(adam, "certs", "sync"))
	equal(f, number(f.grep("", "-c", "^restart -- nowhere$", os.Getenv("TEST_LOG")).text()), 2)
	f.success(f.grep(f.command(adam, "cert-status", "--json").stdout, "-q", "\"tls_mode\": \"2\""))
}

func stubCertsSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_LOG"), newlineLines(strings.Join(args, " ")))
	equal(f, defaultValue(os.Getenv("FAIL_RESTART"), "0"), "0")
	return 0
}

func init() {
	stubHandlers["certs-systemctl"] = stubCertsSystemctl
}
