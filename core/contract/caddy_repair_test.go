package contract

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func contractCaddyRepair(t *testing.T, args []string) {
	f := newFixture(t)
	adam := argument(args, 0)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.setenv("TEST_CALLS", tmp+"/calls")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.mkdirAll(tmp+"/bin", "/usr/local/bin", "/etc/systemd/system", "/etc/adam-caddy/sites", "/var/lib/adam-caddy")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.append("/etc/group", "adam-caddy:x:28771:\n")
	f.append("/etc/passwd", "adam-caddy:x:28771:28771:Caddy:/nonexistent:/bin/false\n")
	f.stub("/usr/local/bin/caddy", "caddy-repair-caddy")
	f.stub(tmp+"/bin/systemctl", "caddy-repair-systemctl")
	f.stub(tmp+"/bin/ss", "caddy-repair-ss")
	f.executable(append([]string{"/usr/local/bin/caddy"}, glob(tmp+"/bin/"+"*")...)...)
	f.write("/etc/adam-caddy/sites/example.env", "SITE_ENABLED=\"1\"\nSITE_DOMAIN=\"site.example.test\"\nSITE_UPSTREAM=\"https://origin.example.test:8443\"\nSITE_MODE=\"remote\"\nSITE_INSECURE=\"1\"\n")
	f.write("/etc/adam-caddy/adam-caddy.env", "CADDY_EMAIL=\"ops@example.test\"\n")
	f.touch("/etc/adam-caddy/sites/stale.caddy")
	f.success(f.command(adam, "caddy", "repair"))
	f.success(f.grep("", "-q", "email ops@example.test", "/etc/adam-caddy/Caddyfile"))
	f.success(f.grep("", "-Fq", "header_up Host {upstream_hostport}", "/etc/adam-caddy/sites/example.caddy"))
	f.success(f.grep("", "-q", "tls_insecure_skip_verify", "/etc/adam-caddy/sites/example.caddy"))
	f.success(f.grep("", "-Fxq", "Environment=\"XDG_DATA_HOME=/var/lib/adam-caddy\"", "/etc/systemd/system/adam-caddy.service"))
	f.checkFile("/etc/adam-caddy/sites/stale.caddy", "-e", false)
	equal(f, f.ownerMode("/etc/adam-caddy/sites/example.caddy"), "0:28771:640")
	equal(f, f.groupMode("/var/lib/adam-caddy"), "28771:700")
	before := f.hash("/etc/adam-caddy/sites/example.caddy")
	f.write(os.Getenv("TEST_CALLS"), "")
	f.write("/etc/adam-caddy/sites/example.env", "SITE_ENABLED=\"1\"\nSITE_DOMAIN=\"site.example.test\"\nSITE_UPSTREAM=\"https://example.test/unsupported\"\n")
	f.reject(f.save(tmp+"/out", false, f.commandWith(nil, "", true, adam, "caddy", "repair")), "Caddy repaired an invalid upstream")
	equal(f, before, f.hash("/etc/adam-caddy/sites/example.caddy"))
	f.reject(f.grep("", "-q", "restart -- adam-caddy", os.Getenv("TEST_CALLS")), "Caddy restarted after invalid configuration")
}

func stubCaddyRepairCaddy(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), fmt.Sprintf("caddy %s\n", strings.Join(args, " ")))
	equal(f, argument(args, 0), "validate")
	equal(f, argument(args, 1), "--config")
	f.success(f.grep("", "-Fq", "reverse_proxy https://origin.example.test:8443", argument(args, 2)))
	return 0
}

func stubCaddyRepairSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), fmt.Sprintf("systemctl %s\n", strings.Join(args, " ")))
	return 0
}

func stubCaddyRepairSs(f *fixture, program string, args []string) int {
	f.success(output(newlineLines("LISTEN 0 50 0.0.0.0:80 0.0.0.0:*", "LISTEN 0 50 0.0.0.0:443 0.0.0.0:*")))
	return 0
}

func init() {
	stubHandlers["caddy-repair-caddy"] = stubCaddyRepairCaddy
	stubHandlers["caddy-repair-systemctl"] = stubCaddyRepairSystemctl
	stubHandlers["caddy-repair-ss"] = stubCaddyRepairSs
}
