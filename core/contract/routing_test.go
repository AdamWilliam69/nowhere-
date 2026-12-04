package contract

import (
	"strings"
	"testing"
)

func contractRouting(t *testing.T, args []string) {
	f := newFixture(t)
	var issue string
	var name string
	adam := argument(args, 0)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("SVC_INIT_OVERRIDE", "none")
	f.setenv("ADAM_LEGACY_SCRIPT", tmp+"/legacy")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.stub(tmp+"/legacy", "routing-legacy")
	f.executable(tmp + "/legacy")
	f.success(f.command("install", "-m", "755", adam, tmp+"/adam-core"))
	f.success(f.command(tmp+"/adam-core", "shortcuts"))
	for _, name = range []string{"adam", "zt", "pz", "cxpz", "cq"} {
		equal(f, f.readLink(tmp+"/"+name), "adam-core")
	}
	f.success(f.grep(f.command(tmp+"/adam", "--version").stdout, "-Fx", "adam-core 9.0-core"))
	f.success(f.save(tmp+"/menu", false, f.commandWith(nil, output("1\n0\n3\n0\n6\n0\n0\n").stdout, false, tmp+"/adam", "menu")))
	f.success(f.grep("", "-Fq", "Adam Nowhere", tmp+"/menu"))
	f.success(f.grep("", "-Fq", "Install Egress", tmp+"/menu"))
	f.success(f.grep("", "-Fq", "Block mainland China IPs", tmp+"/menu"))
	f.success(f.grep("", "-Fq", "Unban all IPs", tmp+"/menu"))
	switched := f.terminal("4\n4\nzh\n0\n0\n", tmp+"/adam", "--lang", "en", "menu")
	f.success(switched)
	f.success(f.grep(switched.stdout, "-Fq", "8) 自动维护"))
	f.success(f.grep(f.command(tmp+"/adam", "--non-interactive", "f2b", "menu").stdout, "-Fq", "bantime"))
	f.success(f.grep(f.command(tmp+"/adam", "--non-interactive", "xray", "fwd", "menu").stdout, "-Fq", "toggle"))
	f.mkdirAll("/etc/nowhere", "/usr/local/bin")
	f.stub("/usr/local/bin/nowhere", "routing-nowhere")
	f.executable("/usr/local/bin/nowhere")
	f.write("/etc/nowhere/role", "portal\n")
	f.write("/etc/nowhere/nowhere.env", "PUBLIC_HOST_VALUE=\"portal.example.test\"\nPORT_VALUE=\"7443\"\nNET_VALUE=\"tcp\"\nTLS_MODE_VALUE=\"1\"\nSHARED_KEY_VALUE=\"1234567890abcdef1234567890abcdef\"\n")
	f.success(f.grep(f.command(tmp+"/zt").stdout, "-Fx", "Nowhere v3.5.0 (portal)"))
	f.success(f.grep(f.command(tmp+"/pz").stdout, "-Fq", "@portal.example.test:7443?"))
	f.success(f.grep(f.command(tmp+"/adam", "version").stdout, "-Fx", "v3.5.0"))
	f.mkdirAll("/etc/adam-xray/nodes", "/etc/snell/ports", "/var/lib/adam-caddy")
	f.chmod(0700, "/etc/adam-xray/nodes", "/var/lib/adam-caddy")
	f.success(f.command("chown", "65534", "/var/lib/adam-caddy"))
	f.touch("/etc/adam-xray/nodes/perms.env", "/etc/adam-xray/nodes/owner.env", "/etc/snell/ports/1234.conf")
	f.chmod(0644, "/etc/adam-xray/nodes/perms.env")
	f.chmod(0600, "/etc/adam-xray/nodes/owner.env")
	f.success(f.command("chown", "65534", "/etc/adam-xray/nodes/owner.env"))
	f.chmod(02640, "/etc/snell/ports/1234.conf")
	f.success(f.save(tmp+"/doctor", false, f.command(tmp+"/adam", "doctor", "--json")))
	f.success(f.save(tmp+"/doctor-short", false, f.command(tmp+"/adam", "doctor", "-j")))
	f.success(f.grep("", "-Fxq", "{", tmp+"/doctor-short"))
	f.success(f.grep("", "-Fq", "\"state\": \"unconfigured\"", tmp+"/doctor-short"))
	f.success(f.grep("", "-Fq", "\"state\": \"unconfigured\"", tmp+"/doctor"))
	for _, issue = range []string{"/etc/snell/ports/1234.conf", "/etc/adam-xray/nodes/perms.env", "/etc/adam-xray/nodes/owner.env"} {
		f.success(f.grep("", "-Fq", "\""+issue+"\"", tmp+"/doctor"))
	}
	f.reject(f.grep("", "-Fq", "\"/var/lib/adam-caddy\"", tmp+"/doctor"), "unexpected result for grep -Fq '\"/var/lib/adam-caddy\"' \"$tmp/doctor\";")
	f.reject(f.save(tmp+"/unknown", false, f.commandWith(nil, "", true, tmp+"/adam", "invalid-command")), "unexpected result for \"$tmp/adam\" invalid-command > \"$tmp/unknown\" 2>&1;")
	f.success(f.grep("", "-Fq", "unknown Adam command", tmp+"/unknown"))
	f.reject(f.grep("", "-Fq", "legacy execution", tmp+"/unknown"), "unexpected result for grep -Fq 'legacy execution' \"$tmp/unknown\";")
}

func stubRoutingLegacy(f *fixture, program string, args []string) int {
	f.success(output(strings.Join([]string{"legacy execution"}, " ") + "\n"))
	return 8
}

func stubRoutingNowhere(f *fixture, program string, args []string) int {
	switch subject := argument(args, 0); {
	case subject == "--version":
		f.success(output(newlineLines("Nowhere v3.5.0")))
	case subject == "fingerprint":
		f.success(output(newlineLines("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")))
	}
	return 0
}

func init() {
	stubHandlers["routing-legacy"] = stubRoutingLegacy
	stubHandlers["routing-nowhere"] = stubRoutingNowhere
}
