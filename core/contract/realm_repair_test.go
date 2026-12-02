package contract

import (
	"os"
	"strings"
	"testing"
)

func contractRealmRepair(t *testing.T, args []string) {
	f := newFixture(t)
	adam := argument(args, 0)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.setenv("TEST_CALLS", tmp+"/calls")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.mkdirAll(tmp+"/bin", "/usr/local/bin", "/etc/adam-realm/rules", "/etc/adam-realm/conf.d", "/etc/systemd/system")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.append("/etc/group", "adam-realm:x:28770:\n")
	f.append("/etc/passwd", "adam-realm:x:28770:28770:Realm:/nonexistent:/bin/false\n")
	f.stub("/usr/local/bin/realm", "noop")
	f.executable("/usr/local/bin/realm")
	f.write("/etc/adam-realm/rules/a.env", "RULE_ENABLED=\"1\"\nRULE_LIP=\"::\"\nRULE_LPORT=\"19080\"\nRULE_PROTO=\"tcp\"\nRULE_RHOST=\"target.example.test\"\nRULE_RPORT=\"8443\"\nRULE_LTRANS=\"ws;host=transport.example.test;path=/edge\"\nRULE_EXTRA_REMOTES=\"[2001:db8::1]:9443,backup.example.test:8443\"\nRULE_BALANCE=\"roundrobin\"\nRULE_SEND_PROXY=\"1\"\n")
	f.write("/etc/adam-realm/rules/bad.env", "RULE_ENABLED=\"1\"\nRULE_RPORT=\"invalid\"\n")
	f.write("/etc/adam-realm/rules/off.env", "RULE_ENABLED=\"0\"\n")
	f.touch("/etc/adam-realm/conf.d/rule-stale.toml", "/etc/adam-realm/conf.d/rule-off.toml")
	f.stub(tmp+"/bin/systemctl", "realm-repair-systemctl")
	f.stub(tmp+"/bin/ss", "realm-repair-ss")
	f.executable(glob(tmp + "/bin/*")...)
	f.success(f.command(adam, "realm", "repair"))
	cfg := "/etc/adam-realm/config.toml"
	f.success(f.grep("", "-Fxq", "listen = \"[::]:19080\"", cfg))
	f.success(f.grep("", "-Fxq", "remote = \"target.example.test:8443\"", cfg))
	f.success(f.grep("", "-Fxq", "extra_remotes = [\"[2001:db8::1]:9443\", \"backup.example.test:8443\"]", cfg))
	f.success(f.grep("", "-Fxq", "listen_transport = \"ws;host=transport.example.test;path=/edge\"", cfg))
	f.success(f.grep("", "-Fxq", "network = { no_tcp = false, use_udp = false, send_proxy = true, send_proxy_version = 2 }", cfg))
	equal(f, f.ownerMode(cfg), "0:28770:640")
	f.checkFile("/etc/adam-realm/conf.d/rule-bad.toml", "-e", false)
	f.checkFile("/etc/adam-realm/conf.d/rule-off.toml", "-e", false)
	f.checkFile("/etc/adam-realm/conf.d/rule-stale.toml", "-e", false)
	f.success(f.grep("", "-Fxq", "AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW", "/etc/systemd/system/adam-realm.service"))
	f.success(f.grep("", "-Fxq", "restart -- adam-realm", os.Getenv("TEST_CALLS")))
	f.write("/etc/adam-realm/rules/a.env", "RULE_ENABLED=\"0\"\n")
	f.success(f.command(adam, "realm", "repair"))
	f.success(f.grep("", "-Fxq", "endpoints = []", cfg))
	f.success(f.grep("", "-Fxq", "disable --now -- adam-realm", os.Getenv("TEST_CALLS")))
}

func stubRealmRepairSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), newlineLines(strings.Join(args, " ")))
	return 0
}

func stubRealmRepairSs(f *fixture, program string, args []string) int {
	f.success(output(newlineLines("LISTEN 0 50 [::]:19080 [::]:*")))
	return 0
}

func init() {
	stubHandlers["realm-repair-systemctl"] = stubRealmRepairSystemctl
	stubHandlers["realm-repair-ss"] = stubRealmRepairSs
}
