package contract

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func contractRealmUpdate(t *testing.T, args []string) {
	f := newFixture(t)
	adam := argument(args, 0)
	fixture := argument(args, 1)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.unsetenv("GITHUB_TOKEN")
	f.unsetenv("HTTP_PROXY")
	f.unsetenv("NO_PROXY")
	f.unsetenv("no_proxy")
	f.mkdirAll(tmp+"/bin", "/usr/local/bin", "/etc/adam", "/etc/adam-realm/rules")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.setenv("TEST_CALLS", tmp+"/calls")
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
	f.write("/etc/adam/maintain.env", "MAINT_REALM_AUTO=\"1\"\n")
	f.write("/etc/adam-realm/version.txt", "v2.7.0\n")
	f.write("/etc/adam-realm/rules/a.env", "RULE_ENABLED=\"1\"\nRULE_LIP=\"::\"\nRULE_LPORT=\"19084\"\nRULE_PROTO=\"tcp\"\nRULE_RHOST=\"target.example.test\"\nRULE_RPORT=\"8443\"\n")
	f.stub(tmp+"/bin/systemctl", "realm-update-systemctl")
	f.stub(tmp+"/bin/ss", "realm-update-ss")
	f.executable(glob(tmp + "/bin/*")...)
	f.stub("/usr/local/bin/realm", "realm-update-realm")
	f.executable("/usr/local/bin/realm")
	f.success(f.commandWith([]string{"FAIL_NEW_REALM=1"}, "", false, adam, "maintain"))
	equal(f, f.command("/usr/local/bin/realm", "--version").text(), "realm 2.7.0")
	equal(f, f.readText("/etc/adam-realm/version.txt"), "v2.7.0")
	f.success(f.grep("", "-Fq", "Realm update: rolled back to the previous binary", "/var/log/adam-maintain.log"))
	equal(f, f.grep("", "-c", "^restart -- adam-realm$", os.Getenv("TEST_CALLS")).text(), "2")
	f.success(f.command(adam, "maintain"))
	equal(f, f.command("/usr/local/bin/realm", "--version").text(), "realm 2.99.7")
	equal(f, f.command("/usr/local/bin/realm.previous", "--version").text(), "realm 2.7.0")
	equal(f, f.readText("/etc/adam-realm/version.txt"), "v2.99.7")
	f.success(f.grep("", "-Fq", "Realm updated to v2.99.7", "/var/log/adam-maintain.log"))
}

func stubRealmUpdateSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), newlineLines(strings.Join(args, " ")))
	switch subject := strings.Join(args, " "); {
	case subject == "restart -- adam-realm":
		if (defaultValue(os.Getenv("FAIL_NEW_REALM"), "0") == "1") && (f.grep(f.command("/usr/local/bin/realm", "--version").stdout, "-Fq", "2.99.7").ok()) {
			return 1
		}
	}
	return 0
}

func stubRealmUpdateSs(f *fixture, program string, args []string) int {
	f.success(output(newlineLines("LISTEN 0 50 [::]:19084 [::]:*")))
	return 0
}

func stubRealmUpdateRealm(f *fixture, program string, args []string) int {
	f.success(output(strings.Join([]string{"realm 2.7.0"}, " ") + "\n"))
	return 0
}

func init() {
	stubHandlers["realm-update-systemctl"] = stubRealmUpdateSystemctl
	stubHandlers["realm-update-ss"] = stubRealmUpdateSs
	stubHandlers["realm-update-realm"] = stubRealmUpdateRealm
}
