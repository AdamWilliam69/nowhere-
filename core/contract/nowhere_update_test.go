package contract

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func contractNowhereUpdate(t *testing.T, args []string) {
	f := newFixture(t)
	var bin string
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
	f.mkdirAll(tmp+"/bin", "/usr/local/bin", "/etc/adam", "/etc/nowhere")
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
	bin = "/usr/local/bin/nowhere"
	f.stub(bin, "nowhere-update-bin")
	f.stub(tmp+"/bin/systemctl", "nowhere-update-systemctl")
	f.stub(tmp+"/bin/ss", "nowhere-update-ss")
	f.executable(append([]string{bin}, glob(tmp+"/bin/"+"*")...)...)
	f.write(bin+".previous", "existing restore point\n")
	f.write("/etc/nowhere/version.previous.txt", "v3.4.1\n")
	f.write("/etc/nowhere/role", "portal\n")
	f.write("/etc/nowhere/nowhere.env", "PORT_VALUE=\"19666\"\nNET_VALUE=\"tcp\"\nMORPH_VALUE=\"1\"\nMORPH_GRADE_VALUE=\"core\"\n")
	f.write("/etc/adam/maintain.env", "MAINT_NOWHERE_AUTO=\"1\"\n")
	f.write("/etc/nowhere/version.txt", "v3.1.9\n")
	f.success(f.command(adam, "maintain"))
	equal(f, f.readText("/etc/nowhere/version.txt"), "v3.1.9")
	f.success(f.grep("", "-q", "require upgrading its peers first", "/var/log/adam-maintain.log"))
	f.require(!((fileIs(os.Getenv("TEST_CALLS"), "-e")) && (f.grep("", "-q", "^restart -- nowhere$", os.Getenv("TEST_CALLS")).ok())), "unexpected result for test -e \"$TEST_CALLS\" && grep -q '^restart -- nowhere$' \"$TEST_CALLS\";")
	f.write("/etc/nowhere/version.txt", "v3.5.0\n")
	f.success(f.commandWith([]string{"FAIL_NEW_NOWHERE=1"}, "", false, adam, "maintain"))
	equal(f, f.command(bin, "--version").text(), "nowhere 3.5.0")
	equal(f, f.readText("/etc/nowhere/version.txt"), "v3.5.0")
	equal(f, f.readText("/etc/nowhere/version.previous.txt"), "v3.4.1")
	equal(f, f.readText(bin+".previous"), "existing restore point")
	equal(f, f.grep("", "-c", "^restart -- nowhere$", os.Getenv("TEST_CALLS")).text(), "2")
	f.success(f.grep("", "-Fq", "Nowhere update: rolled back to the previous binary", "/var/log/adam-maintain.log"))
	f.success(f.command(adam, "maintain"))
	equal(f, f.command(bin, "--version").text(), "nowhere 3.5.2")
	equal(f, f.command(bin+".previous", "--version").text(), "nowhere 3.5.0")
	equal(f, f.readText("/etc/nowhere/version.txt"), "v3.5.2")
	equal(f, f.readText("/etc/nowhere/version.previous.txt"), "v3.5.0")
	f.success(f.grep("", "-Fq", "Nowhere updated to v3.5.2", "/var/log/adam-maintain.log"))
}

func stubNowhereUpdateBin(f *fixture, program string, args []string) int {
	f.success(output("nowhere 3.5.0\n"))
	return 0
}

func stubNowhereUpdateSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), newlineLines(strings.Join(args, " ")))
	switch subject := strings.Join(args, " "); {
	case subject == "restart -- nowhere":
		if (defaultValue(os.Getenv("FAIL_NEW_NOWHERE"), "0") == "1") && (f.grep(f.command("/usr/local/bin/nowhere", "--version").stdout, "-Fq", "3.5.2").ok()) {
			return 1
		}
	}
	return 0
}

func stubNowhereUpdateSs(f *fixture, program string, args []string) int {
	f.success(output(newlineLines("LISTEN 0 50 0.0.0.0:19666 0.0.0.0:*")))
	return 0
}

func init() {
	stubHandlers["nowhere-update-bin"] = stubNowhereUpdateBin
	stubHandlers["nowhere-update-systemctl"] = stubNowhereUpdateSystemctl
	stubHandlers["nowhere-update-ss"] = stubNowhereUpdateSs
}
