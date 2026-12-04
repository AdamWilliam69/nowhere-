package contract

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func contractSnellUpdate(t *testing.T, args []string) {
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
	f.mkdirAll(tmp+"/bin", "/usr/local/bin", "/etc/snell/ports")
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
	bin = "/usr/local/bin/snell-server"
	f.stub(bin, "snell-update-bin")
	f.stub(tmp+"/bin/systemctl", "snell-update-systemctl")
	f.stub(tmp+"/bin/ss", "snell-update-ss")
	f.executable(append([]string{bin}, glob(tmp+"/bin/"+"*")...)...)
	f.write("/etc/snell/version.txt", "v6.0.0b1\n")
	f.write("/etc/snell/snell-server.conf", "[snell-server]\nlisten = 0.0.0.0:19550\n")
	f.write("/etc/snell/ports/19551.conf", "[snell-server]\nlisten = 0.0.0.0:19551\n")
	f.write("/etc/snell/adam-snell.env", "SNELL_AUTO_UPDATE=\"1\"\nSNELL_CHANNEL=\"stable\"\n")
	f.success(f.command(adam, "maintain"))
	equal(f, f.readText("/etc/snell/version.txt"), "v6.0.0b1")
	f.checkFile(bin+".previous", "-e", false)
	f.write("/etc/snell/adam-snell.env", "SNELL_AUTO_UPDATE=\"1\"\nSNELL_CHANNEL=\"beta\"\n")
	f.success(f.commandWith([]string{"FAIL_NEW_SNELL=1"}, "", false, adam, "maintain"))
	equal(f, f.commandWith(nil, "", true, bin, "-v").ignoreFailure().text(), "Snell Server v6.0.0b1")
	equal(f, f.readText("/etc/snell/version.txt"), "v6.0.0b1")
	equal(f, f.grep("", "-c", "^restart -- snell-port@19551$", os.Getenv("TEST_CALLS")).text(), "2")
	f.success(f.grep("", "-Fq", "Snell update: rolled back to the previous binary", "/var/log/adam-maintain.log"))
	updated := f.command(adam, "maintain")
	f.success(updated)
	sum := f.hash(bin)
	f.success(f.grep(updated.stdout, "-Fq", sum))
	audit := strings.Fields(f.readText("/etc/snell/download-sha256.txt"))
	f.require(len(audit) == 3 && audit[0] == "v6.0.0b2" && audit[2] == sum, "unexpected Snell audit record")
	equal(f, f.commandWith(nil, "", true, bin, "-v").ignoreFailure().text(), "Snell Server v6.0.0b2")
	equal(f, f.readText("/etc/snell/version.txt"), "v6.0.0b2")
	f.success(f.grep("", "-Fq", "Snell updated to v6.0.0b2", "/var/log/adam-maintain.log"))
}

func stubSnellUpdateBin(f *fixture, program string, args []string) int {
	f.success(output("Snell Server v6.0.0b1\n"))
	return 1
}

func stubSnellUpdateSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), newlineLines(strings.Join(args, " ")))
	switch subject := strings.Join(args, " "); {
	case subject == "restart -- snell-port@19551":
		if (defaultValue(os.Getenv("FAIL_NEW_SNELL"), "0") == "1") && (f.grep(f.commandWith(nil, "", true, "/usr/local/bin/snell-server", "-v").stdout, "-Fq", "v6.0.0b2").ok()) {
			return 1
		}
	}
	return 0
}

func stubSnellUpdateSs(f *fixture, program string, args []string) int {
	f.success(output(newlineLines("LISTEN 0 50 0.0.0.0:19550 0.0.0.0:*", "LISTEN 0 50 0.0.0.0:19551 0.0.0.0:*")))
	return 0
}

func init() {
	stubHandlers["snell-update-bin"] = stubSnellUpdateBin
	stubHandlers["snell-update-systemctl"] = stubSnellUpdateSystemctl
	stubHandlers["snell-update-ss"] = stubSnellUpdateSs
}
