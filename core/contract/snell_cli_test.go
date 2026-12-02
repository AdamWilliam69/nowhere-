package contract

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func contractSnellCli(t *testing.T, args []string) {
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
	f.mkdirAll(tmp+"/bin", "/usr/local/bin", "/etc/systemd/system")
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

	f.append("/etc/group", "snell:x:28778:\n")
	f.append("/etc/passwd", "snell:x:28778:28778:Snell:/nonexistent:/bin/false\n")
	f.stub(tmp+"/bin/systemctl", "snell-cli-systemctl")
	f.stub(tmp+"/bin/ss", "snell-cli-ss")
	f.executable(glob(tmp + "/bin/*")...)
	cfg := "/etc/snell/snell-server.conf"
	f.success(f.command(adam, "snell", "install", "--tag", "v6.0.0b2", "--port", "19200", "--name", "Fixture", "--public-host", "snell.example.test"))
	equal(f, f.readText("/etc/snell/version.txt"), "v6.0.0b2")
	f.success(f.grep("", "-Eq", "^psk = [A-Za-z0-9][A-Za-z0-9_-]{30,46}[A-Za-z0-9]$", cfg))
	equal(f, f.ownerMode(cfg), "0:28778:640")
	f.success(f.grep(f.command(adam, "snell", "config").stdout, "-Fq", "Fixture = snell, snell.example.test, 19200"))
	f.write(tmp+"/psk", "Independent_test_key\n")
	f.success(f.command(adam, "snell", "add-port", "--port", "19201", "--mode", "unshaped", "--psk-file", tmp+"/psk"))
	f.success(f.grep("", "-Fxq", "psk = Independent_test_key", "/etc/snell/ports/19201.conf"))
	f.success(f.grep(f.command(adam, "snell", "ports").stdout, "-Fq", "19201"))
	f.success(f.command(adam, "snell", "health"))
	f.reject(f.command(adam, "snell", "reconfig", "--port", "19203", "--name", "Rejected"), "unexpected result for \"$ADAM\" snell reconfig --port 19203 --name Rejected;")
	f.success(f.grep("", "-Fq", ":19200", cfg))
	f.success(f.grep("", "-Fxq", "SNELL_NODE_NAME=\"Fixture\"", "/etc/snell/adam-snell.env"))
	f.success(f.command(adam, "--yes", "snell", "del-port", "19200"))
	f.success(f.grep("", "-Fq", ":19201", cfg))
	f.success(f.grep("", "-Fxq", "psk = Independent_test_key", cfg))
	f.checkFile("/etc/snell/ports/19201.conf", "-e", false)
	f.success(f.grep("", "-Fxq", "disable --now -- snell-port@19201", os.Getenv("TEST_CALLS")))
	f.success(f.command(adam, "snell", "auto", "stable"))
	f.success(f.grep("", "-Fxq", "SNELL_CHANNEL=\"stable\"", "/etc/snell/adam-snell.env"))
	f.success(f.command(adam, "snell", "auto", "on"))
	f.success(f.grep("", "-Fxq", "SNELL_AUTO_UPDATE=\"1\"", "/etc/snell/adam-snell.env"))
	f.reject(f.command(adam, "--yes", "snell", "uninstall"), "unexpected result for \"$ADAM\" --yes snell uninstall;")
	f.checkFile("/usr/local/bin/snell-server", "-x", true)
}

func stubSnellCliSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), newlineLines(strings.Join(args, " ")))
	if (strings.Join(args, " ") == "restart -- snell") && (f.grep("", "-Fq", ":19203", "/etc/snell/snell-server.conf").ok()) {
		return 1
	}
	return 0
}

func stubSnellCliSs(f *fixture, program string, args []string) int {
	if strings.Join(args, " ") == "-H -tln" {
		f.success(output(newlineLines("LISTEN 0 50 0.0.0.0:19200 0.0.0.0:*", "LISTEN 0 50 0.0.0.0:19201 0.0.0.0:*", "LISTEN 0 50 0.0.0.0:19203 0.0.0.0:*")))
	}
	return 0
}

func init() {
	stubHandlers["snell-cli-systemctl"] = stubSnellCliSystemctl
	stubHandlers["snell-cli-ss"] = stubSnellCliSs
}
