package contract

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func contractSnellRepair(t *testing.T, args []string) {
	f := newFixture(t)
	// Test group ownership, instantiated services and listener checks in a fresh container.
	adam := argument(args, 0)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.setenv("TEST_CALLS", tmp+"/calls")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.mkdirAll(tmp+"/bin", "/usr/local/bin", "/etc/systemd/system", "/etc/snell/ports")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.append("/etc/group", "snell:x:28768:\n")
	f.append("/etc/passwd", "snell:x:28768:28768:Snell:/nonexistent:/bin/false\n")
	f.stub("/usr/local/bin/snell-server", "noop")
	f.chmod(0755, "/usr/local/bin/snell-server")
	f.write("/etc/snell/snell-server.conf", "listen = 0.0.0.0:18000,[::]:18000\npsk = fixture-passphrase\n")
	f.write("/etc/snell/ports/18001.conf", "listen = [::]:18001\npsk = fixture-extra\n")
	f.chmod(00644, "/etc/snell/snell-server.conf", "/etc/snell/ports/18001.conf")
	f.stub(tmp+"/bin/systemctl", "snell-repair-systemctl")
	f.stub(tmp+"/bin/ss", "snell-repair-ss")
	f.executable(glob(tmp + "/bin/*")...)
	f.success(f.command(adam, "snell", "repair"))
	f.success(f.grep("", "-Fxq", "restart -- snell", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fxq", "restart -- snell-port@18001", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fxq", "disable --now -- snell-port@19000.service", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fxq", "disable --now -- snell-port@18000.service", os.Getenv("TEST_CALLS")))
	f.reject(f.grep("", "-Fxq", "disable --now -- snell-port@18001.service", os.Getenv("TEST_CALLS")), "Snell disabled an active configured extra listener")
	f.success(f.grep("", "-q", "^ExecStart=.*/ports/%i.conf$", "/etc/systemd/system/snell-port@.service"))
	f.success(f.grep("", "-q", "^User=snell$", "/etc/systemd/system/snell.service"))
	equal(f, f.ownerMode("/etc/snell/snell-server.conf"), "0:28768:640")
	equal(f, f.ownerMode("/etc/snell/ports/18001.conf"), "0:28768:640")

	f.stub(tmp+"/bin/rc-service", "snell-repair-rc-service")
	f.copy(tmp+"/bin/rc-service", tmp+"/bin/rc-update")
	f.executable(tmp+"/bin/rc-service", tmp+"/bin/rc-update")
	f.setenv("SVC_INIT_OVERRIDE", "openrc")
	f.mkdirAll("/etc/init.d")
	if !(fileIs("/etc/crontabs", "-d")) {
		f.mkdirAll("/etc/cron.d")
	}
	f.success(f.command(adam, "snell", "repair"))
	f.success(f.grep("", "-Fxq", "openrc snell restart", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fxq", "openrc snell-port@18001 restart", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fxq", "capabilities=\"cap_net_bind_service\"", "/etc/init.d/snell"))
}

func stubSnellRepairSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), newlineLines(strings.Join(args, " ")))
	switch subject := strings.Join(args, " "); {
	case subject == "list-units --all --plain snell-port@*.service --no-legend":
		f.success(output(strings.Join([]string{"snell-port@19000.service loaded active running"}, " ") + "\n"))
		f.success(output(strings.Join([]string{"snell-port@18000.service loaded active running"}, " ") + "\n"))
		f.success(output(strings.Join([]string{"snell-port@18001.service loaded active running"}, " ") + "\n"))
	}
	return 0
}

func stubSnellRepairSs(f *fixture, program string, args []string) int {
	f.success(output(newlineLines("LISTEN 0 50 0.0.0.0:18000 0.0.0.0:*", "LISTEN 0 50 [::]:18001 [::]:*")))
	return 0
}

func stubSnellRepairRcService(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), fmt.Sprintf("openrc %s\n", strings.Join(args, " ")))
	return 0
}

func init() {
	stubHandlers["snell-repair-systemctl"] = stubSnellRepairSystemctl
	stubHandlers["snell-repair-ss"] = stubSnellRepairSs
	stubHandlers["snell-repair-rc-service"] = stubSnellRepairRcService
}
