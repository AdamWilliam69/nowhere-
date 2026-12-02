package contract

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func contractMaintenanceDaily(t *testing.T, args []string) {
	f := newFixture(t)
	// Test daily maintenance and the handoff for opt-in upstream updates.
	adam := argument(args, 0)
	fixture := argument(args, 1)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", tmp+"/legacy")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.setenv("TEST_CALLS", tmp+"/calls")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.mkdirAll(tmp+"/bin", "/etc/nowhere/certs/active", "/etc/systemd/system", "/etc/adam")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.stub(tmp+"/bin/systemctl", "maintenance-daily-systemctl")
	f.stub(os.Getenv("ADAM_LEGACY_SCRIPT"), "maintenance-daily-tool-2")
	f.executable(tmp+"/bin/systemctl", os.Getenv("ADAM_LEGACY_SCRIPT"))
	f.touch("/etc/systemd/system/nowhere.service")
	f.write("/etc/nowhere/role", "portal\n")
	f.write("/etc/nowhere/nowhere.env", "TLS_MODE_VALUE=\"2\"\nDOMAIN_VALUE=\"portal.example.test\"\nPORT_VALUE=\"7443\"\nNET_VALUE=\"tcp\"\nCRT_VALUE=\""+fixture+"/fullchain.pem\"\nKEY_PEM_VALUE=\""+fixture+"/privkey.pem\"\nCRT_RUNTIME_VALUE=\"/etc/nowhere/certs/active/fullchain.pem\"\nKEY_PEM_RUNTIME_VALUE=\"/etc/nowhere/certs/active/privkey.pem\"\n")
	f.success(f.command(adam, "maintain"))
	f.checkFile("/etc/nowhere/certs/active/fullchain.pem", "-f", true)
	f.checkFile("/etc/nowhere/certs/active", "-L", false)
	f.success(f.grep("", "-q", "7443", "/etc/sysctl.d/99-adam-reserved-ports.conf"))
	equal(f, number(f.grep("", "-c", "^restart -- nowhere$", os.Getenv("TEST_CALLS")).text()), 1)
	f.write(os.Getenv("TEST_CALLS"), "")
	f.write("/etc/adam/maintain.env", "MAINT_DAILY_RESTART=\"1\"\n")
	f.success(f.command(adam, "maintain"))
	equal(f, number(f.grep("", "-c", "^restart -- nowhere$", os.Getenv("TEST_CALLS")).text()), 1)
	f.write(os.Getenv("TEST_CALLS"), "")
	f.write("/etc/adam/maintain.env", "MAINT_SCRIPT_AUTO=\"1\"\nMAINT_DAILY_RESTART=\"1\"\n")
	f.success(f.command(adam, "maintain"))
	equal(f, number(f.grep("", "-c", "^restart -- nowhere$", os.Getenv("TEST_CALLS")).text()), 1)
	f.reject(f.grep("", "-q", "^legacy ", os.Getenv("TEST_CALLS")), "unexpected result for grep -q '^legacy ' \"$TEST_CALLS\";")
}

func stubMaintenanceDailySystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), newlineLines(strings.Join(args, " ")))
	return 0
}

func stubMaintenanceDailyTool2(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), fmt.Sprintf("legacy %s\n", strings.Join(args, " ")))
	return 0
}

func init() {
	stubHandlers["maintenance-daily-systemctl"] = stubMaintenanceDailySystemctl
	stubHandlers["maintenance-daily-tool-2"] = stubMaintenanceDailyTool2
}
