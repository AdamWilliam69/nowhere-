package contract

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func contractMaintenanceJobs(t *testing.T, args []string) {
	f := newFixture(t)
	// Stub init and protocol entrypoints in a disposable container.
	adam := argument(args, 0)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.setenv("TEST_CALLS", tmp+"/actions")
	f.setenv("TEST_ACTIVE", tmp+"/active")
	f.setenv("TEST_PIN", "ba614f4ed68baa2f1abc1dff21335bb71274b834e111548dc30d1aa5c2e7af4e")
	f.mkdirAll(tmp+"/bin", "/etc/nowhere", "/etc/adam", "/run", "/etc/systemd/system", "/usr/local/bin")
	f.append("/etc/group", "nowhere:x:28772:\n")
	f.append("/etc/passwd", "nowhere:x:28772:28772:Nowhere:/nonexistent:/bin/false\n")
	f.stub("/usr/local/bin/nowhere", "noop")
	f.executable("/usr/local/bin/nowhere")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.write(os.Getenv("TEST_CALLS"), "")
	f.touch("/etc/systemd/system/nowhere.service")
	f.write("/etc/nowhere/role", "portal\n")
	f.write("/etc/nowhere/nowhere.env", "PORT_VALUE=\"7443\"\nNET_VALUE=\"tcp\"\nTLS_MODE_VALUE=\"1\"\nSHARED_KEY_VALUE=\"00112233445566778899aabbccddeeff\"\n")
	f.write("/etc/adam/maintain.env", "MAINT_WATCHDOG=\"1\"\n")
	f.write("/etc/adam/notify.env", "NOTIFY_ENABLED=\"0\"\n")
	f.stub(tmp+"/bin/systemctl", "maintenance-jobs-systemctl")
	f.stub(tmp+"/bin/journalctl", "maintenance-jobs-journalctl")
	f.stub(tmp+"/bin/ss", "maintenance-jobs-ss")
	f.executable(glob(tmp + "/bin/*")...)

	f.touch("/run/nowhere-certbot-renewing")
	f.success(f.command(adam, "watchdog"))
	f.reject(f.grep("", "-q", "restart -- nowhere", os.Getenv("TEST_CALLS")), "watchdog restarted during an ACME renewal")
	f.remove("/run/nowhere-certbot-renewing")
	f.success(f.command(adam, "watchdog"))
	f.success(f.grep("", "-q", "^systemctl restart -- nowhere$", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-qx", "fingerprint="+os.Getenv("TEST_PIN"), "/etc/nowhere/tls-pin.txt"))
	equal(f, f.mode("/etc/nowhere/tls-pin.txt"), "600")

	f.remove(os.Getenv("TEST_ACTIVE"))
	now := output(strconv.FormatInt(time.Now().Unix(), 10)).text()
	f.write("/run/adam-wd-heal.r1.nowhere", fmt.Sprintf("%s\n%s\n%s\n", now, now, now))
	f.write(os.Getenv("TEST_CALLS"), "")
	f.success(f.save(tmp+"/recovery", false, f.command(adam, "watchdog")))
	f.success(f.grep("", "-q", "attempting component repair", tmp+"/recovery"))
	f.success(f.grep("", "-q", "recovered after component repair", tmp+"/recovery"))
	equal(f, number(f.grep("", "-c", "^systemctl restart -- nowhere$", os.Getenv("TEST_CALLS")).text()), 1)
	f.remove(os.Getenv("TEST_ACTIVE"))
	f.write(os.Getenv("TEST_CALLS"), "")
	f.success(f.command(adam, "watchdog"))
	f.reject(f.grep("", "-q", "restart -- nowhere", os.Getenv("TEST_CALLS")), "watchdog ignored its repair cooldown")

	f.chmod(00644, "/etc/adam/maintain.env", "/etc/adam/notify.env")
	f.success(f.command(adam, "repair"))
	equal(f, f.mode("/etc/adam/maintain.env"), "600")
	equal(f, f.mode("/etc/adam/notify.env"), "600")
	f.success(f.grep("", "-q", "7443", "/etc/sysctl.d/99-adam-reserved-ports.conf"))
}

func stubMaintenanceJobsSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), fmt.Sprintf("systemctl %s\n", strings.Join(args, " ")))
	switch subject := strings.Join(args, " "); {
	case subject == "is-enabled --quiet -- nowhere":
		return 0
	case wildcard("is-enabled --quiet -- "+"*", subject):
		return 1
	case subject == "is-active --quiet -- nowhere":
		f.checkFile(os.Getenv("TEST_ACTIVE"), "-e", true)
	case subject == "restart -- nowhere":
		f.touch(os.Getenv("TEST_ACTIVE"))
	case subject == "show -p MainPID --value nowhere":
		f.success(output("4321\n"))
	case subject == "show -p InvocationID --value nowhere":
		f.success(output("0123456789abcdef0123456789abcdef\n"))
	}
	return 0
}

func stubMaintenanceJobsJournalctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), fmt.Sprintf("journalctl %s\n", strings.Join(args, " ")))
	switch subject := " " + strings.Join(args, " ") + " "; {
	case wildcard("*"+" _PID=4321 _SYSTEMD_INVOCATION_ID=0123456789abcdef0123456789abcdef "+"*", subject):
		f.success(output(fmt.Sprintf("Current fingerprint %s\n", os.Getenv("TEST_PIN"))))
	}
	return 0
}

func stubMaintenanceJobsSs(f *fixture, program string, args []string) int {
	if fileIs(os.Getenv("TEST_ACTIVE"), "-e") {
		f.success(output(strings.Join([]string{"LISTEN 0 128 0.0.0.0:7443 0.0.0.0:*"}, " ") + "\n"))
	}
	return 0
}

func init() {
	stubHandlers["maintenance-jobs-systemctl"] = stubMaintenanceJobsSystemctl
	stubHandlers["maintenance-jobs-journalctl"] = stubMaintenanceJobsJournalctl
	stubHandlers["maintenance-jobs-ss"] = stubMaintenanceJobsSs
}
