package contract

import (
	"os"
	"strings"
	"testing"
)

func contractMaintenanceTimers(t *testing.T, args []string) {
	f := newFixture(t)
	var file string
	// Run in a disposable container. Systemd calls are logged by a stub.
	adam := argument(args, 0)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SYSTEMD_CALLS", tmp+"/calls")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.mkdirAll(tmp+"/bin", "/etc/adam", "/etc/systemd/system")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.stub(tmp+"/bin/systemctl", "maintenance-timers-systemctl")
	f.executable(tmp + "/bin/systemctl")
	f.write("/etc/adam/maintain.env", "MAINT_WATCHDOG=\"0\"\n")
	f.success(f.command(adam, "maintain", "timers", "install"))
	f.success(f.grep("", "-Fxq", "ExecStart=\""+adam+"\" watchdog", "/etc/systemd/system/adam-watchdog.service"))
	f.success(f.grep("", "-Fxq", "OnCalendar=*-*-* 04:00:00", "/etc/systemd/system/adam-maintain.timer"))
	f.success(f.grep("", "-Fxq", "enable --now -- adam-maintain.timer", os.Getenv("SYSTEMD_CALLS")))
	f.success(f.grep("", "-Fxq", "disable --now -- adam-watchdog.timer", os.Getenv("SYSTEMD_CALLS")))
	f.reject(f.grep("", "-Fxq", "disable --now -- adam-snell-update.timer", os.Getenv("SYSTEMD_CALLS")), "unexpected result for grep -Fxq 'disable --now -- adam-snell-update.timer' \"$SYSTEMD_CALLS\";")
	f.success(f.commandWith([]string{"LEGACY_TIMER_STATE=loaded"}, "", false, adam, "maintain", "timers", "install"))
	f.success(f.grep("", "-Fxq", "disable --now -- adam-snell-update.timer", os.Getenv("SYSTEMD_CALLS")))
	f.success(f.command(adam, "maintain", "timers", "remove"))
	f.checkFile("/etc/systemd/system/adam-maintain.timer", "-e", false)
	f.checkFile("/etc/systemd/system/adam-watchdog.service", "-e", false)

	f.write("/etc/adam/maintain.env", "MAINT_WATCHDOG=\"1\"\n")
	f.setenv("SVC_INIT_OVERRIDE", "none")
	if fileIs("/etc/crontabs", "-d") {
		file = "/etc/crontabs/root"
		f.write(file, "10 1 * * * /bin/true\n")
	} else {
		f.mkdirAll("/etc/cron.d")
		file = "/etc/cron.d/adam-maintain"
	}
	f.success(f.command(adam, "maintain", "timers", "install"))
	f.success(f.command(adam, "maintain", "timers", "install"))
	equal(f, number(f.grep("", "-c", "watchdog --scheduled", file).text()), 1)
	f.success(f.grep("", "-q", "maintain --scheduled", file))
	f.success(f.command(adam, "maintain", "timers", "remove"))
	if file == "/etc/crontabs/root" {
		equal(f, f.readText(file), "10 1 * * * /bin/true")
	} else {
		f.checkFile(file, "-e", false)
	}
}

func stubMaintenanceTimersSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("SYSTEMD_CALLS"), newlineLines(strings.Join(args, " ")))
	if strings.Join(args, " ") == "show --property=LoadState --value -- adam-snell-update.timer" {
		f.success(output(newlineLines(defaultValue(os.Getenv("LEGACY_TIMER_STATE"), "not-found"))))
	}
	return 0
}

func init() {
	stubHandlers["maintenance-timers-systemctl"] = stubMaintenanceTimersSystemctl
}
