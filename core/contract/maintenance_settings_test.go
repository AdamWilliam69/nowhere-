package contract

import (
	"os"
	"strings"
	"testing"
)

func contractMaintenanceSettings(t *testing.T, args []string) {
	f := newFixture(t)
	adam := argument(args, 0)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.setenv("TEST_CALLS", tmp+"/calls")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.unsetenv("GITHUB_TOKEN")
	f.mkdirAll(tmp+"/bin", "/etc/adam", "/etc/snell", "/etc/systemd/system", "/usr/local/bin")
	f.stub(tmp+"/bin/systemctl", "maintenance-settings-systemctl")
	f.executable(tmp + "/bin/systemctl")
	state := "/etc/adam/maintain.env"
	notify := "/etc/adam/notify.env"
	f.write(state, "GITHUB_TOKEN=\"test_fixture_token\"\nUNRECOGNIZED_KEY=\"retained\"\n")
	equal(f, f.command(adam, "maintain", "setting", "watchdog").text(), "on")
	equal(f, f.command(adam, "maintain", "setting", "strict-sha").text(), "on")
	f.success(f.command(adam, "maintain", "setting", "watchdog", "off"))
	f.success(f.grep("", "-Fxq", "MAINT_WATCHDOG=\"0\"", state))
	f.success(f.grep("", "-Fxq", "disable --now -- adam-watchdog.timer", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fxq", "UNRECOGNIZED_KEY=\"retained\"", state))
	equal(f, f.mode(state), "600")
	f.reject(f.commandWith([]string{"REJECT_TIMERS=1"}, "", false, adam, "maintain", "setting", "restart", "on"), "unexpected result for REJECT_TIMERS=1 \"$ADAM\" maintain setting restart on;")
	equal(f, f.command(adam, "maintain", "setting", "restart").text(), "off")
	f.write(os.Getenv("TEST_CALLS"), "")
	f.success(f.command(adam, "maintain", "setting", "strict-sha", "off"))
	f.checkFile(os.Getenv("TEST_CALLS"), "-s", false)
	f.reject(f.command(adam, "maintain", "setting", "snell", "on"), "unexpected result for \"$ADAM\" maintain setting snell on;")
	f.stub("/usr/local/bin/snell-server", "noop")
	f.executable("/usr/local/bin/snell-server")
	f.write("/etc/snell/adam-snell.env", "SNELL_CHANNEL=\"beta\"\nSNELL_MAJOR=\"5\"\n")
	f.success(f.command(adam, "maintain", "setting", "snell", "on"))
	f.success(f.grep("", "-Fxq", "SNELL_AUTO_UPDATE=\"1\"", "/etc/snell/adam-snell.env"))
	f.success(f.grep("", "-Fxq", "SNELL_CHANNEL=\"beta\"", "/etc/snell/adam-snell.env"))
	equal(f, f.command(adam, "maintain", "github-token", "status").text(), "saved")
	equal(f, f.commandWith([]string{"GITHUB_TOKEN=environment_test_token"}, "", false, adam, "maintain", "github-token", "status").text(), "environment")
	f.success(f.grep("", "-Fxq", "GITHUB_TOKEN=\"test_fixture_token\"", state))
	f.success(f.command(adam, "maintain", "github-token", "clear"))
	equal(f, f.command(adam, "maintain", "github-token", "status").text(), "unset")
	f.reject(f.grep("", "-q", "^GITHUB_TOKEN=", state), "unexpected result for grep -q '^GITHUB_TOKEN=' \"$state\";")
	f.write(notify, "NOTIFY_TYPE=\"webhook\"\nNOTIFY_ENABLED=\"1\"\nNOTIFY_WEBHOOK_URL=\"https://alerts.example.test/configured\"\n")
	f.success(f.grep(f.command(adam, "maintain", "notify", "status").stdout, "-Fx", "on webhook"))
	f.success(f.command(adam, "maintain", "notify", "toggle"))
	f.success(f.grep(f.command(adam, "maintain", "notify", "status").stdout, "-Fx", "off webhook"))
	f.success(f.grep("", "-Fxq", "NOTIFY_WEBHOOK_URL=\"https://alerts.example.test/configured\"", notify))
	equal(f, f.mode(notify), "600")
}

func stubMaintenanceSettingsSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), newlineLines(strings.Join(args, " ")))
	switch subject := strings.Join(args, " "); {
	case subject == "enable --now -- adam-maintain.timer":
		f.require(defaultValue(os.Getenv("REJECT_TIMERS"), "0") != "1", "test \"${REJECT_TIMERS-0}\" != 1")
	}
	return 0
}

func init() {
	stubHandlers["maintenance-settings-systemctl"] = stubMaintenanceSettingsSystemctl
}
