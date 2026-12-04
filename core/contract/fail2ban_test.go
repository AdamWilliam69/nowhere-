package contract

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func contractFail2ban(t *testing.T, args []string) {
	f := newFixture(t)
	var expected string
	// Run only in a disposable container with simulated package and init tools.
	adam := argument(args, 0)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.setenv("TEST_LOG", tmp+"/log")
	f.setenv("TEST_UPGRADED", tmp+"/upgraded")
	f.setenv("SSH_CONNECTION", "2001:db8::12 47339 2001:db8::13 2022")
	packageManager := f.sed(f.command(adam, "caps").stdout, "-n", "s/^pkg_mgr=//p").text()
	switch subject := packageManager; {
	case subject == "apt":
		packageManager = "apt-get"
		expected = "apt-get install -y -qq --only-upgrade fail2ban"
	case subject == "dnf", subject == "yum":
		expected = packageManager + " upgrade -y -q fail2ban"
	case subject == "apk":
		expected = "apk upgrade fail2ban"
	default:
		t.Log("unsupported test package manager " + packageManager)
		t.Fatal("unexpected result")
	}
	f.mkdirAll(tmp+"/bin", "/etc/fail2ban/jail.d")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.write("/etc/fail2ban/jail.d/adam-sshd.local", "[sshd]\nenabled = true\nport = 22\nbackend = systemd\nbanaction = nftables[type=multiport]\nbantime = 30m\nfindtime = 10m\nmaxretry = 5\nignoreip = 127.0.0.1/8 ::1\n")
	f.stub(tmp+"/bin/"+packageManager, "fail2ban-tool-1")
	f.stub(tmp+"/bin/systemctl", "fail2ban-systemctl")
	f.stub(tmp+"/bin/journalctl", "fail2ban-journalctl")
	f.stub(tmp+"/bin/fail2ban-client", "fail2ban-fail2ban-client")
	f.executable(glob(tmp + "/bin/*")...)
	for _, lang := range []string{"en", "zh"} {
		f.setenv("ADAM_LANG", lang)
		f.removeAll(os.Getenv("TEST_UPGRADED"), os.Getenv("TEST_LOG"))
		restart := f.terminal("", adam, "f2b", "restart")
		f.success(restart)
		message := "trying to upgrade fail2ban"
		if lang == "zh" {
			message = "尝试升级 fail2ban"
		}
		f.require(strings.Contains(restart.stdout, message), restart.stdout)
		f.success(f.grep("", "-Fxq", expected, os.Getenv("TEST_LOG")))
		equal(f, number(f.grep("", "-c", "^systemctl restart -- fail2ban$", os.Getenv("TEST_LOG")).text()), 2)
	}
	f.setenv("ADAM_LANG", "en")
	f.success(f.grep("", "-q", "^port = 2022$", "/etc/fail2ban/jail.d/adam-sshd.local"))
	f.success(f.command(adam, "f2b", "bantime", "35"))
	f.success(f.grep("", "-q", "^bantime = 35m$", "/etc/fail2ban/jail.d/adam-sshd.local"))
	f.reject(f.save(tmp+"/out", false, f.commandWith(nil, "", true, adam, "f2b", "ban", "2001:0DB8:0000:0000:0000:0000:0000:0012")), "Fail2ban accepted the current SSH client address")
	f.success(f.grep("", "-q", "current SSH client", tmp+"/out"))
	f.success(f.command(adam, "f2b", "ban", "192.0.2.55"))
	f.success(f.grep("", "-q", "^fail2ban-client set sshd banip 192.0.2.55$", os.Getenv("TEST_LOG")))
	f.success(f.grep(f.command(adam, "f2b", "banned").stdout, "-q", "Currently banned: 0"))
}

func stubFail2banTool1(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_LOG"), fmt.Sprintf("%s %s\n", filepath.Base(program), strings.Join(args, " ")))
	switch subject := strings.Join(args, " "); {
	case wildcard("*upgrade*fail2ban*", subject):
		f.touch(os.Getenv("TEST_UPGRADED"))
	}
	return 0
}

func stubFail2banSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_LOG"), fmt.Sprintf("%s %s\n", filepath.Base(program), strings.Join(args, " ")))
	if (strings.Join(args, " ") == "restart -- fail2ban") && (!(fileIs(os.Getenv("TEST_UPGRADED"), "-e"))) {
		return 1
	}
	return 0
}

func stubFail2banJournalctl(f *fixture, program string, args []string) int {
	f.success(output("ModuleNotFoundError: No module named 'asynchat'\n"))
	return 0
}

func stubFail2banFail2banClient(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_LOG"), fmt.Sprintf("%s %s\n", filepath.Base(program), strings.Join(args, " ")))
	switch subject := strings.Join(args, " "); {
	case subject == "status":
		f.success(output("Jail list: sshd\n"))
	case subject == "status sshd":
		f.success(output("Currently banned: 0\n"))
	}
	return 0
}

func init() {
	stubHandlers["fail2ban-tool-1"] = stubFail2banTool1
	stubHandlers["fail2ban-systemctl"] = stubFail2banSystemctl
	stubHandlers["fail2ban-journalctl"] = stubFail2banJournalctl
	stubHandlers["fail2ban-fail2ban-client"] = stubFail2banFail2banClient
}
