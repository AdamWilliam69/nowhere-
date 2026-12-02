package contract

import (
	"os"
	"strings"
	"testing"
)

func contractLiveRestore(t *testing.T, args []string) {
	f := newFixture(t)
	// Run with stdin on a terminal and send yes to the live restore prompt.
	adam := argument(args, 0)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.unsetenv("ADAM_BACKUP_PASSPHRASE")
	f.setenv("TEST_CALLS", tmp+"/calls")
	f.setenv("TEST_STOPPED", tmp+"/stopped")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.mkdirAll(tmp+"/bin", tmp+"/archive/etc/snell", "/etc/snell", "/usr/local/bin", "/etc/systemd/system")
	f.append("/etc/group", "snell:x:28779:\n")
	f.append("/etc/passwd", "snell:x:28779:28779:Snell:/nonexistent:/bin/false\n")
	f.stub(tmp+"/bin/systemctl", "live-restore-systemctl")
	f.stub(tmp+"/bin/ss", "live-restore-ss")
	f.stub("/usr/local/bin/snell-server", "noop")
	f.executable(append([]string{"/usr/local/bin/snell-server"}, glob(tmp+"/bin/"+"*")...)...)
	f.write("/etc/systemd/system/snell.service", "[Service]\n")
	f.write("/etc/snell/snell-server.conf", "[snell-server]\nlisten = 0.0.0.0:18443\npsk = original\n")
	f.write(tmp+"/archive/etc/snell/snell-server.conf", "[snell-server]\nlisten = 0.0.0.0:19443\npsk = restored\n")
	f.success(f.command("tar", "-C", tmp+"/archive", "-czf", tmp+"/restore.tgz", "etc/snell"))
	f.success(f.command(adam, "--non-interactive", "restore", tmp+"/restore.tgz"))
	f.success(f.grep("", "-Fxq", "psk = original", "/etc/snell/snell-server.conf"))
	f.checkFile(os.Getenv("TEST_CALLS"), "-e", false)
	f.success(f.terminal("yes\n", adam, "restore", tmp+"/restore.tgz"))
	f.success(f.grep("", "-Fxq", "psk = restored", "/etc/snell/snell-server.conf"))
	equal(f, f.ownerMode("/etc/snell/snell-server.conf"), "0:28779:640")
	f.success(f.grep("", "-Fxq", "stop -- snell", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fxq", "restart -- snell", os.Getenv("TEST_CALLS")))
	f.checkFile(os.Getenv("TEST_STOPPED"), "-e", false)
}

func stubLiveRestoreSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), newlineLines(strings.Join(args, " ")))
	switch subject := strings.Join(args, " "); {
	case subject == "is-active --quiet -- snell":
		f.checkFile(os.Getenv("TEST_STOPPED"), "-e", false)
	case subject == "stop -- snell":
		f.touch(os.Getenv("TEST_STOPPED"))
	case subject == "restart -- snell", subject == "start -- snell":
		f.removeAll(os.Getenv("TEST_STOPPED"))
	}
	return 0
}

func stubLiveRestoreSs(f *fixture, program string, args []string) int {
	f.success(output(newlineLines("LISTEN 0 50 0.0.0.0:19443 0.0.0.0:*")))
	return 0
}

func init() {
	stubHandlers["live-restore-systemctl"] = stubLiveRestoreSystemctl
	stubHandlers["live-restore-ss"] = stubLiveRestoreSs
}
