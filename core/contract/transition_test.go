package contract

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func contractTransition(t *testing.T, args []string) {
	f := newFixture(t)
	adam, proxy, stage, legacy := args[0], args[1], args[2], args[3]
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("SVC_INIT_OVERRIDE", "none")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	for _, key := range []string{"ADAM_ROOT_PREFIX", "GITHUB_TOKEN", "GH_TOKEN", "HTTP_PROXY", "NO_PROXY", "no_proxy"} {
		f.unsetenv(key)
	}
	f.mkdir(filepath.Join(tmp, "bin"))
	f.setenv("PATH", filepath.Join(tmp, "bin")+":"+os.Getenv("PATH"))
	f.setenv("TEST_STAGE", stage)
	calls := filepath.Join(tmp, "legacy-downloads")
	f.setenv("TEST_CALLS", calls)
	f.setenv("TEST_ADAM_CANDIDATE", filepath.Join(stage, "adam-core-linux-"+runtime.GOARCH))
	f.stub(filepath.Join(tmp, "bin", "curl"), "transition-curl")

	bridge := filepath.Join(stage, "nowhere-install.sh")
	bootstrap := filepath.Join(stage, "adam-bootstrap-linux-"+runtime.GOARCH)
	f.success(f.grep(f.command(bridge, "--version").stdout, "-Fx", "nowhere-install.sh "+strings.TrimPrefix(contractTag, "nowhereV")))
	f.require(!fileIs(calls, "-e"), "version must not download anything")
	local := filepath.Join(tmp, "local")
	localAdam := filepath.Join(local, "adam")
	f.success(f.command(bootstrap, "--from-local", adam, "--install-dir", local))
	equal(f, f.command(localAdam, "internal-release").text(), "adam-core-native development")
	invalid := filepath.Join(tmp, "invalid-elf")
	f.write(invalid, "not an ELF executable")
	f.reject(f.command(bootstrap, "--from-local", invalid, "--install-dir", local), "bootstrap installed an invalid ELF")
	equal(f, f.command(localAdam, "internal-release").text(), "adam-core-native development")

	f.setenv("TEST_BAD_ADAM_DIGEST", "1")
	badProxy := f.startProxy(proxy, tmp)
	f.reject(f.command(localAdam, "update-script", "--tag", contractTag), "update accepted an invalid digest")
	f.reject(f.command(bootstrap, "--tag", contractTag, "--install-dir", local), "bootstrap accepted an invalid digest")
	equal(f, f.command(localAdam, "internal-release").text(), "adam-core-native development")
	f.require(!fileIs(filepath.Join(local, "adam-core.previous"), "-e"), "failed update changed the rollback binary")
	f.stop(badProxy)

	f.unsetenv("TEST_BAD_ADAM_DIGEST")
	f.startProxy(proxy, tmp)
	f.success(f.command(localAdam, "update-script", "--tag", contractTag))
	equal(f, f.command(localAdam, "internal-release").text(), "adam-core-native "+contractTag)
	equal(f, f.command(filepath.Join(local, "adam-core.previous"), "internal-release").text(), "adam-core-native development")
	f.success(f.grep(f.command(localAdam, "update-script").stdout, "-Fx", "Adam is up to date"))
	installed := filepath.Join(local, "adam-core")
	previous := installed + ".previous"
	// A damaged trailer gives the same executable identity but different bytes.
	f.append(installed, "damaged trailer")
	damaged := f.hash(installed)
	f.success(f.command(localAdam, "update-script"))
	equal(f, f.hash(installed), damaged)
	f.success(f.command(localAdam, "update-script", "--force"))
	equal(f, f.hash(installed), f.hash(filepath.Join(stage, "adam-core-linux-"+runtime.GOARCH)))
	equal(f, f.hash(previous), damaged)

	conflict := filepath.Join(tmp, "conflict")
	f.mkdirAll(filepath.Join(conflict, "pz"))
	f.reject(f.command(bootstrap, "--tag", contractTag, "--install-dir", conflict), "bootstrap overwrote a conflicting directory")
	f.checkFile(filepath.Join(conflict, "pz"), "-d", true)
	for _, entry := range []string{"adam-core", "adam", "zt"} {
		f.require(!fileIs(filepath.Join(conflict, entry), "-e"), "install left "+entry)
	}
	conflict = filepath.Join(tmp, "conflict-link")
	f.mkdir(conflict)
	f.symlink("adam-nowhere-manager.sh", filepath.Join(conflict, "adam"))
	f.symlink("/bin/sh", filepath.Join(conflict, "pz"))
	f.reject(f.command(bootstrap, "--tag", contractTag, "--install-dir", conflict), "bootstrap overwrote an unrelated symlink")
	equal(f, f.readLink(filepath.Join(conflict, "adam")), "adam-nowhere-manager.sh")
	equal(f, f.readLink(filepath.Join(conflict, "pz")), "/bin/sh")
	for _, entry := range []string{"adam-core", "zt"} {
		f.require(!fileIs(filepath.Join(conflict, entry), "-e"), "install left "+entry)
	}

	const installedAdam = "/usr/local/bin/adam"
	const installedCore = "/usr/local/bin/adam-core"
	const legacyManager = "/usr/local/bin/adam-nowhere-manager.sh"
	if available("bash") {
		f.mkdirAll("/usr/local/bin")
		f.copy(legacy, legacyManager)
		f.executable(legacyManager)
		f.symlink("adam-nowhere-manager.sh", installedAdam)
		assertStaged := func() {
			t.Helper()
			f.require(!fileIs(installedCore, "-e"), "legacy update activated Adam before the operator ran it")
			equal(f, f.hash(legacyManager+".bak"), f.hash(legacy))
			equal(f, f.hash(legacyManager), f.hash(bridge))
		}
		f.success(f.command(installedAdam, "--non-interactive", "update-script"))
		assertStaged()

		// v8.9 re-executes a newly staged manager during maintenance. Keep the
		// original maintenance implementation running until the operator opts in.
		f.copy(legacy, legacyManager)
		f.mkdirAll("/etc/adam")
		f.write("/etc/adam/maintain.env", "MAINT_SCRIPT_AUTO=\"1\"\nMAINT_DAILY_RESTART=\"1\"\n")
		restarted := filepath.Join(tmp, "legacy-restarted")
		f.stub(filepath.Join(tmp, "bin", "systemctl"), "transition-systemctl")
		f.setenv("TEST_STAGE_RESTART", restarted)
		f.write(calls, "")
		f.success(f.command(legacyManager, "maintain"))
		f.checkFile(restarted, "-e", true)
		assertStaged()
		equal(f, strings.Count(f.read(calls), "\n"), 2)
		f.remove(restarted)
		f.success(f.command(legacyManager, "maintain"))
		f.checkFile(restarted, "-e", true)
		equal(f, strings.Count(f.read(calls), "\n"), 2)
		f.success(f.grep(f.command(installedAdam, "--non-interactive", "help").stdout, "-Fq", "Usage"))
	} else {
		f.success(f.grep(f.command(bridge, "--non-interactive", "help").stdout, "-Fq", "Usage"))
	}
	equal(f, f.command(installedAdam, "internal-release").text(), "adam-core-native "+contractTag)
	equal(f, f.readLink("/usr/local/bin/zt"), "adam-core")
}

func init() {
	stubHandlers["transition-curl"] = func(f *fixture, _ string, args []string) int {
		var url, destination string
		for i := 0; i < len(args); i++ {
			switch args[i] {
			case "-o", "--output":
				i++
				destination = args[i]
			default:
				if strings.HasPrefix(args[i], "https://") {
					url = args[i]
				}
			}
		}
		f.append(os.Getenv("TEST_CALLS"), url+"\n")
		address, _, _ := strings.Cut(url, "?")
		var name string
		switch address {
		case "https://raw.githubusercontent.com/siyep/nowhere-/main/nowhere-install.sh.sha256":
			name = "nowhere-install.sh.sha256"
		case "https://raw.githubusercontent.com/siyep/nowhere-/main/nowhere-install.sh":
			name = "nowhere-install.sh"
		case "https://github.com/siyep/nowhere-/releases/download/" + contractTag + "/adam-bootstrap-linux-" + runtime.GOARCH:
			name = "adam-bootstrap-linux-" + runtime.GOARCH
		default:
			return 1
		}
		path := filepath.Join(os.Getenv("TEST_STAGE"), name)
		if destination == "" {
			f.success(output(f.read(path)))
		} else {
			f.copy(path, destination)
		}
		return 0
	}
	stubHandlers["transition-systemctl"] = func(f *fixture, _ string, args []string) int {
		switch strings.Join(args, " ") {
		case "is-active --quiet snell":
			return 0
		case "restart snell":
			f.touch(os.Getenv("TEST_STAGE_RESTART"))
			return 0
		default:
			return 1
		}
	}
}
