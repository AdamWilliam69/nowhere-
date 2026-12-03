package contract

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSandboxInstall(t *testing.T) {
	image := os.Getenv("ADAM_SANDBOX_IMAGE")
	if image == "" {
		t.Skip("set ADAM_SANDBOX_IMAGE to run the complete install flow")
	}
	runInContainer(t, prepareAssets(t), image, "sandbox-install")
}

func contractSandboxInstall(t *testing.T) {
	const adam = "/usr/local/bin/adam"
	f := newFixture(t)
	f.require(!available("go"), "install sandbox must start without a Go toolchain")
	tmp := t.TempDir()
	f.mkdir(filepath.Join(tmp, "bin"))
	f.mkdirAll("/etc/systemd/system")
	f.setenv("PATH", filepath.Join(tmp, "bin")+":"+os.Getenv("PATH"))
	f.setenv("ADAM_LANG", "en")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.setenv("TEST_CALLS", filepath.Join(tmp, "calls"))
	f.setenv("TEST_STATUS", tmp)
	f.setenv("ADAM_BACKUP_DIR", filepath.Join(tmp, "backups"))
	stage := "/fixtures/transition"
	f.setenv("TEST_ADAM_CANDIDATE", filepath.Join(stage, "adam-core-linux-"+runtime.GOARCH))
	f.startProxy("/fixtures/release-proxy", tmp)
	f.stub(filepath.Join(tmp, "bin", "systemctl"), "sandbox-systemctl")
	f.stub(filepath.Join(tmp, "bin", "ss"), "sandbox-ss")
	f.stub(filepath.Join(tmp, "bin", "journalctl"), "nowhere-cli-journalctl")

	bootstrap := filepath.Join(stage, "adam-bootstrap-linux-"+runtime.GOARCH)
	f.success(f.grep(f.terminal("0\n", bootstrap, "--from-local", "/fixtures/adam-core", "--", "menu").stdout, "-Fq", "Adam Nowhere"))
	equal(f, f.readLink(adam), "adam-core")
	f.checkFile("/etc/systemd/system/adam-maintain.timer", "-f", true)
	t.Log("installed Adam and opened its menu in the clean container")

	run := func(args ...string) result {
		return f.command(append([]string{adam, "--yes", "--non-interactive"}, args...)...)
	}
	f.success(run("nowhere", "install", "--host", "public.example.test", "--net", "tcp", "--port", "19666"))
	f.success(f.grep("", "-Fq", "tls=1", "/etc/nowhere/.service.env"))
	f.success(f.grep(run("nowhere", "fingerprint").stdout, "-Fq", strings.Repeat("a", 64)))
	f.success(run("nowhere", "migrate-tls2", "--domain", "portal.example.test", "--cert-method", "manual",
		"--cert", "/fixtures/cert-fixture/fullchain.pem", "--cert-key", "/fixtures/cert-fixture/privkey.pem"))
	f.success(f.grep("", "-Fq", "tls=2&crt=/etc/nowhere/certs/active/fullchain.pem", "/etc/nowhere/.service.env"))
	f.success(f.grep(run("nowhere", "config").stdout, "-Fq", "sni=portal.example.test"))
	t.Log("installed Nowhere with TLS=1 and migrated it to TLS=2")

	f.success(run("xray", "install", "--tag", "26.52.2", "--host", "xray.example.test"))
	f.success(run("xray", "add", "--tag", "vision", "--type", "vision", "--sni", "example.com", "--port", "19668"))
	f.success(f.grep(run("xray", "links", "vision").stdout, "-Fq", "@xray.example.test:19668"))
	snellInstaller := f.terminal("19669\n\n\n\nsnell.example.test\n测试节点\nbeta\n", adam, "snell", "install")
	f.success(snellInstaller)
	f.success(f.grep(snellInstaller.stdout, "-Fq", "the default was used"))
	f.success(f.grep("", "-Fq", "19669", "/etc/snell/snell-server.conf"))
	f.success(run("realm", "install"))
	f.success(run("realm", "add", "--listen", "0.0.0.0:19670", "--remote", "target.example.test:8443", "--protocol", "tcp"))
	f.success(f.grep("", "-Fq", "19670", "/etc/adam-realm/config.toml"))
	for _, unit := range []string{"nowhere", "adam-xray", "snell", "adam-realm"} {
		f.require(fileIs(filepath.Join(tmp, unit+".active"), "-f"), unit+" did not activate")
	}

	diagnostics := run("doctor", "--json")
	f.success(diagnostics)
	for _, name := range []string{"nowhere", "xray", "snell", "realm"} {
		f.success(f.grep(diagnostics.stdout, "-Fq", "\""+name+"\""))
	}
	t.Log("installed Xray, Snell and Realm and ran doctor")

	f.success(run("backup"))
	archives := glob(filepath.Join(tmp, "backups", "*.tgz"))
	equal(f, len(archives), 1)
	f.success(run("restore", archives[0], "--validate-only"))
	const config = "/etc/snell/snell-server.conf"
	original := f.read(config)
	f.write(config, strings.Replace(original, "19669", "19599", 1))
	f.success(f.terminal("yes\n", adam, "restore", archives[0]))
	equal(f, f.read(config), original)
	f.success(f.grep("", "-Fxq", "systemctl stop -- snell", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fxq", "systemctl restart -- snell", os.Getenv("TEST_CALLS")))
	t.Log("created and validated a backup, then restored the running installation")

	updater := f.terminal("4\n1\n1\n0\n0\n", adam, "menu")
	f.success(updater)
	f.success(f.grep(updater.stdout, "-Fq", "Adam updated to "+contractTag))
	f.success(f.grep(updater.stdout, "-Fq", "Adam is up to date"))
	equal(f, run("internal-release").text(), "adam-core-native "+contractTag)
	equal(f, f.command("/usr/local/bin/adam-core.previous", "internal-release").text(), "adam-core-native development")
	f.success(f.grep(run("update-script").stdout, "-Fx", "Adam is up to date"))
	f.success(f.grep(f.terminal("0\n", adam, "menu").stdout, "-Fq", "Adam Nowhere"))
	t.Log("updated Adam to the sandbox release and opened the menu again")
}

func init() {
	stubHandlers["sandbox-systemctl"] = func(f *fixture, _ string, args []string) int {
		return stubApplyLiveSystemctl(f, "systemctl", args)
	}
	stubHandlers["sandbox-ss"] = func(f *fixture, _ string, args []string) int {
		if !strings.Contains(strings.Join(args, " "), "-tln") {
			return 0
		}
		for _, item := range []struct{ unit, bin, port string }{
			{"nowhere", "nowhere", "19666"},
			{"adam-xray", "xray", "19668"},
			{"snell", "snell-server", "19669"},
			{"adam-realm", "realm", "19670"},
		} {
			if fileIs(filepath.Join(os.Getenv("TEST_STATUS"), item.unit+".active"), "-f") {
				fmt.Printf("LISTEN 0 50 0.0.0.0:%s 0.0.0.0:* users:((%q,pid=421,fd=4))\n", item.port, item.bin)
			}
		}
		return 0
	}
}
