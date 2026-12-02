package contract

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func contractXrayForward(t *testing.T, args []string) {
	f := newFixture(t)
	adam := argument(args, 0)
	tmp := t.TempDir()
	f.mkdirAll(tmp+"/bin", "/opt/adam-xray", "/etc/adam-xray/forward", "/etc/adam-xray/conf.d", "/etc/systemd/system")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.setenv("TEST_ACTIVE", tmp+"/active")
	f.setenv("TEST_ENABLED", tmp+"/enabled")
	f.setenv("TEST_FAIL", tmp+"/fail")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.setenv("ADAM_LANG", "en")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.stub("/opt/adam-xray/xray", "xray-forward-xray")
	f.stub(tmp+"/bin/systemctl", "xray-forward-systemctl")
	f.stub(tmp+"/bin/ss", "xray-forward-ss")
	f.executable(append([]string{"/opt/adam-xray/xray"}, glob(tmp+"/bin/"+"*")...)...)
	xr := "/etc/adam-xray"
	runWithEnv := func(env []string, args ...string) result {
		return f.commandWith(env, "", false, append([]string{adam, "--non-interactive", "xray", "fwd"}, args...)...)
	}
	run := func(args ...string) result { return runWithEnv(nil, args...) }
	id := run("add", "--listen", "127.0.0.1", "--port", "19451", "--target", "localhost", "--target-port", "19666", "--remark", "local test", "--follow-redirect").text()
	equal(f, id, "f01")
	f.checkFile(os.Getenv("TEST_ACTIVE"), "-e", true)
	f.checkFile(os.Getenv("TEST_ENABLED"), "-e", true)
	equal(f, f.mode(xr+"/forward/f01.env"), "600")
	f.success(f.grep("", "-Fq", "\"protocol\": \"dokodemo-door\"", xr+"/conf.d/20-forward.json"))
	f.success(f.grep("", "-Fq", "\"followRedirect\": true", xr+"/conf.d/20-forward.json"))
	f.success(f.grep("", "-Fq", "\"network\": \"tcp,udp\"", xr+"/conf.d/20-forward.json"))
	f.success(f.grep("", "-Fq", "\"fwd-f01\"", xr+"/conf.d/00-base.json"))
	f.success(f.grep(run("list", "--json").stdout, "-Fq", "\"remark\":\"local test\""))
	probe := run("test", "f01").text()
	f.success(f.grep(output(newlineLines(probe)).stdout, "-Fq", "localhost:19666"))
	f.success(run("add", "--proto", "udp", "--port", "19452", "--target", "[2001:db8::5]", "--target-port", "443"))
	probe = run("test", "f02").text()
	f.success(f.grep(output(newlineLines(probe)).stdout, "-Fq", "UDP only"))
	f.success(run("toggle", "f02"))
	f.success(f.grep("", "-Fx", "FWD_ENABLED=\"0\"", xr+"/forward/f02.env"))
	equal(f, f.grep("", "-c", "\"tag\":", xr+"/conf.d/20-forward.json").text(), "1")
	f.success(run("toggle", "f02"))
	f.success(f.grep("", "-Fx", "FWD_ENABLED=\"1\"", xr+"/forward/f02.env"))
	f.reject(run("add", "--id", "duplicate", "--proto", "udp", "--port", "19452", "--target", "localhost", "--target-port", "19666"), "unexpected result for run add --id duplicate --proto udp --port 19452 --target localhost --target-port 19666;")
	f.checkFile(xr+"/forward/duplicate.env", "-e", false)
	before := f.hash(xr + "/conf.d/20-forward.json")
	f.touch(os.Getenv("TEST_FAIL"))
	f.reject(run("delete", "f01"), "unexpected result for run delete f01;")
	f.checkFile(os.Getenv("TEST_ACTIVE"), "-e", true)
	f.checkFile(os.Getenv("TEST_ENABLED"), "-e", true)
	f.checkFile(xr+"/forward/f01.env", "-f", true)
	equal(f, f.hash(xr+"/conf.d/20-forward.json"), before)
	f.success(run("delete", "f01"))
	f.success(run("delete", "f02"))
	f.checkFile(xr+"/conf.d/20-forward.json", "-e", false)
	f.checkFile(os.Getenv("TEST_ACTIVE"), "-e", false)
	f.checkFile(os.Getenv("TEST_ENABLED"), "-e", false)
	equal(f, run("list", "--json").text(), "[]")
}

func stubXrayForwardXray(f *fixture, program string, args []string) int {
	switch subject := argument(args, 0); {
	case subject == "version":
		f.success(output(strings.Join([]string{"Xray 26.52.2"}, " ") + "\n"))
	case subject == "run":
		f.checkFile("/etc/adam-xray/conf.d/00-base.json", "-f", true)
	}
	return 0
}

func stubXrayForwardSystemctl(f *fixture, program string, args []string) int {
	switch subject := argument(args, 0); {
	case subject == "is-active":
		f.checkFile(os.Getenv("TEST_ACTIVE"), "-e", true)
	case subject == "is-enabled":
		f.checkFile(os.Getenv("TEST_ENABLED"), "-e", true)
	case subject == "restart":
		if fileIs(os.Getenv("TEST_FAIL"), "-f") {
			f.removeAll(os.Getenv("TEST_FAIL"), os.Getenv("TEST_ACTIVE"))
			return 1
		}
		f.touch(os.Getenv("TEST_ACTIVE"))
	case subject == "start":
		f.touch(os.Getenv("TEST_ACTIVE"))
	case subject == "stop":
		f.removeAll(os.Getenv("TEST_ACTIVE"))
	case subject == "enable":
		f.touch(os.Getenv("TEST_ENABLED"))
	case subject == "disable":
		f.removeAll(os.Getenv("TEST_ENABLED"), os.Getenv("TEST_ACTIVE"))
	}
	return 0
}

func stubXrayForwardSs(f *fixture, program string, args []string) int {
	var port string
	var proto string
	var rule string
	if fileIs(os.Getenv("TEST_ACTIVE"), "-e") {
	} else {
		return 0
	}
	for _, rule = range glob("/etc/adam-xray/forward/*.env") {
		if fileIs(rule, "-f") {
		} else {
			continue
		}
		if f.grep("", "-Fqx", "FWD_ENABLED=\"1\"", rule).ok() {
		} else {
			continue
		}
		proto = f.sed("", "-n", "s/^FWD_PROTO=\"\\(.*\\)\"$/\\1/p", rule).text()
		switch subject := argument(args, 1) + ":" + proto; {
		case subject == "-tln:udp", subject == "-uln:tcp":
			continue
		}
		port = f.sed("", "-n", "s/^FWD_LPORT=\"\\(.*\\)\"$/\\1/p", rule).text()
		if port != "" {
			f.success(output(fmt.Sprintf("LISTEN 0 100 0.0.0.0:%s 0.0.0.0:*\n", port)))
		}
	}
	return 0
}

func init() {
	stubHandlers["xray-forward-xray"] = stubXrayForwardXray
	stubHandlers["xray-forward-systemctl"] = stubXrayForwardSystemctl
	stubHandlers["xray-forward-ss"] = stubXrayForwardSs
}
