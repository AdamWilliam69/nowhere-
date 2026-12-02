package contract

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func contractRealmCli(t *testing.T, args []string) {
	f := newFixture(t)
	adam := argument(args, 0)
	fixture := argument(args, 1)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.unsetenv("GITHUB_TOKEN")
	f.unsetenv("HTTP_PROXY")
	f.unsetenv("NO_PROXY")
	f.unsetenv("no_proxy")
	f.mkdirAll(tmp+"/bin", "/usr/local/bin", "/etc/systemd/system")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.setenv("TEST_CALLS", tmp+"/calls")
	proxyPID := f.start(fixture, tmp)
	i := "0"
	for !(fileIs(tmp+"/address", "-s")) {
		f.require(processAlive(proxyPID), "release proxy exited")
		i = strconv.Itoa(number(i) + 1)
		f.require(number(i) < 100, "test \"$i\" -lt 100")
		time.Sleep(100 * time.Millisecond)
	}
	f.setenv("HTTPS_PROXY", "http://"+f.readText(tmp+"/address"))
	f.setenv("SSL_CERT_FILE", tmp+"/ca.pem")

	f.append("/etc/group", "adam-realm:x:28770:\n")
	f.append("/etc/passwd", "adam-realm:x:28770:28770:Realm:/nonexistent:/bin/false\n")
	f.stub(tmp+"/bin/systemctl", "realm-cli-systemctl")
	f.stub(tmp+"/bin/ss", "realm-cli-ss")
	f.executable(glob(tmp + "/bin/*")...)
	f.success(f.command(adam, "--non-interactive", "realm", "install"))
	equal(f, f.command("/usr/local/bin/realm", "--version").text(), "realm 2.99.7")
	equal(f, f.readText("/etc/adam-realm/version.txt"), "v2.99.7")
	f.success(f.command(adam, "pf", "add", "--listen", "0.0.0.0:19100", "--remote", "target.example.test:8443", "--protocol", "tcp", "--send-proxy"))
	cfg := "/etc/adam-realm/config.toml"
	f.success(f.grep("", "-Fxq", "remote = \"target.example.test:8443\"", cfg))
	f.success(f.grep("", "-Fxq", "network = { no_tcp = false, use_udp = false, send_proxy = true, send_proxy_version = 2 }", cfg))
	f.reject(f.command(adam, "pf", "add", "--listen", "0.0.0.0:19100", "--remote", "collision.example.test:8443", "--protocol", "tcp"), "unexpected result for \"$ADAM\" pf add --listen 0.0.0.0:19100 --remote collision.example.test:8443 --protocol tcp;")
	f.reject(f.command(adam, "realm", "edit", "r01", "--remote", "reject.example.test:8443"), "unexpected result for \"$ADAM\" realm edit r01 --remote reject.example.test:8443;")
	f.success(f.grep("", "-Fxq", "remote = \"target.example.test:8443\"", cfg))
	f.checkFile("/etc/adam-realm/run-as-root", "-e", false)
	f.success(f.command(adam, "realm", "edit", "r01", "--remote", "changed.example.test:8443"))
	f.success(f.grep("", "-Fxq", "remote = \"changed.example.test:8443\"", cfg))
	f.success(f.command(adam, "realm", "batch", "--ports", "19101-19102", "--remote", "target.example.test"))
	f.success(f.grep("", "-Fxq", "remote = \"target.example.test:19101\"", cfg))
	f.success(f.grep("", "-Fxq", "remote = \"target.example.test:19102\"", cfg))
	f.success(f.command(adam, "realm", "batch", "--ports", "19103", "--remote", "target.example.test:8433"))
	f.success(f.grep("", "-Fxq", "remote = \"target.example.test:8433\"", cfg))
	if f.commandWith(nil, "", true, adam, "realm", "tune", "--dns-mode", "ipv6_first").ok() {
		t.Fatal("unexpected result")
	}
	f.success(f.command(adam, "realm", "tune", "--dns-mode", "ipv6_then_ipv4", "--tcp-timeout", "10"))
	f.success(f.grep("", "-Fxq", "mode = \"ipv6_then_ipv4\"", cfg))
	f.success(f.grep("", "-Fxq", "tcp_timeout = 10", cfg))
	f.success(f.command(adam, "realm", "export", tmp+"/realm.tgz"))
	equal(f, f.mode(tmp+"/realm.tgz"), "600")
	f.success(f.command(adam, "realm", "toggle", "r01"))
	f.reject(f.grep("", "-Fq", "changed.example.test", cfg), "unexpected result for grep -Fq 'changed.example.test' \"$cfg\";")
	f.success(f.command(adam, "realm", "delete", "r01"))
	f.checkFile("/etc/adam-realm/rules/r01.env", "-e", false)
	f.success(f.command(adam, "realm", "import", tmp+"/realm.tgz"))
	f.success(f.grep("", "-Fxq", "remote = \"changed.example.test:8443\"", cfg))
	f.success(f.grep(f.command(adam, "realm", "list", "--json").stdout, "-Fq", "\"id\":\"r01\""))
	f.reject(f.command(adam, "--yes", "realm", "uninstall"), "unexpected result for \"$ADAM\" --yes realm uninstall;")
	f.checkFile("/usr/local/bin/realm", "-x", true)
}

func stubRealmCliSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), newlineLines(strings.Join(args, " ")))
	if (strings.Join(args, " ") == "restart -- adam-realm") && (f.grep("", "-Fq", "reject.example.test", "/etc/adam-realm/config.toml").ok()) {
		return 1
	}
	return 0
}

func stubRealmCliSs(f *fixture, program string, args []string) int {
	var port string
	switch subject := strings.Join(args, " "); {
	case subject == "-H -tln", subject == "-H -uln":
		for _, port = range []string{"19100", "19101", "19102", "19103"} {
			f.success(output(fmt.Sprintf("LISTEN 0 50 0.0.0.0:%s 0.0.0.0:*\n", port)))
		}
	}
	return 0
}

func init() {
	stubHandlers["realm-cli-systemctl"] = stubRealmCliSystemctl
	stubHandlers["realm-cli-ss"] = stubRealmCliSs
}
