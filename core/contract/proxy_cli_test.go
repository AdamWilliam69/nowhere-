package contract

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func contractProxyCli(t *testing.T, args []string) {
	f := newFixture(t)
	var env string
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

	f.append("/etc/group", "adam-caddy:x:28781:\nadam-cloudflared:x:28782:\n")
	f.append("/etc/passwd", "adam-caddy:x:28781:28781:Caddy:/nonexistent:/bin/false\nadam-cloudflared:x:28782:28782:Tunnel:/nonexistent:/bin/false\n")
	f.stub(tmp+"/bin/systemctl", "proxy-cli-systemctl")
	f.stub(tmp+"/bin/ss", "proxy-cli-ss")
	f.executable(glob(tmp + "/bin/*")...)
	f.success(f.command(adam, "proxy", "install", "--email", "admin@example.test"))
	equal(f, f.command("/usr/local/bin/caddy", "version").text(), "v2.99.88")
	f.success(f.grep("", "-Fxq", "CADDY_EMAIL=\"admin@example.test\"", "/etc/adam-caddy/adam-caddy.env"))
	f.success(f.command(adam, "caddy", "add", "--domain", "edge.example.test", "--mode", "http", "--port", "19300", "--upstream", "127.0.0.1:8080"))
	f.success(f.grep(f.command(adam, "proxy", "config").stdout, "-Fq", "http://edge.example.test:19300 {"))
	f.reject(f.command(adam, "caddy", "add", "--domain", "edge.example.test", "--mode", "http", "--port", "19300", "--upstream", "127.0.0.1:8081"), "unexpected result for \"$ADAM\" caddy add --domain edge.example.test --mode http --port 19300 --upstream '127.0.0.1:8081';")
	f.reject(f.command(adam, "proxy", "edit", "s01", "--upstream", "https://reject.example.test"), "unexpected result for \"$ADAM\" proxy edit s01 --upstream 'https://reject.example.test';")
	f.success(f.grep("", "-Fq", "reverse_proxy 127.0.0.1:8080", "/etc/adam-caddy/sites/s01.caddy"))
	f.success(f.command(adam, "proxy", "add", "--domain", "remote.example.test", "--mode", "remote", "--upstream", "https://upstream.example.test"))
	f.success(f.grep(f.command(adam, "ports", "list").stdout, "-Eq", "^caddy +443/udp$"))
	f.success(f.grep(f.command(adam, "proxy", "list", "--json").stdout, "-Fq", "\"id\":\"s02\""))
	f.success(f.command(adam, "proxy", "toggle", "s01"))
	f.checkFile("/etc/adam-caddy/sites/s01.caddy", "-e", false)
	f.success(f.command(adam, "--yes", "proxy", "delete", "s01"))
	f.checkFile("/etc/adam-caddy/sites/s01.env", "-e", false)

	f.success(f.command(adam, "proxy", "tunnel", "install"))
	equal(f, f.command("/usr/local/bin/cloudflared", "--version").text(), "cloudflared version 2026.88.1")
	f.write(tmp+"/token", "sudo cloudflared service install Fixture_token_value\n")
	f.success(f.command(adam, "tunnel", "token", "--file", tmp+"/token"))
	env = "/etc/adam-cloudflared/tunnel.env"
	f.success(f.grep("", "-Fxq", "TUNNEL_TOKEN=\"Fixture_token_value\"", env))
	equal(f, f.mode(env), "600")
	f.reject(f.grep("", "-Fq", "Fixture_token_value", "/etc/systemd/system/adam-cloudflared.service", os.Getenv("TEST_CALLS")), "unexpected result for grep -Fq Fixture_token_value /etc/systemd/system/adam-cloudflared.service \"$TEST_CALLS\";")
	f.write(tmp+"/token", "Reject_bad_token\n")
	f.reject(f.command(adam, "tunnel", "token", "--file", tmp+"/token"), "unexpected result for \"$ADAM\" tunnel token --file \"$tmp/token\";")
	f.success(f.grep("", "-Fxq", "TUNNEL_TOKEN=\"Fixture_token_value\"", env))
	f.success(f.grep(f.command(adam, "proxy", "tunnel", "quick", "19300").stdout, "-Fxq", "--", "--no-autoupdate tunnel --url http://127.0.0.1:19300"))
	f.reject(f.command(adam, "--yes", "proxy", "uninstall"), "unexpected result for \"$ADAM\" --yes proxy uninstall;")
}

func stubProxyCliSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), newlineLines(strings.Join(args, " ")))
	switch subject := strings.Join(args, " "); {
	case subject == "restart -- adam-caddy":
		if f.grep("", append([]string{"-Fq", "reject.example.test"}, glob("/etc/adam-caddy/sites/*.caddy")...)...).ok() {
			return 1
		}
	case subject == "restart -- adam-cloudflared":
		if f.grep("", "-Fq", "Reject_bad_token", "/etc/adam-cloudflared/tunnel.env").ok() {
			return 1
		}
	}
	return 0
}

func stubProxyCliSs(f *fixture, program string, args []string) int {
	var port string
	switch subject := strings.Join(args, " "); {
	case subject == "-H -tln", subject == "-H -uln":
		for _, port = range []string{"80", "443", "19300"} {
			f.success(output(fmt.Sprintf("LISTEN 0 50 0.0.0.0:%s 0.0.0.0:*\n", port)))
		}
	}
	return 0
}

func init() {
	stubHandlers["proxy-cli-systemctl"] = stubProxyCliSystemctl
	stubHandlers["proxy-cli-ss"] = stubProxyCliSs
}
