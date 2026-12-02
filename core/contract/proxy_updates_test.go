package contract

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func contractProxyUpdates(t *testing.T, args []string) {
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
	f.mkdirAll(tmp+"/bin", "/usr/local/bin", "/etc/adam", "/etc/adam-caddy")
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
	f.write("/etc/adam/maintain.env", "MAINT_CADDY_AUTO=\"1\"\nMAINT_CF_TUNNEL_AUTO=\"1\"\n")
	f.write("/etc/adam-caddy/Caddyfile", ":8080 { respond \"fixture\" }\n")
	f.stub(tmp+"/bin/systemctl", "proxy-updates-systemctl")
	f.executable(tmp + "/bin/systemctl")
	f.stub("/usr/local/bin/caddy", "proxy-updates-caddy")
	f.stub("/usr/local/bin/cloudflared", "proxy-updates-cloudflared")
	f.executable("/usr/local/bin/caddy", "/usr/local/bin/cloudflared")
	f.success(f.commandWith([]string{"FAIL_NEW_TUNNEL=1"}, "", false, adam, "maintain"))
	equal(f, f.command("/usr/local/bin/caddy", "version").text(), "v2.99.88")
	equal(f, f.command("/usr/local/bin/caddy.previous", "version").text(), "v2.9.0")
	equal(f, f.command("/usr/local/bin/cloudflared", "--version").text(), "cloudflared version 2025.1.0")
	f.success(f.grep("", "-Fq", "Cloudflare Tunnel update: rolled back to the previous binary", "/var/log/adam-maintain.log"))
	equal(f, f.grep("", "-c", "^restart -- adam-cloudflared$", os.Getenv("TEST_CALLS")).text(), "2")
	f.success(f.command(adam, "maintain"))
	equal(f, f.command("/usr/local/bin/cloudflared", "--version").text(), "cloudflared version 2026.88.1")
	equal(f, f.command("/usr/local/bin/cloudflared.previous", "--version").text(), "cloudflared version 2025.1.0")
	f.success(f.grep("", "-Fq", "Cloudflare Tunnel updated to 2026.88.1", "/var/log/adam-maintain.log"))
}

func stubProxyUpdatesSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), newlineLines(strings.Join(args, " ")))
	switch subject := strings.Join(args, " "); {
	case subject == "restart -- adam-cloudflared":
		if (defaultValue(os.Getenv("FAIL_NEW_TUNNEL"), "0") == "1") && (f.grep(f.command("/usr/local/bin/cloudflared", "--version").stdout, "-Fq", "2026.88.1").ok()) {
			return 1
		}
	}
	return 0
}

func stubProxyUpdatesCaddy(f *fixture, program string, args []string) int {
	f.success(output(strings.Join([]string{"v2.9.0"}, " ") + "\n"))
	return 0
}

func stubProxyUpdatesCloudflared(f *fixture, program string, args []string) int {
	f.success(output(strings.Join([]string{"cloudflared version 2025.1.0"}, " ") + "\n"))
	return 0
}

func init() {
	stubHandlers["proxy-updates-systemctl"] = stubProxyUpdatesSystemctl
	stubHandlers["proxy-updates-caddy"] = stubProxyUpdatesCaddy
	stubHandlers["proxy-updates-cloudflared"] = stubProxyUpdatesCloudflared
}
