package contract

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func contractTunnelRepair(t *testing.T, args []string) {
	f := newFixture(t)
	// Exercise Cloudflare Tunnel configuration without connecting to an endpoint.
	adam := argument(args, 0)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.setenv("TEST_CALLS", tmp+"/calls")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.mkdirAll(tmp+"/bin", "/usr/local/bin", "/etc/systemd/system", "/etc/adam-cloudflared", "/etc/init.d")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.append("/etc/group", "adam-cloudflared:x:28769:\n")
	f.append("/etc/passwd", "adam-cloudflared:x:28769:28769:Cloudflared:/nonexistent:/bin/false\n")
	f.write("/etc/adam-cloudflared/tunnel.env", "TUNNEL_TOKEN=\"example-test-token\"\n")
	f.chmod(00644, "/etc/adam-cloudflared/tunnel.env")
	f.stub("/usr/local/bin/cloudflared", "tunnel-repair-cloudflared")
	f.stub(tmp+"/bin/systemctl", "tunnel-repair-systemctl")
	f.executable(tmp+"/bin/systemctl", "/usr/local/bin/cloudflared")
	f.success(f.command(adam, "tunnel", "repair"))
	f.success(f.grep("", "-Fxq", "User=root", "/etc/systemd/system/adam-cloudflared.service"))
	f.checkFile("/etc/adam-cloudflared/run-as-root", "-f", true)
	equal(f, number(f.grep("", "-c", "^restart -- adam-cloudflared$", os.Getenv("TEST_CALLS")).text()), 2)
	equal(f, f.mode("/etc/adam-cloudflared/tunnel.env"), "600")
	f.reject(f.grep("", "-q", "example-test-token", "/etc/systemd/system/adam-cloudflared.service"), "unit file included a plaintext token")
	f.remove("/etc/adam-cloudflared/run-as-root")
	f.setenv("SVC_INIT_OVERRIDE", "openrc")
	if !(fileIs("/etc/crontabs", "-d")) {
		f.mkdirAll("/etc/cron.d")
	}
	f.stub(tmp+"/bin/rc-service", "noop")
	f.copy(tmp+"/bin/rc-service", tmp+"/bin/rc-update")
	f.executable(tmp+"/bin/rc-service", tmp+"/bin/rc-update")
	f.success(f.command(adam, "tunnel", "repair"))
	f.success(f.grep("", "-q", "run-tunnel adam-cloudflared", "/etc/init.d/adam-cloudflared"))
	equal(f, f.command(adam, "run-tunnel", "adam-cloudflared").text(), "28769:configured")
}

func stubTunnelRepairCloudflared(f *fixture, program string, args []string) int {
	equal(f, strings.Join(args, " "), "--no-autoupdate tunnel run")
	equal(f, os.Getenv("TUNNEL_TOKEN"), "example-test-token")
	f.success(output(fmt.Sprintf("%s:configured\n", f.command("id", "-u").text())))
	return 0
}

func stubTunnelRepairSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), newlineLines(strings.Join(args, " ")))
	if strings.Join(args, " ") == "restart -- adam-cloudflared" {
		f.success(f.grep("", "-Fxq", "User=root", "/etc/systemd/system/adam-cloudflared.service"))
	}
	return 0
}

func init() {
	stubHandlers["tunnel-repair-cloudflared"] = stubTunnelRepairCloudflared
	stubHandlers["tunnel-repair-systemctl"] = stubTunnelRepairSystemctl
}
