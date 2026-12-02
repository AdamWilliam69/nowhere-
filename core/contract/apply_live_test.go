package contract

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func contractApplyLive(t *testing.T, args []string) {
	f := newFixture(t)
	adam := argument(args, 0)
	fixture := argument(args, 1)
	pems := argument(args, 2)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	if fileIs("/etc/alpine-release", "-f") {
		f.setenv("SVC_INIT_OVERRIDE", "openrc")
		f.mkdirAll("/etc/crontabs")
	}
	f.setenv("TEST_CALLS", tmp+"/calls")
	f.setenv("TEST_STATUS", tmp)
	f.setenv("TEST_PEMS", pems)
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.unsetenv("GITHUB_TOKEN")
	f.unsetenv("GH_TOKEN")
	f.unsetenv("HTTP_PROXY")
	f.unsetenv("NO_PROXY")
	f.unsetenv("no_proxy")
	f.mkdirAll(tmp+"/bin", "/etc/adam")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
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
	f.stub(tmp+"/bin/systemctl", "apply-live-systemctl")
	f.stub(tmp+"/bin/rc-service", "apply-live-rc-service")
	f.stub(tmp+"/bin/rc-update", "apply-live-rc-update")
	f.stub(tmp+"/bin/ss", "apply-live-ss")
	f.stub(tmp+"/bin/ufw", "apply-live-ufw")
	f.stub(tmp+"/bin/certbot", "apply-live-certbot")
	f.executable(glob(tmp + "/bin/*")...)
	f.write("/etc/adam/maintain.env", "MAINT_NOWHERE_AUTO=\"1\"\n")
	f.write(tmp+"/profile", "APPLY_LANG=en\nAPPLY_NOWHERE_ENABLE=1\nAPPLY_NOWHERE_DOMAIN=portal.example.test\nAPPLY_NOWHERE_PORT=19666\nAPPLY_NOWHERE_NET=tcp\nAPPLY_NOWHERE_TLS_MODE=2\nAPPLY_NOWHERE_CERT_METHOD=letsencrypt-http\nAPPLY_NOWHERE_EMAIL=admin@example.test\nAPPLY_NOWHERE_MORPH_GRADE=core\nAPPLY_NOWHERE_MORPH_CIPHER=aes\nAPPLY_SNELL_ENABLE=1\nAPPLY_SNELL_PORT=19667\nAPPLY_SNELL_MODE=unshaped\nAPPLY_SNELL_DNS_PREF=prefer-ipv4\nAPPLY_MAINT_WATCHDOG=0\nAPPLY_MAINT_DAILY_RESTART=1\nAPPLY_FIREWALL_SYNC=1\n")
	f.success(f.command(adam, "--non-interactive", "apply", tmp+"/profile", "--dry-run"))
	f.checkFile("/usr/local/bin/nowhere", "-e", false)
	f.checkFile(os.Getenv("TEST_CALLS"), "-e", false)
	f.success(f.command(adam, "--non-interactive", "apply", tmp+"/profile"))
	f.checkFile(tmp+"/nowhere.active", "-f", true)
	f.checkFile(tmp+"/snell.active", "-f", true)
	f.checkFile(tmp+"/nowhere.enabled", "-f", true)
	f.checkFile(tmp+"/snell.enabled", "-f", true)
	if os.Getenv("SVC_INIT_OVERRIDE") == "openrc" {
		f.checkFile("/etc/init.d/nowhere", "-x", true)
		f.checkFile("/etc/init.d/snell", "-x", true)
		f.success(f.grep("", "-Fq", "maintain", "/etc/crontabs/root"))
	} else {
		f.checkFile("/etc/systemd/system/adam-maintain.timer", "-f", true)
	}
	equal(f, f.readText("/etc/adam/lang"), "en")
	f.success(f.grep("", "-Fqx", "MAINT_NOWHERE_AUTO=\"1\"", "/etc/adam/maintain.env"))
	f.success(f.grep("", "-Fqx", "MAINT_WATCHDOG=\"0\"", "/etc/adam/maintain.env"))
	f.success(f.grep("", "-Fqx", "MAINT_DAILY_RESTART=\"1\"", "/etc/adam/maintain.env"))
	f.success(f.grep("", "-Fq", "tls=2&crt=/etc/nowhere/certs/active/fullchain.pem", "/etc/nowhere/.service.env"))
	f.success(f.grep("", "-Fq", "morph=1&grade=core&cipher=aes", "/etc/nowhere/.service.env"))
	f.success(f.grep("", "-Fqx", "dns-ip-preference = prefer-ipv4", "/etc/snell/snell-server.conf"))
	f.success(f.grep("", "-Fq", "certbot certonly --non-interactive", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fqx", "ufw --force delete allow 80/tcp", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fqx", "ufw allow 19666/tcp", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fqx", "ufw allow 19667/tcp", os.Getenv("TEST_CALLS")))
	f.reject(f.grep("", "-Fqx", "ufw allow 22/tcp", os.Getenv("TEST_CALLS")), "unexpected result for grep -Fqx 'ufw allow 22/tcp' \"$TEST_CALLS\";")
	key := f.grep("", "^SHARED_KEY_VALUE=", "/etc/nowhere/nowhere.env").text()
	psk := f.grep("", "^psk = ", "/etc/snell/snell-server.conf").text()
	f.success(f.command(adam, "--non-interactive", "apply", tmp+"/profile"))
	equal(f, key, f.grep("", "^SHARED_KEY_VALUE=", "/etc/nowhere/nowhere.env").text())
	equal(f, psk, f.grep("", "^psk = ", "/etc/snell/snell-server.conf").text())
	before := f.hash("/etc/nowhere/nowhere.env")
	f.touch(tmp + "/fail")
	f.success(f.save(tmp+"/failure", false, f.sed("", "s/APPLY_NOWHERE_PORT=19666/APPLY_NOWHERE_PORT=19668/", tmp+"/profile")))
	f.reject(f.command(adam, "--non-interactive", "apply", tmp+"/failure"), "unexpected result for \"$ADAM\" --non-interactive apply \"$tmp/failure\";")
	equal(f, before, f.hash("/etc/nowhere/nowhere.env"))
	f.checkFile(tmp+"/nowhere.active", "-f", true)
	f.success(f.commandWith([]string{"APPLY_LANG=zh"}, "", false, adam, "--non-interactive", "apply", "--env"))
	equal(f, f.readText("/etc/adam/lang"), "zh")
}

func stubApplyLiveSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), fmt.Sprintf("systemctl %s\n", strings.Join(args, " ")))
	unit := ""
	for _, unit = range args {
	}
	switch subject := argument(args, 0); {
	case subject == "is-active":
		f.checkFile(os.Getenv("TEST_STATUS")+"/"+unit+".active", "-f", true)
	case subject == "is-enabled":
		f.checkFile(os.Getenv("TEST_STATUS")+"/"+unit+".enabled", "-f", true)
	case subject == "restart":
		if (unit == "nowhere") && (fileIs(os.Getenv("TEST_STATUS")+"/fail", "-f")) {
			f.removeAll(os.Getenv("TEST_STATUS")+"/fail", os.Getenv("TEST_STATUS")+"/"+unit+".active")
			return 1
		}
		f.touch(os.Getenv("TEST_STATUS") + "/" + unit + ".active")
	case subject == "enable":
		f.touch(os.Getenv("TEST_STATUS") + "/" + unit + ".enabled")
	case subject == "disable":
		f.removeAll(os.Getenv("TEST_STATUS")+"/"+unit+".enabled", os.Getenv("TEST_STATUS")+"/"+unit+".active")
	}
	return 0
}

func stubApplyLiveRcService(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), fmt.Sprintf("rc-service %s\n", strings.Join(args, " ")))
	unit := argument(args, 0)
	switch subject := argument(args, 1); {
	case subject == "status":
		f.checkFile(os.Getenv("TEST_STATUS")+"/"+unit+".active", "-f", true)
	case subject == "restart":
		if (unit == "nowhere") && (fileIs(os.Getenv("TEST_STATUS")+"/fail", "-f")) {
			f.removeAll(os.Getenv("TEST_STATUS")+"/fail", os.Getenv("TEST_STATUS")+"/"+unit+".active")
			return 1
		}
		f.touch(os.Getenv("TEST_STATUS") + "/" + unit + ".active")
	case subject == "start":
		f.touch(os.Getenv("TEST_STATUS") + "/" + unit + ".active")
	case subject == "stop":
		f.removeAll(os.Getenv("TEST_STATUS") + "/" + unit + ".active")
	}
	return 0
}

func stubApplyLiveRcUpdate(f *fixture, program string, args []string) int {
	var file string
	var name string
	f.append(os.Getenv("TEST_CALLS"), fmt.Sprintf("rc-update %s\n", strings.Join(args, " ")))
	switch subject := argument(args, 0); {
	case subject == "add":
		f.touch(os.Getenv("TEST_STATUS") + "/" + argument(args, 1) + ".enabled")
	case subject == "del":
		f.removeAll(os.Getenv("TEST_STATUS") + "/" + argument(args, 1) + ".enabled")
	case subject == "show":
		for _, file = range glob(os.Getenv("TEST_STATUS") + "/*.enabled") {
			if fileIs(file, "-f") {
				name = filepath.Base(file)
				f.success(output(fmt.Sprintf(" %s | default\n", strings.TrimSuffix(name, ".enabled"))))
			}
		}
	}
	return 0
}

func stubApplyLiveSs(f *fixture, program string, args []string) int {
	var port string
	if fileIs(os.Getenv("TEST_STATUS")+"/nowhere.active", "-f") {
		port = f.sed("", "-n", "s/^PORT_VALUE=\"\\(.*\\)\"$/\\1/p", "/etc/nowhere/nowhere.env").text()
		f.success(output(fmt.Sprintf("LISTEN 0 128 127.0.0.1:%s 0.0.0.0:* users:((\"nowhere\",pid=12,fd=4))\n", port)))
	}
	if fileIs(os.Getenv("TEST_STATUS")+"/snell.active", "-f") {
		port = f.sed("", "-n", "s/^listen = 0.0.0.0:\\([0-9]*\\).*$/\\1/p", "/etc/snell/snell-server.conf").text()
		f.success(output(fmt.Sprintf("LISTEN 0 128 127.0.0.1:%s 0.0.0.0:* users:((\"snell-server\",pid=13,fd=4))\n", port)))
	}
	return 0
}

func stubApplyLiveUfw(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), fmt.Sprintf("ufw %s\n", strings.Join(args, " ")))
	switch subject := strings.Join(args, " "); {
	case subject == "status":
		f.success(output(newlineLines("Status: active")))
	case subject == "show added":
		f.success(output(newlineLines("ufw allow 22/tcp")))
	}
	return 0
}

func stubApplyLiveCertbot(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), fmt.Sprintf("certbot %s\n", strings.Join(args, " ")))
	f.checkFile("/run/nowhere-certbot-renewing", "-f", true)
	f.success(f.grep("", "-Fqx", "ufw allow 80/tcp", os.Getenv("TEST_CALLS")))
	f.mkdirAll("/etc/letsencrypt/live/portal.example.test")
	f.success(f.command("cp", os.Getenv("TEST_PEMS")+"/fullchain.pem", os.Getenv("TEST_PEMS")+"/privkey.pem", "/etc/letsencrypt/live/portal.example.test"))
	return 0
}

func init() {
	stubHandlers["apply-live-systemctl"] = stubApplyLiveSystemctl
	stubHandlers["apply-live-rc-service"] = stubApplyLiveRcService
	stubHandlers["apply-live-rc-update"] = stubApplyLiveRcUpdate
	stubHandlers["apply-live-ss"] = stubApplyLiveSs
	stubHandlers["apply-live-ufw"] = stubApplyLiveUfw
	stubHandlers["apply-live-certbot"] = stubApplyLiveCertbot
}
