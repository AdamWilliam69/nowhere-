package contract

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func contractTuning(t *testing.T, args []string) {
	f := newFixture(t)
	var target string
	adam := argument(args, 0)
	fixture := argument(args, 1)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SVC_INIT_OVERRIDE", "none")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.unsetenv("GITHUB_TOKEN")
	f.unsetenv("HTTP_PROXY")
	f.unsetenv("NO_PROXY")
	f.unsetenv("no_proxy")
	f.mkdirAll(tmp+"/bin", tmp+"/kernel", "/usr/local/bin")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.setenv("TEST_CALLS", tmp+"/calls")
	f.setenv("TEST_KERNEL", tmp+"/kernel")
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
	f.stub(tmp+"/bin/sysctl", "tuning-sysctl")
	f.stub(tmp+"/bin/ip", "tuning-ip")
	f.stub(tmp+"/bin/systemctl", "tuning-systemctl")
	f.stub(tmp+"/bin/resolvectl", "tuning-resolvectl")
	f.stub(tmp+"/bin/bash", "tcpfit-syntax")
	f.executable(glob(tmp + "/bin/*")...)
	for _, target = range []string{"all", "default", "lo"} {
		f.write(os.Getenv("TEST_KERNEL")+"/net.ipv6.conf."+target+".disable_ipv6", "1\n")
	}
	f.copy("/etc/resolv.conf", tmp+"/resolv")
	f.success(f.command(adam, "tune", "dns", "set", "1.1.1.1", "8.8.8.8", "9.9.9.9", "4.2.2.2"))
	f.success(f.grep("", "-Fxq", "nameserver 1.1.1.1", "/etc/resolv.conf"))
	equal(f, f.grep("", "-c", "^nameserver ", "/etc/resolv.conf").text(), "3")
	f.success(f.command(adam, "tune", "dns", "restore"))
	equal(f, f.hash("/etc/resolv.conf"), f.hash(tmp+"/resolv"))
	f.write("/etc/resolv.conf", "nameserver 127.0.0.53\n")
	f.success(f.commandWith([]string{"SVC_INIT_OVERRIDE=systemd"}, "", false, adam, "tune", "dns", "set", "--dot", "8.8.8.8", "2001:4860:4860::8888"))
	f.success(f.grep("", "-Fxq", "DNSOverTLS=opportunistic", "/etc/systemd/resolved.conf.d/90-adam-dns.conf"))
	f.success(f.grep("", "-Fxq", "resolvectl dns eth0 8.8.8.8", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-Fxq", "resolvectl dns eth1 8.8.8.8", os.Getenv("TEST_CALLS")))
	f.success(f.commandWith([]string{"SVC_INIT_OVERRIDE=systemd"}, "", false, adam, "tune", "dns", "restore"))
	f.checkFile("/etc/systemd/resolved.conf.d/90-adam-dns.conf", "-e", false)
	f.write("/etc/resolv.conf", f.read(tmp+"/resolv"))
	f.write("/etc/gai.conf", "label ::1/128 0\nprecedence ::/0 40")
	f.success(f.command(adam, "tune", "prefer", "ipv4"))
	f.success(f.grep("", "-Fxq", "label ::1/128 0", "/etc/gai.conf"))
	f.success(f.grep("", "-Fxq", "precedence ::ffff:0:0/96 100", "/etc/gai.conf"))
	f.success(f.command(adam, "tune", "prefer", "ipv6"))
	f.success(f.grep("", "-Fxq", "precedence ::/0 100", "/etc/gai.conf"))
	f.success(f.command(adam, "tune", "prefer", "restore"))
	equal(f, f.readText("/etc/gai.conf"), output("label ::1/128 0\nprecedence ::/0 40").text())
	f.reject(f.command(adam, "--yes", "tune", "ipv6", "off"), "unexpected result for \"$ADAM\" --yes tune ipv6 off;")
	const ipv6Config = "/etc/sysctl.d/99-adam-disable-ipv6.conf"
	for _, iface := range []string{"all", "default", "lo"} {
		f.write(os.Getenv("TEST_KERNEL")+"/net.ipv6.conf."+iface+".disable_ipv6", "0\n")
	}
	temporary := f.terminal("y\n", adam, "tune", "ipv6", "off-temp")
	f.success(temporary)
	f.success(f.grep(temporary.stdout, "-Fq", "keep existing boot settings"))
	f.checkFile(ipv6Config, "-e", false)
	f.write(tmp+"/ipv6.conf", "# existing persistent setting\n")
	f.mkdirAll("/etc/sysctl.d")
	f.symlink(tmp+"/ipv6.conf", ipv6Config)
	for _, iface := range []string{"all", "default", "lo"} {
		f.write(os.Getenv("TEST_KERNEL")+"/net.ipv6.conf."+iface+".disable_ipv6", "0\n")
	}
	f.setenv("FAIL_SYSCTL", "disable")
	f.reject(f.terminal("y\n", adam, "tune", "ipv6", "off-temp"), "temporary disable succeeded despite the failed sysctl")
	f.unsetenv("FAIL_SYSCTL")
	equal(f, f.readLink(ipv6Config), tmp+"/ipv6.conf")
	for _, iface := range []string{"all", "default", "lo"} {
		path := os.Getenv("TEST_KERNEL") + "/net.ipv6.conf." + iface + ".disable_ipv6"
		equal(f, f.readText(path), "0")
		f.write(path, "1\n")
	}
	f.remove(ipv6Config)
	f.reject(f.commandWith([]string{"FAIL_SYSCTL=1"}, "", false, adam, "tune", "ipv6", "on"), "unexpected result for FAIL_SYSCTL=1 \"$ADAM\" tune ipv6 on;")
	equal(f, f.readText(os.Getenv("TEST_KERNEL")+"/net.ipv6.conf.all.disable_ipv6"), "1")

	f.mkdirAll("/etc/snell", "/etc/adam-realm/rules", "/etc/adam-xray/conf.d", "/etc/adam-xray/forward", "/opt/adam-xray")
	f.stub(tmp+"/entry", "noop")
	f.copy(tmp+"/entry", "/usr/local/bin/snell-server")
	f.copy(tmp+"/entry", "/usr/local/bin/realm")
	f.copy(tmp+"/entry", "/opt/adam-xray/xray")
	f.executable("/usr/local/bin/snell-server", "/usr/local/bin/realm", "/opt/adam-xray/xray")
	f.append("/etc/group", "snell:x:28759:\nadam-realm:x:28760:\nadam-xray:x:28761:\n")
	f.append("/etc/passwd", "snell:x:28759:28759:Snell:/nonexistent:/bin/false\nadam-realm:x:28760:28760:Realm:/nonexistent:/bin/false\nadam-xray:x:28761:28761:Xray:/nonexistent:/bin/false\n")
	f.write("/etc/snell/snell-server.conf", "[snell-server]\nlisten = 0.0.0.0:19900\npsk = safe_fixture_key\n")
	f.write("/etc/adam-realm/rules/r01.env", "RULE_ENABLED=\"1\"\nRULE_LIP=\"0.0.0.0\"\nRULE_LPORT=\"19901\"\nRULE_PROTO=\"tcp\"\nRULE_RHOST=\"upstream.example.test\"\nRULE_RPORT=\"8080\"\n")
	f.write("/etc/adam-xray/forward/f01.env", "FWD_ID=\"f01\"\nFWD_ENABLED=\"1\"\nFWD_LIP=\"0.0.0.0\"\nFWD_LPORT=\"19902\"\nFWD_RHOST=\"upstream.example.test\"\nFWD_RPORT=\"8080\"\n")
	f.write("/etc/adam-xray/conf.d/10-in-a.json", "{\"inbounds\":[{\"listen\":\"0.0.0.0\"}]}\n")
	f.success(f.command(adam, "tune", "ipv6", "on"))
	f.success(f.grep("", "-Fxq", "listen = 0.0.0.0:19900,[::]:19900", "/etc/snell/snell-server.conf"))
	f.success(f.grep("", "-Fxq", "RULE_LIP=\"::\"", "/etc/adam-realm/rules/r01.env"))
	f.success(f.grep("", "-Fxq", "FWD_LIP=\"::\"", "/etc/adam-xray/forward/f01.env"))
	f.success(f.grep("", "-Fq", "\"listen\": \"::\"", "/etc/adam-xray/conf.d/10-in-a.json"))
	f.success(f.command(adam, "--yes", "tune", "tcpfit-update"))
	f.success(f.grep(f.command(adam, "tune", "tcp", "status").stdout, "-Fxq", "status"))
	f.reject(f.command(adam, "--yes", "tune", "xanmod"), "unexpected result for \"$ADAM\" --yes tune xanmod;")
}

func stubTuningSysctl(f *fixture, program string, args []string) int {
	var key string
	var value string
	switch subject := argument(args, 0); {
	case subject == "-n":
		switch subject := argument(args, 1); {
		case subject == "net.ipv6.bindv6only":
			f.success(output(strings.Join([]string{"0"}, " ") + "\n"))
		case wildcard("net.ipv6.conf.*.disable_ipv6", subject):
			f.success(output(f.read(os.Getenv("TEST_KERNEL") + "/" + argument(args, 1))))
		default:
			f.success(output(strings.Join([]string{"fixture"}, " ") + "\n"))
		}
	case subject == "-w":
		key = beforeEquals(argument(args, 1))
		value = afterEquals(argument(args, 1))
		if key == "net.ipv6.conf.default.disable_ipv6" &&
			(os.Getenv("FAIL_SYSCTL") == "1" && value == "0" || os.Getenv("FAIL_SYSCTL") == "disable" && value == "1") {
			return 1
		}
		f.write(os.Getenv("TEST_KERNEL")+"/"+key, newlineLines(value))
	}
	return 0
}

func stubTuningIp(f *fixture, program string, args []string) int {
	if argument(args, 0) == "-4" {
		f.success(output("default via 192.0.2.1 dev eth0\n"))
	} else {
		f.success(output("default via 2001:db8::1 dev eth1\n"))
	}
	return 0
}

func stubTuningSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), newlineLines(strings.Join(args, " ")))
	return 0
}

func stubTuningResolvectl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), fmt.Sprintf("resolvectl %s\n", strings.Join(args, " ")))
	return 0
}

func init() {
	stubHandlers["tuning-sysctl"] = stubTuningSysctl
	stubHandlers["tuning-ip"] = stubTuningIp
	stubHandlers["tuning-systemctl"] = stubTuningSystemctl
	stubHandlers["tuning-resolvectl"] = stubTuningResolvectl
}
