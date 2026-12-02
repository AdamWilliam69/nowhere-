package contract

import (
	"os"
	"strings"
	"testing"
)

func contractPorts(t *testing.T, args []string) {
	f := newFixture(t)
	var expected string
	var unit string
	// Black-box contract for the Go port registry. The live mode runs only in a disposable CI container.

	adam := argument(args, 0)
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("PORT_REG_FW_BACKEND", "firewalld")
	f.unsetenv("ADAM_NOWHERE_DIR")
	f.unsetenv("ADAM_SNELL_DIR")
	f.unsetenv("SSH_CONNECTION")
	tmp := t.TempDir()
	root := tmp + "/root"
	if argument(args, 1) == "--container-live" {
		root = ""
	} else {
		f.setenv("ADAM_ROOT_PREFIX", root)
	}
	f.mkdirAll(root+"/etc/systemd/system", root+"/etc/nowhere", root+"/etc/snell/ports", root+"/etc/adam-xray/nodes", root+"/etc/adam-xray/forward", root+"/etc/adam-realm/rules", root+"/etc/adam-caddy/sites", root+"/etc/ssh/sshd_config.d", root+"/etc/letsencrypt/renewal")
	for _, unit = range []string{"nowhere", "snell", "adam-xray", "adam-realm", "adam-caddy"} {
		f.touch(root + "/etc/systemd/system/" + unit + ".service")
	}
	f.write(root+"/etc/ssh/sshd_config.d/adam-test.conf", "Port 2022\n")
	f.write(root+"/etc/nowhere/nowhere.env", "PORT_VALUE=\"7000\"\nPORT_MODE_VALUE=\"split\"\nTCP_PORT_VALUE=\"7443\"\nUDP_PORT_VALUE=\"7444\"\nNET_VALUE=\"mix\"\n")
	f.write(root+"/etc/snell/snell-server.conf", "[snell]\nlisten = [::]:28000\n")
	f.write(root+"/etc/snell/ports/28001.conf", "[snell]\nlisten = 0.0.0.0:28001\n")
	f.write(root+"/etc/adam-xray/nodes/n01.env", "N_PORT=\"8443\"\nN_TYPE=\"ss2022\"\nN_CERT_SRC=\"/etc/letsencrypt/live/site.example.com/fullchain.pem\"\n")
	f.write(root+"/etc/letsencrypt/renewal/site.example.com.conf", "authenticator = standalone\n")
	f.write(root+"/etc/adam-xray/forward/f01.env", "FWD_ENABLED=\"1\"\nFWD_LPORT=\"12000\"\nFWD_PROTO=\"udp\"\n")
	f.write(root+"/etc/adam-realm/rules/r01.env", "RULE_ENABLED=\"1\"\nRULE_LPORT=\"9000\"\nRULE_PROTO=\"both\"\n")
	f.write(root+"/etc/adam-realm/rules/r02.env", "RULE_ENABLED=\"0\"\nRULE_LPORT=\"9001\"\n")
	f.write(root+"/etc/adam-caddy/sites/s01.env", "SITE_ENABLED=\"1\"\nSITE_MODE=\"https\"\n")
	f.write(root+"/etc/adam-caddy/sites/s02.env", "SITE_ENABLED=\"1\"\nSITE_MODE=\"http\"\nSITE_PORT=\"8080\"\n")

	f.write(tmp+"/list", portColumns(f.command(adam, "ports", "list").stdout))
	for _, expected = range []string{"ssh 2022/tcp", "nowhere 7443/tcp", "nowhere 7444/udp", "snell 28000/tcp", "snell 28001/tcp", "xray 8443/tcp", "xray 8443/udp", "xray 12000/udp", "xray 80/tcp", "realm 9000/tcp", "realm 9000/udp", "caddy 80/tcp", "caddy 443/tcp", "caddy 443/udp", "caddy 8080/tcp"} {
		f.success(f.grep("", "-Fxq", expected, tmp+"/list"))
	}
	f.reject(f.grep("", "-Eq", "9001|nowhere 7000", tmp+"/list"), "unexpected disabled or superseded port")
	f.reject(f.save(tmp+"/check", false, f.commandWith(nil, "", true, adam, "ports", "check", "9000/udp")), "expected managed port conflict")
	f.success(f.grep("", "-q", "owned by realm", tmp+"/check"))
	f.reject(f.save(tmp+"/check", false, f.commandWith(nil, "", true, adam, "ports", "check", "123abc")), "accepted malformed port")
	f.success(f.command(adam, "ports", "check", "65534/tcp"))
	f.success(f.save(tmp+"/plan", false, f.command(adam, "ports", "sync", "--dry-run")))
	f.success(f.grep("", "-Eq", "^firewall-cmd --permanent --add-port=[0-9]+/tcp$", tmp+"/plan"))
	equal(f, output(selectLines(f.read(tmp+"/plan"), "1", true)).text(), "firewall-cmd --reload")
	equal(f, number(f.grep("", "-c", "-e", "--add-port=80/tcp$", tmp+"/plan").text()), 1)
	f.require(!(!(f.grep(output(selectLines(f.grep("", "-n", "-e", "--add-port=2022/tcp$", "-e", "--add-port=80/tcp$", tmp+"/plan").stdout, "1", false)).stdout, "-q", "2022/tcp$").ok())), "SSH port is ordered after a managed listener")

	f.write(root+"/etc/nowhere/role", "egress\n")
	f.remove(root + "/etc/systemd/system/adam-realm.service")
	f.require(!(f.grep(f.command(adam, "ports", "list").stdout, "-Eq", "^(nowhere|realm) ").ok()), "egress or uninstalled service reserved an inbound port")

	if root != "" {
		f.mkdirAll(root + "/proc/net")
		f.write(root+"/proc/net/tcp6", "  sl  local_address remote_address st\n   0: 00000000000000000000000000000000:4268 00000000000000000000000000000000:0000 0A\n")
		f.reject(f.save(tmp+"/check", false, f.commandWith(nil, "", true, adam, "ports", "check", "17000/tcp")), "missed socket with unavailable process details")
		f.success(f.grep("", "-q", "already listening", tmp+"/check"))
		return
	}

	// Fake firewall tools log calls in the container. No firewall tool is installed or invoked.
	f.mkdirAll(tmp + "/bin")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.setenv("TEST_LOG", tmp+"/firewall.log")
	f.stub(tmp+"/bin/firewall-cmd", "ports-firewall-cmd")
	f.stub(tmp+"/bin/ufw", "ports-ufw")
	f.executable(tmp+"/bin/firewall-cmd", tmp+"/bin/ufw")
	f.success(f.command(adam, "ports", "sync"))
	f.success(f.grep("", "-q", "^--permanent --add-port=2022/tcp$", os.Getenv("TEST_LOG")))
	equal(f, output(selectLines(f.read(os.Getenv("TEST_LOG")), "1", true)).text(), "--reload")
	f.success(f.grep("", "-q", "^net.ipv4.ip_local_reserved_ports = 80,443,8080,8443,12000,28000,28001$", "/etc/sysctl.d/99-adam-reserved-ports.conf"))
	f.write(os.Getenv("TEST_LOG"), "")
	f.setenv("FAIL_SSH", "1")
	f.reject(f.save(tmp+"/check", false, f.commandWith(nil, "", true, adam, "ports", "sync")), "synchronized firewall after SSH failure")
	f.reject(f.grep("", "-Eq", "8080|reload", os.Getenv("TEST_LOG")), "firewall changed managed ports after SSH failure")
	f.write(os.Getenv("TEST_LOG"), "")
	f.setenv("PORT_REG_FW_BACKEND", "ufw")
	f.success(f.command(adam, "ports", "sync"))
	for _, expected = range []string{"show added", "allow 8080/tcp", "allow 28000/tcp", "allow 28001/tcp", "allow 443/udp", "allow 8443/tcp"} {
		f.success(f.grep("", "-Fxq", expected, os.Getenv("TEST_LOG")))
	}
	f.reject(f.grep("", "-Eq", "^allow (2022/tcp|80/tcp|443/tcp|12000/udp)$", os.Getenv("TEST_LOG")), "existing global UFW rule was duplicated")
	f.stub(tmp+"/bin/ss", "ports-ss")
	f.executable(tmp + "/bin/ss")
	f.reject(f.save(tmp+"/check", false, f.commandWith(nil, "", true, adam, "ports", "check", "19689/udp")), "missed a live UDP listener with its process details hidden")
	f.success(f.grep("", "-q", "19689/udp is already listening", tmp+"/check"))
	f.success(f.save(tmp+"/doctor", false, f.command(adam, "doctor")))
	f.success(f.grep("", "-Eq", "xray +8443/tcp$", tmp+"/doctor"))
	f.success(f.grep("", "-Eq", "xray +12000/udp$", tmp+"/doctor"))
	f.reject(f.grep("", "-Eq", "19689/udp|xray +80/tcp", tmp+"/doctor"), "unexpected result for grep -Eq '19689/udp|xray +80/tcp' \"$tmp/doctor\";")
}

func stubPortsFirewallCmd(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_LOG"), newlineLines(strings.Join(args, " ")))
	if defaultValue(os.Getenv("FAIL_SSH"), "0") == "1" {
		switch subject := strings.Join(args, " "); {
		case wildcard("*--add-port=2022/tcp*", subject):
			return 3
		}
	}
	return 0
}

func stubPortsUfw(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_LOG"), newlineLines(strings.Join(args, " ")))
	if strings.Join(args, " ") == "show added" {
		f.success(output("Added user rules (see 'ufw status' for running firewall):\nufw limit log 2022/tcp comment 'operator's primary SSH port'\nufw allow 'Nginx Full'\nufw allow in on lo to any port 8080 proto tcp\nufw allow from 192.0.2.10 to any port 28000 proto tcp\nufw allow from any port 4567 to any port 28001 proto tcp\nufw allow out 8443\nufw allow in log from any to any port 12000,14000:14999 proto udp comment 'UDP service'\n"))
	}
	return 0
}

func stubPortsSs(f *fixture, program string, args []string) int {
	// The kernel can report a listening socket without exposing the process.
	switch subject := strings.Join(args, " "); {
	case subject == "-H -uln":
		f.success(output(newlineLines("UNCONN 0 0 0.0.0.0:19689 0.0.0.0:*", "UNCONN 0 0 0.0.0.0:12000 0.0.0.0:*")))
	case subject == "-H -tln":
		f.success(output(newlineLines("LISTEN 0 64 0.0.0.0:8443 0.0.0.0:*")))
	}
	return 0
}

func init() {
	stubHandlers["ports-firewall-cmd"] = stubPortsFirewallCmd
	stubHandlers["ports-ufw"] = stubPortsUfw
	stubHandlers["ports-ss"] = stubPortsSs
}
