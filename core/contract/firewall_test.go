package contract

import (
	"os"
	"strings"
	"testing"
)

func contractFirewall(t *testing.T, args []string) {
	f := newFixture(t)
	adam := argument(args, 0)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SSH_CONNECTION", "192.0.2.4 40500 192.0.2.1 2255")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.setenv("FW_CALLS", tmp+"/calls")
	f.setenv("FW_RULES", tmp+"/rules")
	f.setenv("FW_ACTIVE", tmp+"/active")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.unsetenv("ADAM_ASSUME_YES")
	f.unsetenv("ADAM_NON_INTERACTIVE")
	f.mkdir(tmp + "/bin")
	f.stub(tmp+"/bin/ufw", "firewall-ufw")
	f.stub(tmp+"/bin/ss", "firewall-ss")
	f.executable(glob(tmp + "/bin/*")...)
	f.success(f.grep(f.command(adam, "firewall", "status").stdout, "-Fx", "Status: inactive"))
	f.reject(f.command(adam, "--yes", "fw", "allow", "443", "8000-9000/udp,invalid"), "unexpected result for \"$ADAM\" --yes fw allow 443 '8000-9000/udp,invalid';")
	f.reject(f.grep("", "-q", "^allow ", os.Getenv("FW_CALLS")), "unexpected result for grep -q '^allow ' \"$FW_CALLS\";")
	f.success(f.command(adam, "fw", "allow", "443", "8000-8001", "9000:9001/udp"))
	f.success(f.grep("", "-Fx", "allow 443", os.Getenv("FW_CALLS")))
	f.success(f.grep("", "-Fx", "allow 8000:8001/tcp", os.Getenv("FW_CALLS")))
	f.success(f.grep("", "-Fx", "allow 8000:8001/udp", os.Getenv("FW_CALLS")))
	f.success(f.grep("", "-Fx", "allow 9000:9001/udp", os.Getenv("FW_CALLS")))
	f.write(os.Getenv("FW_CALLS"), "")
	f.reject(f.commandWith([]string{"REJECT_SSH=1"}, "", false, adam, "--yes", "fw", "on"), "unexpected result for REJECT_SSH=1 \"$ADAM\" --yes fw on;")
	f.checkFile(os.Getenv("FW_ACTIVE"), "-e", false)
	f.success(f.grep("", "-Fx", "allow 2255/tcp", os.Getenv("FW_CALLS")))
	f.success(f.save(tmp+"/enable", false, f.command(adam, "--non-interactive", "fw", "on")))
	f.success(f.grep("", "-Fq", "8443/tcp", tmp+"/enable"))
	f.reject(f.grep("", "-Fq", "9999/tcp", tmp+"/enable"), "unexpected result for grep -Fq '9999/tcp' \"$tmp/enable\";")
	f.checkFile(os.Getenv("FW_ACTIVE"), "-e", false)
	f.success(f.grep(f.command(adam, "fw", "list").stdout, "-Fq", "proto tcp comment \"SSH login\""))
	f.success(f.command(adam, "--yes", "fw", "on"))
	f.checkFile(os.Getenv("FW_ACTIVE"), "-e", true)
	f.write(os.Getenv("FW_CALLS"), "")
	f.success(f.command(adam, "--yes", "fw", "deny", "2254-2256,2255/udp"))
	f.success(f.grep("", "-Fx", "delete allow 2254:2256/udp", os.Getenv("FW_CALLS")))
	f.success(f.grep("", "-Fx", "delete allow 2255/udp", os.Getenv("FW_CALLS")))
	f.reject(f.grep("", "-Fxq", "delete allow 2254:2256/tcp", os.Getenv("FW_CALLS")), "unexpected result for grep -Fxq 'delete allow 2254:2256/tcp' \"$FW_CALLS\";")
	f.write(os.Getenv("FW_CALLS"), "")
	f.success(f.command(adam, "--non-interactive", "fw", "delete-number", "1,2,3,3"))
	equal(f, f.sed("", "-n", "s/^--force delete //p", os.Getenv("FW_CALLS")).text(), output("3\n1").text())
	f.success(f.command(adam, "--yes", "fw", "off"))
	f.checkFile(os.Getenv("FW_ACTIVE"), "-e", false)
}

func stubFirewallUfw(f *fixture, program string, args []string) int {
	f.append(os.Getenv("FW_CALLS"), newlineLines(strings.Join(args, " ")))
	switch subject := strings.Join(args, " "); {
	case subject == "status", subject == "status verbose":
		if fileIs(os.Getenv("FW_ACTIVE"), "-e") {
			f.success(output(strings.Join([]string{"Status: active"}, " ") + "\n"))
		} else {
			f.success(output(strings.Join([]string{"Status: inactive"}, " ") + "\n"))
		}
	case subject == "show added":
		if fileIs(os.Getenv("FW_RULES"), "-e") {
			f.success(output(f.read(os.Getenv("FW_RULES"))))
		}
	case subject == "status numbered":
		f.success(output(newlineLines("[ 1] 443/tcp      ALLOW IN    Anywhere", "[ 2] 2254:2256/tcp LIMIT IN    Anywhere", "[ 3] 9090/udp     ALLOW IN    Anywhere")))
	case subject == "allow 2255/tcp":
		if defaultValue(os.Getenv("REJECT_SSH"), "0") != "1" {
		} else {
			return 1
		}
		f.append(os.Getenv("FW_RULES"), newlineLines("ufw limit in log from any to any port 2255 proto tcp comment \"SSH login\""))
	case subject == "--force enable":
		f.touch(os.Getenv("FW_ACTIVE"))
	case subject == "disable":
		f.removeAll(os.Getenv("FW_ACTIVE"))
	}
	return 0
}

func stubFirewallSs(f *fixture, program string, args []string) int {
	switch subject := strings.Join(args, " "); {
	case subject == "-H -tulnp":
		f.success(output(newlineLines("tcp LISTEN 0 50 0.0.0.0:8443 0.0.0.0:*", "tcp LISTEN 0 50 127.0.0.1:9999 0.0.0.0:*")))
	}
	return 0
}

func init() {
	stubHandlers["firewall-ufw"] = stubFirewallUfw
	stubHandlers["firewall-ss"] = stubFirewallSs
}
