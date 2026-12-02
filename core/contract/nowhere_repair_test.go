package contract

import (
	"os"
	"strings"
	"testing"
)

func contractNowhereRepair(t *testing.T, args []string) {
	f := newFixture(t)
	adam := argument(args, 0)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("SVC_INIT_OVERRIDE", "systemd")
	f.setenv("TEST_CALLS", tmp+"/calls")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.mkdirAll(tmp+"/bin", "/usr/local/bin", "/etc/nowhere", "/etc/systemd/system")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.append("/etc/group", "nowhere:x:28772:\n")
	f.append("/etc/passwd", "nowhere:x:28772:28772:Nowhere:/nonexistent:/bin/false\n")
	f.stub("/usr/local/bin/nowhere", "noop")
	f.stub(tmp+"/bin/systemctl", "nowhere-repair-systemctl")
	f.stub(tmp+"/bin/journalctl", "nowhere-repair-journalctl")
	f.stub(tmp+"/bin/ss", "nowhere-repair-ss")
	f.executable(append([]string{"/usr/local/bin/nowhere"}, glob(tmp+"/bin/"+"*")...)...)
	f.write("/etc/nowhere/role", "portal\n")
	f.write("/etc/nowhere/nowhere.env", "PORT_VALUE=\"17443\"\nPORT_MODE_VALUE=\"split\"\nTCP_PORT_VALUE=\"17443\"\nUDP_PORT_VALUE=\"17444\"\nTCP_FAMILY_VALUE=\"4\"\nUDP_FAMILY_VALUE=\"6\"\nNET_VALUE=\"tcp\"\nTLS_MODE_VALUE=\"1\"\nSHARED_KEY_VALUE=\"00112233445566778899aabbccddeeff\"\nMORPH_VALUE=\"1\"\nMORPH_GRADE_VALUE=\"core\"\nMORPH_CIPHER_VALUE=\"aes\"\nHANDSHAKE_TIMEOUT_VALUE=\"3s\"\nOUT_TYPE_VALUE=\"egress\"\n")
	f.success(f.command(adam, "nowhere-repair"))
	f.success(f.grep("", "-Fq", "@*/tcp4:17443/udp6:17444?tls=1&morph=1&grade=core&cipher=aes&out=egress", "/etc/nowhere/nowhere.env"))
	f.success(f.grep("", "-Fxq", "NOW_HANDSHAKE_TIMEOUT=\"3s\"", "/etc/nowhere/.service.env"))
	f.success(f.grep("", "-Fxq", "ExecStart=/usr/local/bin/nowhere ${NOWHERE_PORTAL}", "/etc/systemd/system/nowhere.service"))
	f.success(f.grep("", "-Fxq", "User=nowhere", "/etc/systemd/system/nowhere.service"))
	equal(f, f.mode("/etc/nowhere/.service.env"), "600")
	f.success(f.grep("", "-q", "^fingerprint=", "/etc/nowhere/tls-pin.txt"))
	f.success(f.grep("", "-Fxq", "restart -- nowhere", os.Getenv("TEST_CALLS")))
	f.success(f.grep("", "-q", "17443,17444", "/etc/sysctl.d/99-adam-reserved-ports.conf"))

	f.write("/etc/nowhere/role", "egress\n")
	f.write("/etc/nowhere/egress.env", newlineLines("NOWHERE_EGRESS=\"egress://00112233445566778899aabbccddeeff@edge.example.test/tcp:443\"", "EGRESS_PRELUDE=\"low7\""))
	f.success(f.command(adam, "nowhere-repair"))
	f.success(f.grep("", "-Fxq", "ExecStart=/usr/local/bin/nowhere ${NOWHERE_EGRESS}", "/etc/systemd/system/nowhere.service"))
	f.success(f.grep("", "-Fxq", "NOW_MORPH_TCP_PRELUDE=\"low7\"", "/etc/nowhere/.service.env"))
	f.checkFile("/etc/sysctl.d/99-adam-reserved-ports.conf", "-e", false)
}

func stubNowhereRepairSystemctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("TEST_CALLS"), newlineLines(strings.Join(args, " ")))
	switch subject := strings.Join(args, " "); {
	case subject == "show -p MainPID --value nowhere":
		f.success(output("4077\n"))
	}
	return 0
}

func stubNowhereRepairJournalctl(f *fixture, program string, args []string) int {
	switch subject := " " + strings.Join(args, " ") + " "; {
	case wildcard("*"+" _PID=4077 "+"*", subject):
		f.success(output("fingerprint 22223333444455556666777788889999aaaaBBBBccccDDDDeeeeFFFF00001111\n"))
	}
	return 0
}

func stubNowhereRepairSs(f *fixture, program string, args []string) int {
	f.success(output(newlineLines("LISTEN 0 50 0.0.0.0:17443 0.0.0.0:*", "UNCONN 0 0 [::]:17444 [::]:*")))
	return 0
}

func init() {
	stubHandlers["nowhere-repair-systemctl"] = stubNowhereRepairSystemctl
	stubHandlers["nowhere-repair-journalctl"] = stubNowhereRepairJournalctl
	stubHandlers["nowhere-repair-ss"] = stubNowhereRepairSs
}
