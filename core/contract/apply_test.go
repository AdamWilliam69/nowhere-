package contract

import (
	"os"
	"strings"
	"testing"
)

func contractApply(t *testing.T, args []string) {
	f := newFixture(t)
	// Exercise live read-only apply using replaceable listener metadata.
	adam := argument(args, 0)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("TEST_LISTENERS", tmp+"/listeners")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.unsetenv("SSH_CONNECTION")
	f.mkdirAll(tmp+"/bin", "/etc/nowhere", "/etc/systemd/system")
	f.touch("/etc/systemd/system/nowhere.service")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.stub(tmp+"/bin/ss", "apply-ss")
	f.stub(tmp+"/bin/pgrep", "apply-pgrep")
	f.executable(glob(tmp + "/bin/*")...)
	f.write("/etc/nowhere/role", "portal\n")
	f.write("/etc/nowhere/nowhere.env", "PORT_VALUE=\"7443\"\nNET_VALUE=\"tcp\"\n")
	f.write(tmp+"/profile", "APPLY_LANG=en\nAPPLY_NOWHERE_ENABLE=1\nAPPLY_NOWHERE_PUBLIC_HOST=portal.example.test\nAPPLY_NOWHERE_PORT=7443\nAPPLY_NOWHERE_NET=tcp\nAPPLY_NOWHERE_MORPH=1\nAPPLY_NOWHERE_MORPH_GRADE=core\nAPPLY_NOWHERE_MORPH_CIPHER=aes\n")
	before := f.hash("/etc/nowhere/nowhere.env")
	f.write(os.Getenv("TEST_LISTENERS"), "LISTEN 0 128 0.0.0.0:7443 0.0.0.0:*\n")
	f.success(f.save(tmp+"/out", false, f.command(adam, "apply", tmp+"/profile", "--dry-run")))
	f.success(f.grep("", "-q", "grade=core cipher=aes", tmp+"/out"))
	f.success(f.grep("", "-q", "no changes made", tmp+"/out"))
	equal(f, before, f.hash("/etc/nowhere/nowhere.env"))
	f.checkFile("/etc/adam/lang", "-e", false)

	f.write(os.Getenv("TEST_LISTENERS"), "LISTEN 0 128 0.0.0.0:7443 0.0.0.0:* users:((\"nowhere\",pid=12,fd=3),(\"elsewhere\",pid=18,fd=4))\n")
	f.reject(f.save(tmp+"/out", false, f.commandWith(nil, "", true, adam, "apply", tmp+"/profile", "--dry-run")), "apply accepted a listener also owned by another process")
	f.success(f.grep("", "-q", "7443/tcp already listening", tmp+"/out"))

	f.write(os.Getenv("TEST_LISTENERS"), "")
	f.append(tmp+"/profile", "APPLY_NOWHERE_TLS_MODE=2\nAPPLY_NOWHERE_CERT_METHOD=letsencrypt-dns\nAPPLY_NOWHERE_DOMAIN=portal.example.test\nAPPLY_NOWHERE_EMAIL=ops@portal.example.test\n")
	f.reject(f.save(tmp+"/out", false, f.commandWith(nil, "", true, adam, "apply", tmp+"/profile", "--dry-run")), "apply accepted a DNS profile without a provider")
	f.success(f.grep("", "-q", "APPLY_NOWHERE_DNS_API is required", tmp+"/out"))
	f.append(tmp+"/profile", "APPLY_NOWHERE_DNS_API=dns_cf\n")
	f.success(f.save(tmp+"/out", false, f.command(adam, "apply", tmp+"/profile", "--dry-run")))
	f.success(f.grep("", "-q", "tls=2", tmp+"/out"))
	equal(f, before, f.hash("/etc/nowhere/nowhere.env"))
	f.success(output(strings.Join([]string{"PASS live apply dry-run contract"}, " ") + "\n"))
}

func stubApplySs(f *fixture, program string, args []string) int {
	f.success(output(f.read(os.Getenv("TEST_LISTENERS"))))
	return 0
}

func stubApplyPgrep(f *fixture, program string, args []string) int {
	equal(f, strings.Join(args, " "), "-x nowhere")
	return 0
}

func init() {
	stubHandlers["apply-ss"] = stubApplySs
	stubHandlers["apply-pgrep"] = stubApplyPgrep
}
