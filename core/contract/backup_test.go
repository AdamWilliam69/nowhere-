package contract

import (
	"os"
	"strconv"
	"testing"
)

func contractBackup(t *testing.T, args []string) {
	f := newFixture(t)
	var old string
	// Backup and isolated restore contract for the compiled CLI.

	adam := argument(args, 0)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("ADAM_ROOT_PREFIX", tmp+"/source")
	f.setenv("ADAM_BACKUP_DIR", tmp+"/backups")
	f.unsetenv("ADAM_BACKUP_PASSPHRASE")
	f.mkdirAll(os.Getenv("ADAM_ROOT_PREFIX")+"/etc/adam", os.Getenv("ADAM_ROOT_PREFIX")+"/etc/nowhere/certs/.pair.abc123", os.Getenv("ADAM_ROOT_PREFIX")+"/etc/adam-xray/forward", os.Getenv("ADAM_ROOT_PREFIX")+"/etc/letsencrypt/archive/site.example.com", os.Getenv("ADAM_ROOT_PREFIX")+"/etc/letsencrypt/live/site.example.com")
	f.write(os.Getenv("ADAM_ROOT_PREFIX")+"/etc/adam/lang", "en\n")
	f.write(os.Getenv("ADAM_ROOT_PREFIX")+"/etc/nowhere/role", "portal\n")
	f.write(os.Getenv("ADAM_ROOT_PREFIX")+"/etc/nowhere/nowhere.env", "PORT_VALUE=\"443\"\n")
	f.write(os.Getenv("ADAM_ROOT_PREFIX")+"/etc/adam-xray/forward/f01.env", "FWD_ENABLED=\"1\"\nFWD_LPORT=\"12000\"\n")
	f.write(os.Getenv("ADAM_ROOT_PREFIX")+"/etc/letsencrypt/archive/site.example.com/fullchain1.pem", "certificate\n")
	f.write(os.Getenv("ADAM_ROOT_PREFIX")+"/etc/nowhere/certs/.pair.abc123/fullchain.pem", "runtime certificate\n")
	f.stub(os.Getenv("ADAM_ROOT_PREFIX")+"/etc/nowhere/cert-sync.sh", "backup-cert-sync.sh")
	f.symlink("../../archive/site.example.com/fullchain1.pem", os.Getenv("ADAM_ROOT_PREFIX")+"/etc/letsencrypt/live/site.example.com/fullchain.pem")
	f.symlink(".pair.abc123", os.Getenv("ADAM_ROOT_PREFIX")+"/etc/nowhere/certs/active")

	f.success(f.command(adam, "--non-interactive", "backup"))
	args = glob(os.Getenv("ADAM_BACKUP_DIR") + "/*.tgz")
	equal(f, number(strconv.Itoa(len(args))), 1)
	plain := argument(args, 0)
	equal(f, f.mode(plain), "600")
	f.success(f.command(adam, "restore", plain, "--validate-only"))
	f.write(tmp+"/truncated.tgz", firstBytes(f.read(plain), strconv.Itoa(number(f.size(plain))-8)))
	f.reject(f.save(tmp+"/out", false, f.commandWith(nil, "", true, adam, "restore", tmp+"/truncated.tgz", "--root", tmp+"/truncated")), "restore accepted a truncated gzip stream")
	f.checkFile(tmp+"/truncated", "-e", false)
	restored := tmp + "/restored"
	f.success(f.command(adam, "restore", plain, "--root", restored))
	equal(f, f.readText(os.Getenv("ADAM_ROOT_PREFIX")+"/etc/adam-xray/forward/f01.env"), f.readText(restored+"/etc/adam-xray/forward/f01.env"))
	equal(f, f.readText(restored+"/etc/nowhere/nowhere.env"), "PORT_VALUE=\"443\"")
	f.checkFile(restored+"/etc/nowhere/cert-sync.sh", "-e", false)
	equal(f, f.readText(restored+"/etc/letsencrypt/live/site.example.com/fullchain.pem"), "certificate")
	equal(f, f.readText(restored+"/etc/nowhere/certs/active/fullchain.pem"), "runtime certificate")
	f.write(restored+"/etc/nowhere/role", "egress\n")
	f.reject(f.save(tmp+"/out", false, f.commandWith(nil, "", true, adam, "restore", plain, "--root", restored)), "restore accepted a backup for a different Nowhere role")
	equal(f, f.readText(restored+"/etc/nowhere/role"), "egress")

	f.mkdirAll(tmp+"/rollback/etc/nowhere/nowhere.env", tmp+"/rollback/etc/adam")
	f.write(tmp+"/rollback/etc/adam/lang", "zh\n")

	// The current role is absent when validation runs. A later path conflict must undo the first write.
	f.success(f.command("tar", "-C", os.Getenv("ADAM_ROOT_PREFIX"), "-czf", tmp+"/rollback.tgz", "etc/adam/lang", "etc/nowhere/nowhere.env"))
	f.reject(f.save(tmp+"/out", false, f.commandWith(nil, "", true, adam, "restore", tmp+"/rollback.tgz", "--root", tmp+"/rollback")), "restore accepted a directory where a configuration file was expected")
	equal(f, f.readText(tmp+"/rollback/etc/adam/lang"), "zh")
	f.checkFile(tmp+"/rollback/etc/nowhere/nowhere.env", "-d", true)

	f.mkdirAll(tmp+"/unsafe/etc/fail2ban/jail.d", tmp+"/unsafe/etc/nowhere/certs")
	f.write(tmp+"/unsafe/etc/fail2ban/jail.d/adam-sshd.local", "[sshd]\naction = custom-action\n")
	f.success(f.command("tar", "-C", tmp+"/unsafe", "-czf", tmp+"/unsafe-jail.tgz", "etc/fail2ban/jail.d/adam-sshd.local"))
	f.reject(f.save(tmp+"/out", false, f.commandWith(nil, "", true, adam, "restore", tmp+"/unsafe-jail.tgz", "--root", tmp+"/rejected-jail")), "restore accepted an arbitrary Fail2ban action directive")
	f.checkFile(tmp+"/rejected-jail", "-e", false)
	f.symlink("../../../tmp", tmp+"/unsafe/etc/nowhere/certs/active")
	f.success(f.command("tar", "-C", tmp+"/unsafe", "-czf", tmp+"/unsafe-link.tgz", "etc/nowhere/certs/active"))
	f.reject(f.save(tmp+"/out", false, f.commandWith(nil, "", true, adam, "restore", tmp+"/unsafe-link.tgz", "--root", tmp+"/rejected-link")), "restore accepted a certificate link outside its managed directory")
	f.checkFile(tmp+"/rejected-link", "-e", false)

	f.setenv("ADAM_BACKUP_PASSPHRASE", "backup-test-password")
	f.success(f.command(adam, "--non-interactive", "backup", "--encrypt"))
	args = glob(os.Getenv("ADAM_BACKUP_DIR") + "/*.tgz.enc")
	equal(f, number(strconv.Itoa(len(args))), 1)
	encrypted := argument(args, 0)
	equal(f, output(firstBytes(f.read(encrypted), "8")).text(), "Salted__")
	equal(f, f.mode(encrypted), "600")
	f.success(f.command(adam, "--non-interactive", "restore", encrypted, "--validate-only"))
	f.reject(f.save(tmp+"/out", false, f.commandWith([]string{"ADAM_BACKUP_PASSPHRASE=incorrect"}, "", true, adam, "restore", encrypted, "--validate-only")), "encrypted restore accepted an incorrect passphrase")
	f.success(f.command(adam, "restore", encrypted, "--root", tmp+"/encrypted-restored"))
	equal(f, f.readText(tmp+"/encrypted-restored/etc/nowhere/nowhere.env"), "PORT_VALUE=\"443\"")
	f.unsetenv("ADAM_BACKUP_PASSPHRASE")
	f.reject(f.save(tmp+"/out", false, f.commandWith(nil, "", true, adam, "--non-interactive", "backup", "--encrypt")), "headless encryption accepted a missing passphrase")

	// Rotation covers the older timestamp format without touching unrelated files.
	f.touch(os.Getenv("ADAM_BACKUP_DIR") + "/unrelated.tgz")
	i := "1"
	for number(i) <= 6 {
		old = os.Getenv("ADAM_BACKUP_DIR") + "/adam-backup-2020010" + i + "-000000.tgz"
		f.touchAt(old, "2020010"+i+"0000")
		i = strconv.Itoa(number(i) + 1)
	}
	f.success(f.command(adam, "backup"))
	args = glob(os.Getenv("ADAM_BACKUP_DIR") + "/adam-backup-*.tgz*")
	equal(f, number(strconv.Itoa(len(args))), 5)
	f.checkFile(os.Getenv("ADAM_BACKUP_DIR")+"/unrelated.tgz", "-f", true)
}

func stubBackupCertSyncSh(f *fixture, program string, args []string) int {
	return 0
}

func init() {
	stubHandlers["backup-cert-sync.sh"] = stubBackupCertSyncSh
}
