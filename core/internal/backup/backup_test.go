package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

type tarEntry struct {
	name     string
	body     string
	mode     int64
	typeflag byte
	linkname string
}

func writeTarGz(t *testing.T, path string, entries []tarEntry) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     e.mode,
			Typeflag: tf,
			Linkname: e.linkname,
			Size:     int64(len(e.body)),
		}
		if tf != tar.TypeReg {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if tf == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestValidateArchive_C1AndC2AttacksRejected(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name    string
		entries []tarEntry
	}{
		{"c1_env_injection", []tarEntry{{name: "etc/nowhere/nowhere.env", body: "PORT=\"443\"\nDOMAIN=\"$(touch /tmp/pwn)\"\n", mode: 0o600}}},
		{"c1_f2b_actionstart", []tarEntry{{name: "etc/fail2ban/jail.d/adam-sshd.local", body: "[sshd]\nenabled = true\nactionstart = id\n", mode: 0o644}}},
		{"c1_renewal_hook_sh", []tarEntry{{name: "etc/letsencrypt/renewal-hooks/deploy/pwn.sh", body: "#!/bin/sh\nid\n", mode: 0o755}}},
		{"c1_cert_sync_sh", []tarEntry{{name: "etc/nowhere/cert-sync.sh", body: "#!/bin/sh\nid\n", mode: 0o755}}},
		{"c1_renewal_conf_hook", []tarEntry{{name: "etc/letsencrypt/renewal/a.com.conf", body: "deploy_hook = /bin/sh -c id\n", mode: 0o644}}},
		{"c1_suid_file", []tarEntry{{name: "etc/nowhere/nowhere.env", body: "PORT=\"443\"\n", mode: 0o4755}}},
		{"c2_double_slash", []tarEntry{{name: "etc/letsencrypt/live//a/fullchain.pem", typeflag: tar.TypeSymlink, linkname: "../../archive/a/fullchain1.pem", mode: 0o777}}},
		{"c2_dot_slash", []tarEntry{{name: "etc/letsencrypt/live/./a/fullchain.pem", typeflag: tar.TypeSymlink, linkname: "../../archive/a/fullchain1.pem", mode: 0o777}}},
		{"c2_arrow_in_name", []tarEntry{{name: "etc/letsencrypt/live/a -> ../../etc/cron.d/pwn", typeflag: tar.TypeSymlink, linkname: "../../archive/a/fullchain1.pem", mode: 0o777}}},
		{"c2_dotdot_domain", []tarEntry{{name: "etc/letsencrypt/live/../a/fullchain.pem", typeflag: tar.TypeSymlink, linkname: "../../archive/a/fullchain1.pem", mode: 0o777}}},
		{"c2_escape_target", []tarEntry{{name: "etc/letsencrypt/live/example.com/fullchain.pem", typeflag: tar.TypeSymlink, linkname: "../../../../etc/shadow", mode: 0o777}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".tgz")
			writeTarGz(t, p, tc.entries)
			if err := ValidateArchive(p); err == nil {
				t.Fatalf("expected attack %s to be rejected, but it was accepted", tc.name)
			}
		})
	}
}

func TestValidateAndExtract_GoodArchiveAndSymlink(t *testing.T) {
	dir := t.TempDir()
	tgz := filepath.Join(dir, "good.tgz")
	writeTarGz(t, tgz, []tarEntry{
		{name: "etc/nowhere/nowhere.env", body: "PORT_VALUE=\"443\"\nDOMAIN_VALUE=\"example.com\"\n", mode: 0o600},
		{name: "etc/fail2ban/jail.d/adam-sshd.local", body: "[sshd]\nenabled = true\nport = 22\nmaxretry = 5\n", mode: 0o644},
		{name: "etc/letsencrypt/archive/example.com/fullchain1.pem", body: "CERTDATA", mode: 0o644},
		{name: "etc/letsencrypt/live/example.com/fullchain.pem", typeflag: tar.TypeSymlink, linkname: "../../archive/example.com/fullchain1.pem", mode: 0o777},
	})
	root := filepath.Join(dir, "root")
	if err := ExtractValidated(tgz, root); err != nil {
		t.Fatalf("expected valid archive to extract, got: %v", err)
	}
	link, err := os.Readlink(filepath.Join(root, "etc/letsencrypt/live/example.com/fullchain.pem"))
	if err != nil || link != "../../archive/example.com/fullchain1.pem" {
		t.Fatalf("unexpected symlink: %q (%v)", link, err)
	}
}

func TestOpenSSLPBKDF2Interoperability(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "plain.bin")
	want := bytes.Repeat([]byte("adam-core openssl pbkdf2 600000 cross-compatibility payload\n"), 3000)
	if err := os.WriteFile(src, want, 0o600); err != nil {
		t.Fatal(err)
	}
	pass := "S3cur3#BackupPass!"
	encGo := filepath.Join(dir, "go.enc")
	decGo := filepath.Join(dir, "go.dec")
	if err := EncryptFile(src, encGo, pass); err != nil {
		t.Fatalf("EncryptFile: %v", err)
	}
	if !IsEncryptedFile(encGo) {
		t.Fatalf("expected Salted__ header")
	}
	if err := DecryptFile(encGo, decGo, "wrong-pass"); err == nil {
		t.Fatalf("expected wrong passphrase to fail")
	}
	if err := DecryptFile(encGo, decGo, pass); err != nil {
		t.Fatalf("DecryptFile: %v", err)
	}
	got, _ := os.ReadFile(decGo)
	if !bytes.Equal(got, want) {
		t.Fatalf("roundtrip mismatch: got %q want %q", got, want)
	}

	// Real openssl cross-compatibility if openssl is installed on host
	if _, err := exec.LookPath("openssl"); err == nil {
		decOssl := filepath.Join(dir, "ossl.dec")
		cmd := exec.Command("openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "600000", "-in", encGo, "-out", decOssl, "-pass", "pass:"+pass)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl failed to decrypt Go-encrypted file: %v (%s)", err, out)
		}
		got2, _ := os.ReadFile(decOssl)
		if !bytes.Equal(got2, want) {
			t.Fatalf("openssl decrypted payload mismatch")
		}
		encOssl := filepath.Join(dir, "ossl.enc")
		cmd2 := exec.Command("openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "600000", "-salt", "-in", src, "-out", encOssl, "-pass", "pass:"+pass)
		if out, err := cmd2.CombinedOutput(); err != nil {
			t.Fatalf("openssl encrypt failed: %v (%s)", err, out)
		}
		decByGo := filepath.Join(dir, "go_from_ossl.dec")
		if err := DecryptFile(encOssl, decByGo, pass); err != nil {
			t.Fatalf("Go failed to decrypt openssl-encrypted file: %v", err)
		}
		got3, _ := os.ReadFile(decByGo)
		if !bytes.Equal(got3, want) {
			t.Fatalf("Go decrypted openssl payload mismatch")
		}
	}
}
