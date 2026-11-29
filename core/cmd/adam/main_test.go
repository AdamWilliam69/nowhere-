package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/AdamWilliam69/nowhere-/core/internal/doctor"
	"github.com/AdamWilliam69/nowhere-/core/internal/ports"
)

func TestCLI_VersionLangDoctorApplyCertsPorts(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ADAM_ROOT_PREFIX", dir)
	t.Setenv("ADAM_LANG_FILE", filepath.Join(dir, "etc/adam/lang"))
	t.Setenv("ADAM_NOWHERE_DIR", filepath.Join(dir, "etc/nowhere"))
	t.Setenv("ADAM_SNELL_DIR", filepath.Join(dir, "etc/snell"))
	t.Setenv("SVC_INIT_OVERRIDE", "systemd")

	var out, errBuf bytes.Buffer
	if rc := run([]string{"--version"}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), CoreVersion) {
		t.Fatalf("--version failed: rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}

	// --lang en help
	out.Reset()
	if rc := run([]string{"--lang", "en", "--help"}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), "Global options:") {
		t.Fatalf("--lang en --help failed: %q", out.String())
	}

	// generate-key
	out.Reset()
	if rc := run([]string{"generate-key"}, &out, &errBuf); rc != 0 || len(strings.TrimSpace(out.String())) != 32 {
		t.Fatalf("generate-key invalid: %q", out.String())
	}

	// doctor --json matches schema
	out.Reset()
	if rc := run([]string{"--lang", "en", "doctor", "--json"}, &out, &errBuf); rc != 0 {
		t.Fatalf("doctor --json failed: rc=%d err=%q", rc, errBuf.String())
	}
	var rep doctor.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("invalid doctor JSON: %v (%s)", err, out.String())
	}
	if rep.ScriptVersion != CoreVersion || rep.Lang != "en" {
		t.Fatalf("unexpected doctor report: %+v", rep)
	}

	// Create valid cert pair for tls=2 apply
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "go.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(60 * 24 * time.Hour),
		DNSNames:     []string{"go.example.com"},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	kder, _ := x509.MarshalPKCS8PrivateKey(priv)
	crtFile := filepath.Join(dir, "src.crt")
	keyFile := filepath.Join(dir, "src.key")
	_ = os.WriteFile(crtFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o640)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600)

	// Reject injected profile
	badProf := filepath.Join(dir, "bad.env")
	_ = os.WriteFile(badProf, []byte("APPLY_LANG=\"$(id)\"\n"), 0o600)
	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"apply", badProf, "--dry-run"}, &out, &errBuf); rc == 0 {
		t.Fatalf("expected injected apply profile to fail")
	}

	// Valid tls=2 + Snell profile apply
	prof := filepath.Join(dir, "good.env")
	_ = os.WriteFile(prof, []byte(
		"APPLY_LANG=\"en\"\n"+
			"APPLY_NOWHERE_ENABLE=\"1\"\n"+
			"APPLY_NOWHERE_ROLE=\"portal\"\n"+
			"APPLY_NOWHERE_TLS_MODE=\"2\"\n"+
			"APPLY_NOWHERE_CERT_METHOD=\"manual\"\n"+
			"APPLY_NOWHERE_DOMAIN=\"go.example.com\"\n"+
			"APPLY_NOWHERE_PORT=\"443\"\n"+
			"APPLY_NOWHERE_NET=\"mix\"\n"+
			"APPLY_NOWHERE_CRT=\""+crtFile+"\"\n"+
			"APPLY_NOWHERE_KEY_PEM=\""+keyFile+"\"\n"+
			"APPLY_SNELL_ENABLE=\"1\"\n"+
			"APPLY_SNELL_PORT=\"35555\"\n"+
			"APPLY_FIREWALL_SYNC=\"1\"\n",
	), 0o600)

	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"apply", prof, "--dry-run"}, &out, &errBuf); rc != 0 {
		t.Fatalf("apply --dry-run failed: rc=%d err=%s", rc, errBuf.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "etc/nowhere/nowhere.env")); err == nil {
		t.Fatalf("--dry-run must not write files")
	}
	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"apply", prof}, &out, &errBuf); rc != 0 {
		t.Fatalf("apply live failed: rc=%d err=%s", rc, errBuf.String())
	}

	// cert-status & ports conflict check after apply
	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"cert-status", "--json"}, &out, &errBuf); rc != 0 || !strings.Contains(out.String(), `"sync_state": "ok"`) {
		t.Fatalf("cert-status unexpected: rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"ports", "check", "35555/tcp"}, &out, &errBuf); rc == 0 {
		t.Fatalf("expected conflict on snell port 35555/tcp")
	}

	// Verify firewalld sync planner puts SSH first
	reg := ports.Collect(ports.Paths{
		NowhereEnv: filepath.Join(dir, "etc/nowhere/nowhere.env"),
		SnellConf:  filepath.Join(dir, "etc/snell/snell-server.conf"),
	})
	cmds, err := reg.BuildSyncCommands("firewalld")
	if err != nil || len(cmds) < 4 || !strings.Contains(strings.Join(cmds[0], " "), "22/tcp") {
		t.Fatalf("unexpected firewalld sync commands: %v (%v)", cmds, err)
	}

	// Verify Nowhere v3.5.0 Morph grade/cipher in Go apply
	v35Dir := t.TempDir()
	t.Setenv("ADAM_ROOT_PREFIX", v35Dir)
	t.Setenv("ADAM_NOWHERE_DIR", filepath.Join(v35Dir, "etc/nowhere"))
	badGradeProf := filepath.Join(v35Dir, "bad_grade.env")
	_ = os.WriteFile(badGradeProf, []byte("APPLY_NOWHERE_ENABLE=\"1\"\nAPPLY_NOWHERE_MORPH_GRADE=\"turbo\"\n"), 0o600)
	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"apply", badGradeProf, "--dry-run"}, &out, &errBuf); rc == 0 {
		t.Fatalf("expected invalid APPLY_NOWHERE_MORPH_GRADE to fail")
	}
	v35Prof := filepath.Join(v35Dir, "v35.env")
	_ = os.WriteFile(v35Prof, []byte(
		"APPLY_NOWHERE_ENABLE=\"1\"\n"+
			"APPLY_NOWHERE_ROLE=\"portal\"\n"+
			"APPLY_NOWHERE_TLS_MODE=\"1\"\n"+
			"APPLY_NOWHERE_PORT=\"8443\"\n"+
			"APPLY_NOWHERE_NET=\"mix\"\n"+
			"APPLY_NOWHERE_MORPH=\"1\"\n"+
			"APPLY_NOWHERE_MORPH_GRADE=\"core\"\n"+
			"APPLY_NOWHERE_MORPH_CIPHER=\"aes\"\n",
	), 0o600)
	out.Reset()
	errBuf.Reset()
	if rc := run([]string{"apply", v35Prof}, &out, &errBuf); rc != 0 {
		t.Fatalf("apply v35 profile failed: rc=%d err=%s", rc, errBuf.String())
	}
	envBytes, err := os.ReadFile(filepath.Join(v35Dir, "etc/nowhere/nowhere.env"))
	if err != nil {
		t.Fatalf("read nowhere.env: %v", err)
	}
	envStr := string(envBytes)
	if !strings.Contains(envStr, "morph=1&grade=core&cipher=aes") ||
		!strings.Contains(envStr, `MORPH_GRADE_VALUE="core"`) ||
		!strings.Contains(envStr, `MORPH_CIPHER_VALUE="aes"`) {
		t.Fatalf("expected grade=core & cipher=aes in nowhere.env, got:\n%s", envStr)
	}
}

