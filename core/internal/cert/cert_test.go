package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func genTestCert(t *testing.T, dir, prefix, dnsName string, validDays int) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Duration(validDays) * 24 * time.Hour),
		DNSNames:     []string{dnsName},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	crtPath := filepath.Join(dir, prefix+".crt.pem")
	keyPath := filepath.Join(dir, prefix+".key.pem")
	crtPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(crtPath, crtPEM, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return crtPath, keyPath
}

func TestCertKeyMatchSyncAndDrift(t *testing.T) {
	dir := t.TempDir()
	c1, k1 := genTestCert(t, dir, "one", "vpn.example.com", 60)
	c2, k2 := genTestCert(t, dir, "two", "vpn.example.com", 5)

	if err := KeyMatches(c1, k1); err != nil {
		t.Fatalf("expected c1/k1 to match: %v", err)
	}
	if err := KeyMatches(c2, k1); err == nil {
		t.Fatalf("expected c2/k1 mismatch error")
	}
	if !CoversDomain(c1, "vpn.example.com") || CoversDomain(c1, "vpn.example.com.evil.org") {
		t.Fatalf("unexpected SAN matching result")
	}

	rtC := filepath.Join(dir, "run/fullchain.pem")
	rtK := filepath.Join(dir, "run/privkey.pem")
	if err := SyncCertCopy(c1, k1, rtC, rtK, "root"); err != nil {
		t.Fatalf("SyncCertCopy valid: %v", err)
	}
	// Mismatched sync MUST fail and preserve existing live c1
	if err := SyncCertCopy(c2, k1, rtC, rtK, "root"); err == nil {
		t.Fatalf("expected mismatched SyncCertCopy to fail")
	}
	fp1, _ := FingerprintSHA256(c1)
	fpRT, _ := FingerprintSHA256(rtC)
	if fp1 != fpRT {
		t.Fatalf("live cert was corrupted after failed sync")
	}

	// Drift detection when runtime holds c2 (5d) while source holds c1 (60d)
	if err := SyncCertCopy(c2, k2, rtC, rtK, "root"); err != nil {
		t.Fatal(err)
	}
	st := InspectStatus("nowhere", "vpn.example.com", "2", "letsencrypt-http", c1, rtC, "", time.Now())
	if st.SyncState != "drift" {
		t.Fatalf("expected drift, got %q", st.SyncState)
	}
	if st.RuntimeDays >= 14 {
		t.Fatalf("expected runtime days < 14, got %d", st.RuntimeDays)
	}

	// Deploy hook generation
	hook, err := InstallDeployHook(filepath.Join(dir, "hooks"), "nowhere", "vpn.example.com", c1, k1, rtC, rtK, "nowhere", "root")
	if err != nil {
		t.Fatalf("InstallDeployHook: %v", err)
	}
	fi, err := os.Stat(hook)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("unexpected hook mode: %v (%v)", fi.Mode(), err)
	}
}
