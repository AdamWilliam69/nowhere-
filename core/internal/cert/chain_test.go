package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestSystemChainIncludesIntermediates(t *testing.T) {
	now := time.Now()
	issue := func(serial int64, ca bool, parent *x509.Certificate, signer *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature,
		}
		if ca {
			template.KeyUsage |= x509.KeyUsageCertSign
		}
		if parent == nil {
			parent, signer = template, key
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return parsed, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	root, rootKey, _ := issue(1, true, nil, nil)
	intermediate, issuerKey, intermediatePEM := issue(2, true, root, rootKey)
	_, _, leaf := issue(3, false, intermediate, issuerKey)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if err := verifyChain(leaf, roots); err == nil {
		t.Fatal("a chain with a missing intermediate verified")
	}
	if err := verifyChain(append(leaf, intermediatePEM...), roots); err != nil {
		t.Fatalf("the complete chain did not verify: %v", err)
	}
	_, _, selfSigned := issue(4, false, nil, nil)
	reported := false
	ReportSystemChain(selfSigned, func(message string, details ...any) {
		reported = strings.Contains(message, "系统 CA") && len(details) == 1
	})
	if !reported {
		t.Fatal("a self-signed origin should produce an advisory")
	}
}
