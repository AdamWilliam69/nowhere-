package xray

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/service"
)

func stageCertificates(nodes []node, gid, threshold int) ([]fileChange, error) {
	var changes []fileChange
	var result error
	now := time.Now()
	for _, n := range nodes {
		next, err := prepareCertificate(n, gid, threshold, now)
		if err != nil {
			result = errors.Join(result, fmt.Errorf("Xray certificate for %s: %w", n.tag, err))
			continue
		}
		changes = append(changes, next...)
	}
	return changes, result
}

func prepareCertificate(n node, gid, threshold int, now time.Time) ([]fileChange, error) {
	crtSrc, keySrc := n.settings["N_CERT_SRC"], n.settings["N_KEY_SRC"]
	domain := n.settings["N_DOMAIN"]
	selfSigned := crtSrc == "" && n.settings["N_TYPE"] == "xhttp-cdn" && n.settings["N_ORIGIN"] != "plain" && domain != ""
	if crtSrc == "" && !selfSigned {
		return nil, nil
	}
	dir := filepath.Join(certDir, n.tag)
	if err := configureDir(dir, 0o750, gid); err != nil {
		return nil, err
	}
	crt, err := stageFile(filepath.Join(dir, "fullchain.pem"), 0o640, gid, nil)
	if err != nil {
		return nil, err
	}
	key, err := stageFile(filepath.Join(dir, "privkey.pem"), 0o640, gid, nil)
	if err != nil {
		return nil, err
	}
	for _, path := range []string{crt.path, key.path} {
		if err := service.ProtectPath(path, 0o640, gid); err != nil {
			return nil, err
		}
	}
	if selfSigned {
		if info, err := cert.ParseLeafCert(crt.path); err == nil &&
			info.NotAfter.Sub(now) >= time.Duration(threshold)*24*time.Hour &&
			cert.KeyMatches(crt.path, key.path) == nil {
			return nil, nil
		}
		crt.after, key.after, err = selfSignedPair(domain, now)
		if err != nil {
			return nil, err
		}
	} else {
		if !filepath.IsAbs(crtSrc) || !filepath.IsAbs(keySrc) {
			return nil, fmt.Errorf("external certificate and key paths must be absolute")
		}
		crt.after, err = readMaterial(crtSrc)
		if err != nil {
			return nil, err
		}
		key.after, err = readMaterial(keySrc)
		if err != nil {
			return nil, err
		}
		pair, err := tls.X509KeyPair(crt.after, key.after)
		if err != nil {
			return nil, fmt.Errorf("external certificate and key failed validation: %w", err)
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, err
		}
		if !leaf.NotAfter.After(now) || leaf.NotBefore.After(now) {
			return nil, fmt.Errorf("external certificate is outside its validity period")
		}
	}
	return []fileChange{crt, key}, nil
}

func readMaterial(path string) ([]byte, error) {
	const limit = 1 << 20
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("invalid certificate material at %s", path)
	}
	return os.ReadFile(path)
}

func selfSignedPair(domain string, now time.Time) ([]byte, []byte, error) {
	if !config.IsValidDomain(domain) {
		return nil, nil, fmt.Errorf("invalid origin certificate domain")
	}
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serialBytes := make([]byte, 16)
	if _, err := rand.Read(serialBytes); err != nil {
		return nil, nil, err
	}
	serialBytes[0] = serialBytes[0]&0x3f | 0x40
	days, err := rand.Int(rand.Reader, big.NewInt(366))
	if err != nil {
		return nil, nil, err
	}
	spec := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(serialBytes),
		Subject:      pkix.Name{CommonName: domain}, DNSNames: []string{domain},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.AddDate(0, 0, 365+int(days.Int64())),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	signed, err := x509.CreateCertificate(rand.Reader, spec, spec, &private.PublicKey, private)
	if err != nil {
		return nil, nil, err
	}
	key, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: signed}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), nil
}
