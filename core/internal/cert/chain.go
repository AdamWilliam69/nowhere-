package cert

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
)

// ReportSystemChain reports trust-chain problems without changing whether a
// certificate is accepted. Self-signed and private origin certificates may
// legitimately use a different trust store.
func ReportSystemChain(chain []byte, report func(string, ...any)) {
	if err := verifyChain(chain, nil); err != nil {
		report("系统 CA 证书链验证未通过。请检查 fullchain.pem 是否包含中间证书；自签证书或 CDN 私有回源证书可能出现此提示。", err)
	}
}

func verifyChain(chain []byte, roots *x509.CertPool) error {
	var leaf *x509.Certificate
	intermediates := x509.NewCertPool()
	for {
		block, remaining := pem.Decode(chain)
		if block == nil {
			break
		}
		chain = remaining
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return err
		}
		if leaf == nil {
			leaf = certificate
		} else {
			intermediates.AddCert(certificate)
		}
	}
	if leaf == nil {
		return fmt.Errorf("certificate chain has no leaf certificate")
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates})
	return err
}
