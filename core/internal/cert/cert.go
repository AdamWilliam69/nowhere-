package cert

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math"
	"os"
	"strings"
	"time"
)

// CertStatus summarizes a managed certificate's source and runtime state.
type CertStatus struct {
	Service        string `json:"service"`
	Domain         string `json:"domain"`
	TLSMode        string `json:"tls_mode"`
	Method         string `json:"method"`
	SourceCert     string `json:"source_cert"`
	RuntimeCert    string `json:"runtime_cert"`
	SourceDaysLeft int    `json:"source_days_left"`
	RuntimeDays    int    `json:"runtime_days_left"`
	Fingerprint    string `json:"fingerprint_sha256"`
	SyncState      string `json:"sync_state"` // ok | drift | runtime-missing | source-missing | tls1-pin
}

// ParseLeafCert parses the first X.509 certificate block in a PEM file.
func ParseLeafCert(path string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	for len(raw) > 0 {
		var blk *pem.Block
		blk, raw = pem.Decode(raw)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			return x509.ParseCertificate(blk.Bytes)
		}
	}
	return nil, fmt.Errorf("no CERTIFICATE PEM block found in %s", path)
}

// ParsePrivateKey parses PKCS#8, PKCS#1 RSA, or SEC1 EC PEM private keys.
func ParsePrivateKey(path string) (crypto.Signer, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	for len(raw) > 0 {
		var blk *pem.Block
		blk, raw = pem.Decode(raw)
		if blk == nil {
			break
		}
		switch blk.Type {
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
			if err != nil {
				return nil, err
			}
			s, ok := k.(crypto.Signer)
			if !ok {
				return nil, fmt.Errorf("unsupported private key type %T", k)
			}
			return s, nil
		case "RSA PRIVATE KEY":
			return x509.ParsePKCS1PrivateKey(blk.Bytes)
		case "EC PRIVATE KEY":
			return x509.ParseECPrivateKey(blk.Bytes)
		}
	}
	return nil, fmt.Errorf("no supported PRIVATE KEY block found in %s", path)
}

// KeyMatches verifies that the leaf certificate public key matches the private key.
func KeyMatches(certPath, keyPath string) error {
	c, err := ParseLeafCert(certPath)
	if err != nil {
		return fmt.Errorf("read cert: %w", err)
	}
	k, err := ParsePrivateKey(keyPath)
	if err != nil {
		return fmt.Errorf("read key: %w", err)
	}
	switch pub := c.PublicKey.(type) {
	case *rsa.PublicKey:
		kp, ok := k.Public().(*rsa.PublicKey)
		if !ok || !pub.Equal(kp) {
			return fmt.Errorf("RSA public key mismatch")
		}
	case *ecdsa.PublicKey:
		kp, ok := k.Public().(*ecdsa.PublicKey)
		if !ok || !pub.Equal(kp) {
			return fmt.Errorf("ECDSA public key mismatch")
		}
	case ed25519.PublicKey:
		kp, ok := k.Public().(ed25519.PublicKey)
		if !ok || !pub.Equal(kp) {
			return fmt.Errorf("Ed25519 public key mismatch")
		}
	default:
		return fmt.Errorf("unsupported public key type %T", c.PublicKey)
	}
	return nil
}

// ExpiryDays returns integer days until NotAfter (negative if expired).
func ExpiryDays(certPath string, now time.Time) (int, error) {
	c, err := ParseLeafCert(certPath)
	if err != nil {
		return 0, err
	}
	diff := c.NotAfter.Sub(now)
	return int(math.Floor(diff.Hours() / 24.0)), nil
}

// FingerprintSHA256 returns the lowercase hex SHA-256 fingerprint of the leaf cert DER.
func FingerprintSHA256(certPath string) (string, error) {
	c, err := ParseLeafCert(certPath)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:]), nil
}

// CoversDomain checks exact SAN and single-level wildcard match using x509.VerifyHostname.
func CoversDomain(certPath, domain string) bool {
	c, err := ParseLeafCert(certPath)
	if err != nil {
		return false
	}
	return c.VerifyHostname(strings.ToLower(strings.TrimSpace(domain))) == nil
}

// InspectStatus checks source cert, runtime copy, drift, and tls=1 pin status (H4 + H7).
func InspectStatus(service, domain, tlsMode, method, srcCrt, rtCrt, pinFile string, now time.Time) CertStatus {
	st := CertStatus{
		Service:     service,
		Domain:      domain,
		TLSMode:     tlsMode,
		Method:      method,
		SourceCert:  srcCrt,
		RuntimeCert: rtCrt,
		SyncState:   "ok",
	}
	if tlsMode == "1" {
		st.SyncState = "tls1-pin"
		if pinFile != "" {
			if raw, err := os.ReadFile(pinFile); err == nil {
				for _, line := range strings.Split(string(raw), "\n") {
					pin := strings.TrimSpace(strings.TrimPrefix(line, "fingerprint="))
					if _, err := hex.DecodeString(pin); len(pin) == 64 && err == nil {
						st.Fingerprint = strings.ToLower(pin)
						break
					}
				}
			}
		}
		return st
	}
	if rtCrt == "" {
		rtCrt = srcCrt
		st.RuntimeCert = rtCrt
	}
	srcData, srcErr := os.ReadFile(srcCrt)
	if srcErr != nil {
		st.SyncState = "source-missing"
	} else if d, err := ExpiryDays(srcCrt, now); err == nil {
		st.SourceDaysLeft = d
	}
	rtData, rtErr := os.ReadFile(rtCrt)
	if rtErr != nil {
		st.SyncState = "runtime-missing"
	} else {
		if d, err := ExpiryDays(rtCrt, now); err == nil {
			st.RuntimeDays = d
		}
		if fp, err := FingerprintSHA256(rtCrt); err == nil {
			st.Fingerprint = fp
		}
		if srcErr == nil && srcCrt != rtCrt && !bytes.Equal(srcData, rtData) {
			st.SyncState = "drift"
		}
	}
	return st
}
