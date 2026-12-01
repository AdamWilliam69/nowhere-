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
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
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

// SyncCertCopy atomically validates and copies cert+key to runtime paths with mode 0640.
// On mismatch or I/O error it aborts without modifying existing live files and NEVER falls back to 0600.
func SyncCertCopy(srcCrt, srcKey, dstCrt, dstKey, groupName string) error {
	if err := KeyMatches(srcCrt, srcKey); err != nil {
		return fmt.Errorf("cert/key mismatch: %w", err)
	}
	crtBytes, err := os.ReadFile(srcCrt)
	if err != nil {
		return err
	}
	keyBytes, err := os.ReadFile(srcKey)
	if err != nil {
		return err
	}
	dstDir := filepath.Dir(dstCrt)
	if err := os.MkdirAll(dstDir, 0o750); err != nil {
		return err
	}
	gid := -1
	if groupName != "" && groupName != "root" {
		if g, err := user.LookupGroup(groupName); err == nil {
			if parsed, err := strconv.Atoi(g.Gid); err == nil {
				gid = parsed
			}
		}
	}
	// Skip rewrite if identical
	if curC, errC := os.ReadFile(dstCrt); errC == nil {
		if curK, errK := os.ReadFile(dstKey); errK == nil {
			if bytes.Equal(curC, crtBytes) && bytes.Equal(curK, keyBytes) {
				return nil
			}
		}
	}
	writeTemp := func(dir, prefix string, data []byte) (string, error) {
		f, err := os.CreateTemp(dir, prefix)
		if err != nil {
			return "", err
		}
		name := f.Name()
		if err := f.Chmod(0o640); err != nil {
			_ = f.Close()
			_ = os.Remove(name)
			return "", err
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			_ = os.Remove(name)
			return "", err
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			_ = os.Remove(name)
			return "", err
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(name)
			return "", err
		}
		if gid >= 0 {
			_ = os.Chown(name, 0, gid)
		}
		return name, nil
	}
	tc, err := writeTemp(dstDir, ".fullchain.*", crtBytes)
	if err != nil {
		return err
	}
	tk, err := writeTemp(filepath.Dir(dstKey), ".privkey.*", keyBytes)
	if err != nil {
		_ = os.Remove(tc)
		return err
	}
	backupDir, err := os.MkdirTemp(dstDir, ".previous-pair.*")
	if err != nil {
		_ = os.Remove(tc)
		_ = os.Remove(tk)
		return err
	}
	backup := filepath.Join(backupDir, "fullchain.pem")
	keepBackup := false
	defer func() {
		if !keepBackup {
			_ = os.RemoveAll(backupDir)
		}
	}()
	hadCert := true
	if err := os.Link(dstCrt, backup); os.IsNotExist(err) {
		hadCert = false
	} else if err != nil {
		_ = os.Remove(tc)
		_ = os.Remove(tk)
		return err
	}
	if err := os.Rename(tc, dstCrt); err != nil {
		_ = os.Remove(tc)
		_ = os.Remove(tk)
		return err
	}
	if err := os.Rename(tk, dstKey); err != nil {
		_ = os.Remove(tk)
		var restoreErr error
		if hadCert {
			restoreErr = os.Rename(backup, dstCrt)
		} else {
			restoreErr = os.Remove(dstCrt)
		}
		if restoreErr != nil {
			keepBackup = true
			return fmt.Errorf("replace private key: %w, certificate restore failed: %v, recovery path: %s", err, restoreErr, backupDir)
		}
		return err
	}
	return nil
}

// InstallDeployHook writes a lineage-scoped renewal hook with rollback for legacy file pairs.
func InstallDeployHook(hookDir, serviceID, domain, srcCrt, srcKey, dstCrt, dstKey, unit, groupName string) (string, error) {
	if !regexp.MustCompile(`^[A-Za-z0-9._-]+$`).MatchString(serviceID) {
		return "", fmt.Errorf("invalid service id %q", serviceID)
	}
	if err := os.MkdirAll(hookDir, 0o755); err != nil {
		return "", err
	}
	if groupName == "" {
		groupName = "root"
	}
	quote := func(value string) string { return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'" }
	body := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
TARGET_DOM=%s
SRC_CRT=%s
SRC_KEY=%s
DST_CRT=%s
DST_KEY=%s
UNIT=%s
GRP=%s

if [ -n "${RENEWED_LINEAGE:-}" ] && [ "${RENEWED_LINEAGE%%/}" != "/etc/letsencrypt/live/${TARGET_DOM}" ]; then
    exit 0
fi
[ -f "$SRC_CRT" ] && [ -f "$SRC_KEY" ] || exit 1
_p1="$(openssl x509 -in "$SRC_CRT" -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform PEM 2>/dev/null || true)"
_p2="$(openssl pkey -in "$SRC_KEY" -pubout -outform PEM 2>/dev/null || true)"
if [ -z "$_p1" ] || [ "$_p1" != "$_p2" ]; then
    echo "adam-core cert-hook (${UNIT}): cert/key mismatch, aborting" >&2
    exit 1
fi
_dir="$(dirname "$DST_CRT")"
if [ "$GRP" != "root" ] && ! getent group "$GRP" >/dev/null 2>&1; then _grp="root"; else _grp="$GRP"; fi
install -d -m 750 "$_dir"
_pair="$(mktemp -d "${_dir}/.pair.XXXXXX")"
trap 'rm -rf -- "$_pair"' EXIT
_tc="$_pair/fullchain.pem"
_tk="$_pair/privkey.pem"
cp -- "$SRC_CRT" "$_tc"
cp -- "$SRC_KEY" "$_tk"
chown "root:${_grp}" "$_tc" "$_tk"
chmod 640 "$_tc" "$_tk"
if [ -e "$DST_CRT" ] || [ -L "$DST_CRT" ]; then cp -a -- "$DST_CRT" "$_pair/previous"; fi
mv -fT -- "$_tc" "$DST_CRT"
if ! mv -fT -- "$_tk" "$DST_KEY"; then
    if [ -e "$_pair/previous" ] || [ -L "$_pair/previous" ]; then
        mv -fT -- "$_pair/previous" "$DST_CRT" || { trap - EXIT; exit 1; }
    else
        rm -f -- "$DST_CRT"
    fi
    exit 1
fi
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl restart "$UNIT" 2>/dev/null || true
elif command -v rc-service >/dev/null 2>&1; then
    rc-service "$UNIT" restart 2>/dev/null || true
fi
`, quote(domain), quote(srcCrt), quote(srcKey), quote(dstCrt), quote(dstKey), quote(unit), quote(groupName))

	target := filepath.Join(hookDir, "adam-sync-"+serviceID+".sh")
	tmp, err := os.CreateTemp(hookDir, ".adam-sync-*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0o700); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return "", err
	}
	if _, err := tmp.WriteString(body); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := os.Rename(tmpName, target); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	return target, nil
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
