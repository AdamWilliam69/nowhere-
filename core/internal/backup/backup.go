package backup

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/AdamWilliam69/nowhere-/core/internal/config"
)

const (
	opensslMagic   = "Salted__"
	pbkdf2Iter     = 600000
	maxMemberBytes = 16 * 1024 * 1024
)

var (
	nowhereCertGeneration = regexp.MustCompile(`^\.pair\.[A-Za-z0-9]{6}$`)
	symSrcRe              = regexp.MustCompile(`^etc/letsencrypt/live/[A-Za-z0-9._-]+/(fullchain|privkey|cert|chain)\.pem$`)
	symDstRe              = regexp.MustCompile(`^\.\./\.\./archive/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.pem$`)

	allowedDirs = []*regexp.Regexp{
		regexp.MustCompile(`^etc/nowhere(/certs)?$`),
		regexp.MustCompile(`^etc/snell(/ports)?$`),
		regexp.MustCompile(`^etc/adam-xray(/(conf\.d|nodes|fwd|certs(/[A-Za-z0-9._-]+)?))?$`),
		regexp.MustCompile(`^etc/adam-realm(/(conf\.d|rules))?$`),
		regexp.MustCompile(`^etc/adam-caddy(/sites)?$`),
		regexp.MustCompile(`^etc/adam-cloudflared$`),
		regexp.MustCompile(`^etc/adam$`),
		regexp.MustCompile(`^etc/fail2ban(/jail\.d)?$`),
		regexp.MustCompile(`^etc/cloudflare$`),
		regexp.MustCompile(`^etc/letsencrypt(/(live(/[A-Za-z0-9._-]+)?|archive(/[A-Za-z0-9._-]+)?|renewal|accounts(/[A-Za-z0-9._@:+-]+)*|csr|keys))?$`),
		regexp.MustCompile(`^var/lib/adam-caddy(/certificates(/[A-Za-z0-9._@:+-]+)*)?$`),
		regexp.MustCompile(`^root/\.acme\.sh(/[A-Za-z0-9._-]+)?$`),
	}

	allowedFiles = []*regexp.Regexp{
		regexp.MustCompile(`^etc/nowhere/(nowhere\.env|egress\.env|role|version\.txt|prev-version\.txt|tls-pin\.txt|config\.txt|egress-config\.txt|\.install-draft\.env)$`),
		regexp.MustCompile(`^etc/nowhere/certs/[A-Za-z0-9._-]+\.pem$`),
		regexp.MustCompile(`^etc/snell/(snell-server\.conf|adam-snell\.env)$`),
		regexp.MustCompile(`^etc/snell/ports/[0-9]+\.conf$`),
		regexp.MustCompile(`^etc/adam-xray/(config\.json|state\.env|[A-Za-z0-9._-]+\.json)$`),
		regexp.MustCompile(`^etc/adam-xray/conf\.d/[A-Za-z0-9._-]+\.json$`),
		regexp.MustCompile(`^etc/adam-xray/(nodes|fwd)/[A-Za-z0-9._-]+\.env$`),
		regexp.MustCompile(`^etc/adam-xray/certs/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.pem$`),
		regexp.MustCompile(`^etc/adam-realm/(config\.toml|state\.env)$`),
		regexp.MustCompile(`^etc/adam-realm/conf\.d/[A-Za-z0-9._-]+\.toml$`),
		regexp.MustCompile(`^etc/adam-realm/rules/[A-Za-z0-9._-]+\.env$`),
		regexp.MustCompile(`^etc/adam-caddy/(Caddyfile|adam-caddy\.env)$`),
		regexp.MustCompile(`^etc/adam-caddy/sites/[A-Za-z0-9._-]+\.(env|caddy)$`),
		regexp.MustCompile(`^etc/adam-cloudflared/[A-Za-z0-9._-]+\.(env|yml|yaml|json)$`),
		regexp.MustCompile(`^etc/adam/(maintain\.env|notify\.env|lang)$`),
		regexp.MustCompile(`^etc/fail2ban/jail\.d/adam-sshd\.local$`),
		regexp.MustCompile(`^etc/cloudflare/credentials\.ini$`),
		regexp.MustCompile(`^etc/letsencrypt/live/[A-Za-z0-9._-]+/(fullchain\.pem|privkey\.pem|cert\.pem|chain\.pem|README)$`),
		regexp.MustCompile(`^etc/letsencrypt/archive/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.pem$`),
		regexp.MustCompile(`^etc/letsencrypt/renewal/[A-Za-z0-9._-]+\.conf$`),
		regexp.MustCompile(`^etc/letsencrypt/(accounts|csr|keys)/[A-Za-z0-9._@:+/-]+$`),
		regexp.MustCompile(`^var/lib/adam-caddy/certificates/[A-Za-z0-9._@:+/-]+$`),
		regexp.MustCompile(`^root/\.acme\.sh/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.(cer|key|pem)$`),
	}

	f2bSafeKeys = map[string]bool{
		"enabled": true, "port": true, "backend": true, "banaction": true,
		"bantime": true, "findtime": true, "maxretry": true, "ignoreip": true,
	}
	f2bSafeValRe  = regexp.MustCompile(`^[A-Za-z0-9_.,:/\[\]= -]+$`)
	renewalHookRe = regexp.MustCompile(`(?i)^\s*(pre_hook|post_hook|deploy_hook|renew_hook|manual_auth_hook|manual_cleanup_hook)\s*=`)
	cfCredRe      = regexp.MustCompile(`^\s*dns_cloudflare_(api_token|email|api_key)\s*=\s*[A-Za-z0-9._@+-]+\s*$`)
)

func hasCtrl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 32 || s[i] == 127 {
			return true
		}
	}
	return false
}

func matchesAny(s string, list []*regexp.Regexp) bool {
	for _, rx := range list {
		if rx.MatchString(s) {
			return true
		}
	}
	return false
}

func validateF2BJail(norm string, data []byte) error {
	if len(data) > 65536 || bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		return fmt.Errorf("invalid fail2ban jail file: %s", norm)
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || line == "[sshd]" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			return fmt.Errorf("forbidden fail2ban section in %s:%d: %s", norm, lineNo, line)
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			return fmt.Errorf("invalid line in %s:%d", norm, lineNo)
		}
		k := strings.ToLower(strings.TrimSpace(line[:eq]))
		v := strings.TrimSpace(line[eq+1:])
		if !f2bSafeKeys[k] {
			return fmt.Errorf("forbidden fail2ban directive in %s:%d: %s", norm, lineNo, k)
		}
		if !f2bSafeValRe.MatchString(v) || strings.Contains(v, "$(") || strings.Contains(v, "`") {
			return fmt.Errorf("unsafe fail2ban value in %s:%d: %s", norm, lineNo, k)
		}
	}
	return sc.Err()
}

// ValidateArchive performs full C1 + C2 static and content inspection on a .tar.gz backup archive.
func ValidateArchive(archivePath string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("corrupt gzip stream: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("corrupt tar stream: %w", err)
		}
		raw := hdr.Name
		if raw == "" || hasCtrl(raw) {
			return fmt.Errorf("empty or control-char path in archive: %q", raw)
		}
		if strings.Contains(raw, "//") || strings.Contains(raw, "/./") || raw == "." || strings.HasPrefix(raw, "./") || strings.HasSuffix(raw, "/.") {
			return fmt.Errorf("non-canonical path in archive: %s", raw)
		}
		if (hdr.Mode & 0o7000) != 0 {
			return fmt.Errorf("special permission bits (SUID/SGID/sticky) forbidden: %s (%o)", raw, hdr.Mode)
		}
		norm := strings.TrimPrefix(raw, "/")
		if hdr.Typeflag == tar.TypeDir {
			norm = strings.TrimSuffix(norm, "/")
		}
		if norm == "" || strings.HasPrefix(norm, "/") {
			return fmt.Errorf("illegal leading slash or empty path: %s", raw)
		}
		for _, p := range strings.Split(norm, "/") {
			if p == "" || p == "." || p == ".." || strings.Contains(p, "..") {
				return fmt.Errorf("path traversal component forbidden: %s", raw)
			}
		}

		switch hdr.Typeflag {
		case tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
			return fmt.Errorf("unsafe archive member type (hardlink/device/fifo): %s", raw)
		case tar.TypeSymlink:
			dst := hdr.Linkname
			if dst == "" || hasCtrl(dst) || strings.Contains(dst, "//") || strings.Contains(dst, "/./") || strings.HasPrefix(dst, "/") {
				return fmt.Errorf("unsafe symlink target: %s -> %s", raw, dst)
			}
			if norm == "etc/nowhere/certs/active" && nowhereCertGeneration.MatchString(dst) {
				continue
			}
			if !symSrcRe.MatchString(norm) {
				return fmt.Errorf("disallowed symlink source path: %s", raw)
			}
			if !symDstRe.MatchString(dst) {
				return fmt.Errorf("disallowed symlink target path: %s -> %s", raw, dst)
			}
			tparts := strings.Split(dst, "/")
			if len(tparts) != 5 {
				return fmt.Errorf("traversal in symlink target: %s -> %s", raw, dst)
			}
			for _, p := range tparts[3:] {
				if p == "" || p == "." || p == ".." || strings.Contains(p, "..") {
					return fmt.Errorf("traversal in symlink target: %s -> %s", raw, dst)
				}
			}
			continue
		case tar.TypeDir:
			if !matchesAny(norm, allowedDirs) {
				return fmt.Errorf("disallowed directory in archive: %s", raw)
			}
			continue
		case tar.TypeReg:
			// proceed to file allowlist + content validation
		default:
			return fmt.Errorf("unsupported tar member type %q: %s", hdr.Typeflag, raw)
		}

		if strings.HasSuffix(norm, ".sh") || norm == "etc/nowhere/cert-sync.sh" || strings.HasPrefix(norm, "etc/letsencrypt/renewal-hooks") {
			return fmt.Errorf("executable script or renewal-hook forbidden in archive: %s", raw)
		}
		if !matchesAny(norm, allowedFiles) {
			return fmt.Errorf("disallowed file path in archive: %s", raw)
		}
		if hdr.Size > maxMemberBytes {
			return fmt.Errorf("archive member too large (%d bytes): %s", hdr.Size, raw)
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxMemberBytes+1))
		if err != nil {
			return err
		}
		if len(data) > maxMemberBytes {
			return fmt.Errorf("archive member exceeds size limit: %s", raw)
		}

		switch {
		case strings.HasSuffix(norm, ".env"):
			if _, err := config.ParseEnvBytes(data, nil); err != nil {
				return fmt.Errorf("unsafe env file %s: %w", norm, err)
			}
		case norm == "etc/fail2ban/jail.d/adam-sshd.local":
			if err := validateF2BJail(norm, data); err != nil {
				return err
			}
		case strings.HasPrefix(norm, "etc/letsencrypt/renewal/") && strings.HasSuffix(norm, ".conf"):
			sc := bufio.NewScanner(bytes.NewReader(data))
			lineNo := 0
			for sc.Scan() {
				lineNo++
				if renewalHookRe.MatchString(sc.Text()) {
					return fmt.Errorf("forbidden renewal hook directive in %s:%d", norm, lineNo)
				}
			}
		case norm == "etc/cloudflare/credentials.ini":
			if !utf8.Valid(data) {
				return fmt.Errorf("invalid utf-8 in %s", norm)
			}
			sc := bufio.NewScanner(bytes.NewReader(data))
			lineNo := 0
			for sc.Scan() {
				lineNo++
				line := strings.TrimSpace(sc.Text())
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if !cfCredRe.MatchString(line) {
					return fmt.Errorf("invalid cloudflare credentials line in %s:%d", norm, lineNo)
				}
			}
		case norm == "etc/adam/lang":
			v := strings.ToLower(strings.TrimSpace(string(data)))
			if v != "zh" && v != "en" {
				return fmt.Errorf("invalid lang value %q", v)
			}
		case norm == "etc/nowhere/role":
			v := strings.ToLower(strings.TrimSpace(string(data)))
			if v != "portal" && v != "egress" {
				return fmt.Errorf("invalid role value %q", v)
			}
		}
	}
	return nil
}

// ExtractValidated validates archivePath first, then safely extracts into rootDir without SUID/SGID/sticky bits.
func ExtractValidated(archivePath, rootDir string) error {
	if err := ValidateArchive(archivePath); err != nil {
		return err
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()

	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(hdr.Name, "/")
		rel = strings.TrimSuffix(rel, "/")
		dst := filepath.Join(absRoot, filepath.FromSlash(rel))
		if !strings.HasPrefix(dst, absRoot+string(os.PathSeparator)) && dst != absRoot {
			return fmt.Errorf("escape outside target root: %s", dst)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dst, 0o750); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
				return err
			}
			_ = os.Remove(dst)
			if err := os.Symlink(hdr.Linkname, dst); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
				return err
			}
			mode := os.FileMode(0o600)
			if strings.HasSuffix(rel, ".conf") || strings.HasSuffix(rel, ".pem") || strings.HasSuffix(rel, ".local") {
				mode = 0o640
			}
			data, err := io.ReadAll(io.LimitReader(tr, maxMemberBytes))
			if err != nil {
				return err
			}
			if err := os.WriteFile(dst, data, mode); err != nil {
				return err
			}
		}
	}
	return nil
}

// EncryptFile encrypts srcPath to dstPath using OpenSSL-interoperable AES-256-CBC + PBKDF2-HMAC-SHA256 (600,000 iters).
func EncryptFile(srcPath, dstPath, passphrase string) error {
	plain, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	salt := make([]byte, 8)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	dk, err := pbkdf2.Key(sha256.New, passphrase, salt, pbkdf2Iter, 48)
	if err != nil {
		return err
	}
	key, iv := dk[:32], dk[32:48]
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	padLen := aes.BlockSize - (len(plain) % aes.BlockSize)
	padded := make([]byte, len(plain)+padLen)
	copy(padded, plain)
	for i := len(plain); i < len(padded); i++ {
		padded[i] = byte(padLen)
	}
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, padded)

	out := make([]byte, 0, len(opensslMagic)+len(salt)+len(ciphertext))
	out = append(out, []byte(opensslMagic)...)
	out = append(out, salt...)
	out = append(out, ciphertext...)
	return os.WriteFile(dstPath, out, 0o600)
}

// DecryptFile decrypts an OpenSSL-compatible AES-256-CBC PBKDF2-HMAC-SHA256 (600,000 iters) file.
func DecryptFile(srcPath, dstPath, passphrase string) error {
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return err
	}
	if len(raw) < 16+aes.BlockSize || string(raw[:8]) != opensslMagic {
		return fmt.Errorf("not an OpenSSL Salted__ encrypted file")
	}
	salt := raw[8:16]
	ciphertext := raw[16:]
	if len(ciphertext)%aes.BlockSize != 0 {
		return fmt.Errorf("invalid ciphertext block alignment")
	}
	dk, err := pbkdf2.Key(sha256.New, passphrase, salt, pbkdf2Iter, 48)
	if err != nil {
		return err
	}
	key, iv := dk[:32], dk[32:48]
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	plain := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ciphertext)
	padLen := int(plain[len(plain)-1])
	if padLen < 1 || padLen > aes.BlockSize || padLen > len(plain) {
		return fmt.Errorf("decryption failed (bad passphrase or corrupt padding)")
	}
	for i := len(plain) - padLen; i < len(plain); i++ {
		if int(plain[i]) != padLen {
			return fmt.Errorf("decryption failed (bad passphrase or corrupt padding)")
		}
	}
	return os.WriteFile(dstPath, plain[:len(plain)-padLen], 0o600)
}

// IsEncryptedFile checks whether path begins with the OpenSSL "Salted__" header.
func IsEncryptedFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, 8)
	n, err := io.ReadFull(f, buf)
	return err == nil && n == 8 && string(buf) == opensslMagic
}
