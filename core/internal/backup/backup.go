package backup

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/siyep/nowhere-/core/internal/config"
)

const (
	maxMemberBytes  = 16 << 20
	maxArchiveBytes = 512 << 20
	maxMembers      = 20000
)

var (
	nowhereCertGeneration = regexp.MustCompile(`^\.pair\.[A-Za-z0-9]{6}$`)
	symSrcRe              = regexp.MustCompile(`^etc/letsencrypt/live/[A-Za-z0-9._-]+/(fullchain|privkey|cert|chain)\.pem$`)
	symDstRe              = regexp.MustCompile(`^\.\./\.\./archive/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.pem$`)

	allowedDirs = []*regexp.Regexp{
		regexp.MustCompile(`^etc/nowhere(/certs(/\.pair\.[A-Za-z0-9]{6})?)?$`),
		regexp.MustCompile(`^etc/snell(/ports)?$`),
		regexp.MustCompile(`^etc/adam-xray(/(conf\.d|nodes|fwd|forward|certs(/[A-Za-z0-9._-]+)?))?$`),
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
		regexp.MustCompile(`^etc/nowhere/(nowhere\.env|egress\.env|role|version\.txt|prev-version\.txt|version\.previous\.txt|tls-pin\.txt|config\.txt|egress-config\.txt|\.install-draft\.env)$`),
		regexp.MustCompile(`^etc/nowhere/certs/(\.pair\.[A-Za-z0-9]{6}/)?[A-Za-z0-9._-]+\.pem$`),
		regexp.MustCompile(`^etc/snell/(snell-server\.conf|adam-snell\.env|version\.txt)$`),
		regexp.MustCompile(`^etc/snell/ports/[0-9]+\.conf$`),
		regexp.MustCompile(`^etc/adam-xray/(config\.json|state\.env|adam-xray\.env|[A-Za-z0-9._-]+\.json)$`),
		regexp.MustCompile(`^etc/adam-xray/conf\.d/[A-Za-z0-9._-]+\.json$`),
		regexp.MustCompile(`^etc/adam-xray/(nodes|fwd|forward)/[A-Za-z0-9._-]+\.env$`),
		regexp.MustCompile(`^etc/adam-xray/certs/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\.pem$`),
		regexp.MustCompile(`^etc/adam-realm/(config\.toml|state\.env|version\.txt)$`),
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
	f, err := openArchiveFile(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	return inspectArchive(f, nil)
}

type archiveVisitor func(*tar.Header, string, []byte) error

// inspectArchive checks names, types and contents before exposing an entry to the visitor.
func inspectArchive(input io.Reader, visit archiveVisitor) error {
	gz, err := gzip.NewReader(input)
	if err != nil {
		return fmt.Errorf("corrupt gzip stream: %w", err)
	}
	defer gz.Close()
	limited := &io.LimitedReader{R: gz, N: maxArchiveBytes + 1}
	reader := tar.NewReader(limited)
	seen := make(map[string]bool)
	for {
		hdr, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("corrupt tar stream: %w", err)
		}
		norm, err := inspectHeader(hdr)
		if err != nil {
			return err
		}
		if len(seen) >= maxMembers || seen[norm] {
			return fmt.Errorf("duplicate entry or too many entries: %s", norm)
		}
		seen[norm] = true
		var data []byte
		if hdr.Typeflag == tar.TypeReg {
			data, err = io.ReadAll(reader)
			if err != nil {
				return err
			}
			if err := inspectPayload(norm, data); err != nil {
				return err
			}
		}
		if visit != nil {
			if err := visit(hdr, norm, data); err != nil {
				return err
			}
		}
	}
	// Consume tar padding and check gzip CRC before accepting the archive.
	if _, err := io.Copy(io.Discard, limited); err != nil {
		return fmt.Errorf("corrupt gzip stream: %w", err)
	}
	if limited.N <= 0 {
		return fmt.Errorf("archive exceeds %d uncompressed bytes", maxArchiveBytes)
	}
	return nil
}

func inspectHeader(hdr *tar.Header) (string, error) {
	raw := hdr.Name
	if raw == "" || hasCtrl(raw) {
		return "", fmt.Errorf("empty or control-char path in archive: %q", raw)
	}
	if strings.Contains(raw, "//") || strings.Contains(raw, "/./") || raw == "." || strings.HasPrefix(raw, "./") || strings.HasSuffix(raw, "/.") {
		return "", fmt.Errorf("non-canonical path in archive: %s", raw)
	}
	if (hdr.Mode & 0o7000) != 0 {
		return "", fmt.Errorf("special permission bits (SUID/SGID/sticky) forbidden: %s (%o)", raw, hdr.Mode)
	}
	norm := strings.TrimPrefix(raw, "/")
	if hdr.Typeflag == tar.TypeDir {
		norm = strings.TrimSuffix(norm, "/")
	}
	if norm == "" || strings.HasPrefix(norm, "/") {
		return "", fmt.Errorf("illegal leading slash or empty path: %s", raw)
	}
	for _, p := range strings.Split(norm, "/") {
		if p == "" || p == "." || p == ".." || strings.Contains(p, "..") {
			return "", fmt.Errorf("path traversal component forbidden: %s", raw)
		}
	}

	switch hdr.Typeflag {
	case tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo:
		return "", fmt.Errorf("unsafe archive member type (hardlink/device/fifo): %s", raw)
	case tar.TypeSymlink:
		dst := hdr.Linkname
		if dst == "" || hasCtrl(dst) || strings.Contains(dst, "//") || strings.Contains(dst, "/./") || strings.HasPrefix(dst, "/") {
			return "", fmt.Errorf("unsafe symlink target: %s -> %s", raw, dst)
		}
		if norm == "etc/nowhere/certs/active" && nowhereCertGeneration.MatchString(dst) {
			return norm, nil
		}
		if !symSrcRe.MatchString(norm) {
			return "", fmt.Errorf("disallowed symlink source path: %s", raw)
		}
		if !symDstRe.MatchString(dst) {
			return "", fmt.Errorf("disallowed symlink target path: %s -> %s", raw, dst)
		}
		tparts := strings.Split(dst, "/")
		if len(tparts) != 5 {
			return "", fmt.Errorf("traversal in symlink target: %s -> %s", raw, dst)
		}
		for _, p := range tparts[3:] {
			if p == "" || p == "." || p == ".." || strings.Contains(p, "..") {
				return "", fmt.Errorf("traversal in symlink target: %s -> %s", raw, dst)
			}
		}
		return norm, nil
	case tar.TypeDir:
		if !matchesAny(norm, allowedDirs) {
			return "", fmt.Errorf("disallowed directory in archive: %s", raw)
		}
		return norm, nil
	case tar.TypeReg:
		// proceed to file allowlist + content validation
	default:
		return "", fmt.Errorf("unsupported tar member type %q: %s", hdr.Typeflag, raw)
	}

	if strings.HasSuffix(norm, ".sh") || norm == "etc/nowhere/cert-sync.sh" || strings.HasPrefix(norm, "etc/letsencrypt/renewal-hooks") {
		return "", fmt.Errorf("executable script or renewal-hook forbidden in archive: %s", raw)
	}
	if !matchesAny(norm, allowedFiles) {
		return "", fmt.Errorf("disallowed file path in archive: %s", raw)
	}
	if hdr.Size > maxMemberBytes {
		return "", fmt.Errorf("archive member too large (%d bytes): %s", hdr.Size, raw)
	}
	return norm, nil
}

func inspectPayload(norm string, data []byte) error {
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
		if err := sc.Err(); err != nil {
			return err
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
		if err := sc.Err(); err != nil {
			return err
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
	return nil
}
