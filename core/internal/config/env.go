package config

import (
	"bufio"
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var (
	EnvKeyRe    = regexp.MustCompile(`^[A-Z][A-Z0-9_]+$`)
	DomainRe    = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	HexKey32Re  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	SafeHostRe  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
	EmailRe     = regexp.MustCompile(`^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$`)
	MaxEnvBytes = 1024 * 1024
)

// ValidateDoubleQuotedInner enforces the exact non-executable double-quoted
// value invariant from v8.8 nowhere_env_safe / _restore_validate_archive.
func ValidateDoubleQuotedInner(inner string) bool {
	for i := 0; i < len(inner); {
		c := inner[i]
		if c == '\\' {
			if i+1 >= len(inner) {
				return false
			}
			nxt := inner[i+1]
			if nxt == '\\' || nxt == '"' || nxt == '$' || nxt == '`' {
				i += 2
				continue
			}
			return false
		}
		if c == '$' || c == '`' || c == '"' {
			return false
		}
		if c < 32 && c != '\t' {
			return false
		}
		i++
	}
	return true
}

func unescapeDQ(inner string) string {
	var b strings.Builder
	b.Grow(len(inner))
	for i := 0; i < len(inner); i++ {
		if inner[i] == '\\' && i+1 < len(inner) {
			i++
			b.WriteByte(inner[i])
			continue
		}
		b.WriteByte(inner[i])
	}
	return b.String()
}

// EscapeDQ escapes a value for safe storage in double-quoted .env files and strips control chars.
func EscapeDQ(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 32 || c == 127 {
			continue
		}
		if c == '\\' || c == '"' || c == '$' || c == '`' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	return b.String()
}

// ParseEnvBytes parses and strictly validates a Bash-compatible .env file without shell execution.
// If allowedKeys is non-nil, only keys in allowedKeys are permitted.
func ParseEnvBytes(data []byte, allowedKeys map[string]bool) (map[string]string, error) {
	if len(data) > MaxEnvBytes || bytes.IndexByte(data, 0) >= 0 {
		return nil, fmt.Errorf("invalid env file (binary or oversized)")
	}
	out := make(map[string]string)
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), MaxEnvBytes)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("invalid env syntax at line %d", lineNo)
		}
		k := line[:eq]
		rest := line[eq+1:]
		if !EnvKeyRe.MatchString(k) {
			return nil, fmt.Errorf("invalid env key %q at line %d", k, lineNo)
		}
		if allowedKeys != nil && !allowedKeys[k] {
			return nil, fmt.Errorf("disallowed env key %q at line %d", k, lineNo)
		}
		if len(rest) < 2 || rest[0] != '"' || rest[len(rest)-1] != '"' {
			return nil, fmt.Errorf("env value must be double-quoted at line %d (%s)", lineNo, k)
		}
		inner := rest[1 : len(rest)-1]
		if !ValidateDoubleQuotedInner(inner) {
			return nil, fmt.Errorf("unsafe shell metacharacter at line %d (%s)", lineNo, k)
		}
		out[k] = unescapeDQ(inner)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ParseSafeEnvFile refuses symlinks and strictly parses an .env file on disk.
func ParseSafeEnvFile(path string, allowedKeys map[string]bool) (map[string]string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular or symlink env file: %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseEnvBytes(data, allowedKeys)
}

// ParseProfileBytes parses a declarative apply profile without shell execution,
// accepting both double-quoted KEY="VALUE" and safe unquoted KEY=VALUE (matching Bash _apply_parse_profile).
func ParseProfileBytes(data []byte, allowedKeys map[string]bool) (map[string]string, error) {
	if len(data) > MaxEnvBytes || bytes.IndexByte(data, 0) >= 0 {
		return nil, fmt.Errorf("invalid profile file (binary or oversized)")
	}
	out := make(map[string]string)
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), MaxEnvBytes)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			return nil, fmt.Errorf("invalid profile syntax at line %d", lineNo)
		}
		k := line[:eq]
		rest := line[eq+1:]
		if !EnvKeyRe.MatchString(k) {
			return nil, fmt.Errorf("invalid profile key %q at line %d", k, lineNo)
		}
		if allowedKeys != nil && !allowedKeys[k] {
			return nil, fmt.Errorf("disallowed profile key %q at line %d", k, lineNo)
		}
		var val string
		if len(rest) >= 2 && rest[0] == '"' && rest[len(rest)-1] == '"' {
			inner := rest[1 : len(rest)-1]
			if !ValidateDoubleQuotedInner(inner) {
				return nil, fmt.Errorf("unsafe shell metacharacter at line %d (%s)", lineNo, k)
			}
			val = unescapeDQ(inner)
		} else {
			if strings.ContainsAny(rest, "$`;|&<>\"'\\") {
				return nil, fmt.Errorf("unsafe shell metacharacter at line %d (%s)", lineNo, k)
			}
			for i := 0; i < len(rest); i++ {
				if rest[i] < 32 || rest[i] == 127 {
					return nil, fmt.Errorf("invalid control character at line %d (%s)", lineNo, k)
				}
			}
			val = rest
		}
		out[k] = val
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ParseSafeProfileFile refuses symlinks and safely parses a declarative apply profile on disk.
func ParseSafeProfileFile(path string, allowedKeys map[string]bool) (map[string]string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular or symlink profile file: %s", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseProfileBytes(data, allowedKeys)
}

// WriteSafeEnvAtomic writes key/value pairs sorted deterministically with strict permissions.
func WriteSafeEnvAtomic(path string, kv map[string]string, dirMode, fileMode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return err
	}
	keys := make([]string, 0, len(kv))
	for k := range kv {
		if !EnvKeyRe.MatchString(k) {
			return fmt.Errorf("invalid env key %q", k)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var buf bytes.Buffer
	for _, k := range keys {
		fmt.Fprintf(&buf, "%s=\"%s\"\n", k, EscapeDQ(kv[k]))
	}
	tmp, err := os.CreateTemp(dir, ".env.*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(fileMode); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func IsValidDomain(d string) bool {
	d = strings.ToLower(strings.TrimSpace(d))
	return len(d) <= 253 && DomainRe.MatchString(d)
}

func IsValidKey(k string) bool {
	return HexKey32Re.MatchString(k)
}

func IsSafeHost(h string) bool {
	if h == "" || strings.HasPrefix(h, "-") || len(h) > 253 {
		return false
	}
	if strings.ContainsAny(h, "[]:") {
		inner, bracketed := strings.CutPrefix(h, "[")
		if bracketed {
			var closed bool
			inner, closed = strings.CutSuffix(inner, "]")
			if !closed {
				return false
			}
		}
		addr, err := netip.ParseAddr(inner)
		return err == nil && addr.Is6() && addr.Zone() == ""
	}
	labels := strings.Split(h, ".")
	if len(labels) == 4 && strings.Trim(h, "0123456789.") == "" {
		addr, err := netip.ParseAddr(h)
		return err == nil && addr.Is4()
	}
	return SafeHostRe.MatchString(h)
}

func IsValidEmail(e string) bool {
	return EmailRe.MatchString(strings.TrimSpace(e))
}
