package config

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
)

const MaintenancePath = "/etc/adam/maintain.env"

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

// ParseEnvBytes strictly parses persisted, double-quoted assignments without evaluating them.
func ParseEnvBytes(data []byte, allowedKeys map[string]bool) (map[string]string, error) {
	return parseAssignments(data, allowedKeys, false)
}

// ParseProfileBytes accepts both KEY="VALUE" and safe unquoted KEY=VALUE profiles.
func ParseProfileBytes(data []byte, allowedKeys map[string]bool) (map[string]string, error) {
	return parseAssignments(data, allowedKeys, true)
}

func parseAssignments(data []byte, allowedKeys map[string]bool, profile bool) (map[string]string, error) {
	if len(data) > MaxEnvBytes || bytes.IndexByte(data, 0) >= 0 {
		return nil, fmt.Errorf("invalid assignment file (binary or oversized)")
	}
	values := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), MaxEnvBytes)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, raw, ok := strings.Cut(line, "=")
		if !ok || !EnvKeyRe.MatchString(key) {
			return nil, fmt.Errorf("invalid assignment at line %d", lineNumber)
		}
		if allowedKeys != nil && !allowedKeys[key] {
			return nil, fmt.Errorf("disallowed key %q at line %d", key, lineNumber)
		}
		quoted := len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"'
		if quoted {
			raw = raw[1 : len(raw)-1]
		}
		if profile {
			if !SafeProfileValue(raw) || (!quoted && strings.ContainsRune(raw, '\'')) {
				return nil, fmt.Errorf("unsafe profile value at line %d (%s)", lineNumber, key)
			}
			values[key] = raw
			continue
		}
		if !quoted {
			return nil, fmt.Errorf("env value must be double-quoted at line %d (%s)", lineNumber, key)
		}
		if !ValidateDoubleQuotedInner(raw) {
			return nil, fmt.Errorf("unsafe env value at line %d (%s)", lineNumber, key)
		}
		values[key] = unescapeDQ(raw)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return values, nil
}

// SafeProfileValue checks a literal apply value from a profile or the environment.
func SafeProfileValue(value string) bool {
	if strings.ContainsAny(value, "$`;|&<>\"\\") {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 32 || value[i] == 127 {
			return false
		}
	}
	return true
}

// ParseSafeEnvFile reads a regular .env file without following a symlink.
func ParseSafeEnvFile(path string, allowedKeys map[string]bool) (map[string]string, error) {
	data, err := readAssignments(path)
	if err != nil {
		return nil, err
	}
	return ParseEnvBytes(data, allowedKeys)
}

// ParseSafeProfileFile reads a regular apply profile without following a symlink.
func ParseSafeProfileFile(path string, allowedKeys map[string]bool) (map[string]string, error) {
	data, err := readAssignments(path)
	if err != nil {
		return nil, err
	}
	return ParseProfileBytes(data, allowedKeys)
}

func readAssignments(path string) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !stat.Mode().IsRegular() || stat.Size() > int64(MaxEnvBytes) {
		return nil, fmt.Errorf("invalid assignment file: %s", path)
	}
	return io.ReadAll(io.LimitReader(file, int64(MaxEnvBytes)+1))
}

// WriteSafeEnvAtomic writes key/value pairs sorted deterministically with strict permissions.
func WriteSafeEnvAtomic(path string, kv map[string]string, dirMode, fileMode os.FileMode) error {
	data, err := RenderSafeEnv(kv)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return err
	}
	return WriteAtomic(path, data, fileMode)
}

func RenderSafeEnv(kv map[string]string) ([]byte, error) {
	keys := make([]string, 0, len(kv))
	for k := range kv {
		if !EnvKeyRe.MatchString(k) {
			return nil, fmt.Errorf("invalid env key %q", k)
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var buf bytes.Buffer
	for _, k := range keys {
		fmt.Fprintf(&buf, "%s=\"%s\"\n", k, EscapeDQ(kv[k]))
	}
	return buf.Bytes(), nil
}

// WriteAtomic publishes data with the requested permissions via a same-directory rename.
func WriteAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".adam-write-*")
	if err != nil {
		return err
	}
	defer tmp.Close()
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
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
