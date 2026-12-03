package snell

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
)

type Config struct {
	Port        int
	PSK         string
	Mode        string
	DNS         string
	GeneratePSK bool
}

var pskPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{12,255}$`)
var iniKey = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func ReadConfig(path string) (Config, error) {
	values, err := config.ReadINI(path)
	if err != nil {
		return Config{}, err
	}
	address, _, _ := strings.Cut(values["listen"], ",")
	i := strings.LastIndexByte(address, ':')
	p, err := strconv.Atoi(strings.TrimSpace(address[i+1:]))
	if i < 0 || err != nil || p < 1 || p > 65535 {
		return Config{}, fmt.Errorf("invalid Snell listen port")
	}
	return Config{Port: p, PSK: values["psk"], Mode: defaultValue(values["mode"], "default"),
		DNS: defaultValue(values["dns-ip-preference"], "default")}, nil
}

func encodeConfig(path string, next Config) ([]byte, error) {
	fields, err := config.ReadINI(path)
	if os.IsNotExist(err) {
		fields = make(map[string]string)
	} else if err != nil {
		return nil, err
	}
	if next.Port > 0 {
		if next.Port > 65535 {
			return nil, fmt.Errorf("invalid Snell port")
		}
		value := fmt.Sprintf("0.0.0.0:%d", next.Port)
		if ipv6, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6"); err == nil && strings.TrimSpace(string(ipv6)) == "0" {
			value += fmt.Sprintf(",[::]:%d", next.Port)
		}
		fields["listen"] = value
	}
	if fields["listen"] == "" {
		return nil, fmt.Errorf("Snell listen port is required")
	}
	psk := next.PSK
	if next.GeneratePSK || (psk == "" && fields["psk"] == "") {
		psk, err = NewPSK()
		if err != nil {
			return nil, err
		}
	}
	if psk != "" {
		if !ValidPSK(psk) {
			return nil, fmt.Errorf("Snell PSK must use 12–255 letters, digits, underscores or hyphens")
		}
		fields["psk"] = psk
	}
	if next.Mode != "" {
		if !slices.Contains([]string{"default", "unshaped", "unsafe-raw"}, next.Mode) {
			return nil, fmt.Errorf("invalid Snell mode")
		}
		fields["mode"] = next.Mode
	}
	if next.DNS != "" {
		if !slices.Contains([]string{"default", "prefer-ipv4", "prefer-ipv6", "ipv4-only", "ipv6-only"}, next.DNS) {
			return nil, fmt.Errorf("invalid Snell DNS preference")
		}
		fields["dns-ip-preference"] = next.DNS
	}
	fields["mode"] = defaultValue(fields["mode"], "default")
	fields["dns-ip-preference"] = defaultValue(fields["dns-ip-preference"], "default")

	keys := make([]string, 0, len(fields))
	for key, value := range fields {
		if !iniKey.MatchString(key) || strings.ContainsAny(value, "\r\n\x00") {
			return nil, fmt.Errorf("invalid Snell configuration field")
		}
		keys = append(keys, key)
	}
	slices.Sort(keys)
	var buf strings.Builder
	buf.WriteString("[snell-server]\n")
	for _, key := range keys {
		fmt.Fprintf(&buf, "%s = %s\n", key, fields[key])
	}
	return []byte(buf.String()), nil
}

func ValidPSK(psk string) bool { return pskPattern.MatchString(psk) }

func NewPSK() (string, error) {
	const base = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	n, err := rand.Int(rand.Reader, big.NewInt(17))
	if err != nil {
		return "", err
	}
	out := make([]byte, 32+n.Int64())
	for i := range out {
		alphabet := base
		if i > 0 && i < len(out)-1 {
			alphabet += "_-"
		}
		index, err := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if err != nil {
			return "", err
		}
		out[i] = alphabet[index.Int64()]
	}
	return string(out), nil
}

func defaultValue(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
