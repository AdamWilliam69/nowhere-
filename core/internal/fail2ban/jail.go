package fail2ban

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/ports"
)

const jailFile = "/etc/fail2ban/jail.d/adam-sshd.local"

var jailName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

var duration = regexp.MustCompile(`^([1-9][0-9]*)([smhdw]?)$`)

type settings struct {
	BanTime  string
	FindTime string
	MaxRetry string
	IgnoreIP string
	Backend  string
}

func readSettings() (settings, error) {
	cfg := settings{BanTime: "30m", FindTime: "10m", MaxRetry: "5", IgnoreIP: "127.0.0.1/8 ::1"}
	info, err := os.Lstat(jailFile)
	if os.IsNotExist(err) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	if !info.Mode().IsRegular() || info.Size() > 65536 {
		return cfg, fmt.Errorf("invalid managed Fail2ban jail file")
	}
	data, err := os.ReadFile(jailFile)
	if err != nil {
		return cfg, err
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		key, value, ok := strings.Cut(line, "=")
		value = strings.TrimSpace(value)
		if !ok || value == "" {
			continue
		}
		switch strings.TrimSpace(key) {
		case "bantime":
			cfg.BanTime = value
		case "findtime":
			cfg.FindTime = value
		case "maxretry":
			cfg.MaxRetry = value
		case "ignoreip":
			cfg.IgnoreIP = value
		case "backend":
			cfg.Backend = value
		}
	}
	return cfg, nil
}

func NormalizeBanTime(input string) (string, error) {
	input = strings.Join(strings.Fields(input), "")
	if input == "-1" {
		return input, nil
	}
	match := duration.FindStringSubmatch(input)
	if len(match) == 0 {
		return "", fmt.Errorf("invalid ban duration %q", input)
	}
	if _, err := strconv.ParseUint(match[1], 10, 32); err != nil {
		return "", fmt.Errorf("invalid ban duration %q: %w", input, err)
	}
	if match[2] == "" {
		return input + "m", nil
	}
	return input, nil
}

func (m Manager) backend(ctx context.Context) string {
	if m.Control.Init != "systemd" {
		return "auto"
	}
	for _, log := range []string{"/var/log/auth.log", "/var/log/secure"} {
		if info, err := os.Stat(log); err == nil && info.Size() > 0 {
			if m.Control.Control(ctx, "is-active", "rsyslog") == nil ||
				m.Control.Control(ctx, "is-active", "syslog-ng") == nil ||
				m.Control.Control(ctx, "is-active", "systemd-journald") != nil {
				return "auto"
			}
		}
	}
	return "systemd"
}

func (m Manager) banAction(ctx context.Context) string {
	if m.Runner.Run(ctx, "iptables", "-L", "-n") == nil {
		return "iptables-multiport"
	}
	if _, err := os.Stat("/etc/fail2ban/action.d/nftables-multiport.conf"); err == nil {
		return "nftables-multiport"
	}
	return "nftables[type=multiport]"
}

func (m Manager) writeJail(ctx context.Context, cfg settings) error {
	if cfg.Backend == "" {
		cfg.Backend = m.backend(ctx)
	}
	switch cfg.Backend {
	case "auto", "systemd", "polling", "pyinotify", "gamin":
	default:
		return fmt.Errorf("unsupported Fail2ban backend %q", cfg.Backend)
	}
	if _, err := NormalizeBanTime(cfg.BanTime); err != nil {
		return err
	}
	if _, err := NormalizeBanTime(cfg.FindTime); err != nil || cfg.FindTime == "-1" {
		return fmt.Errorf("invalid Fail2ban findtime %q", cfg.FindTime)
	}
	if count, err := strconv.ParseUint(cfg.MaxRetry, 10, 32); err != nil || count == 0 {
		return fmt.Errorf("invalid Fail2ban maxretry %q", cfg.MaxRetry)
	}
	var ignore []string
	for _, item := range strings.Fields(cfg.IgnoreIP) {
		if _, err := netip.ParsePrefix(item); err != nil {
			if addr, err := netip.ParseAddr(item); err != nil || addr.Zone() != "" {
				return fmt.Errorf("invalid Fail2ban ignoreip entry %q", item)
			}
		}
		ignore = append(ignore, item)
	}
	sshPorts := ports.SSHPorts(ctx, "")
	var portNumbers []string
	for _, port := range sshPorts {
		portNumbers = append(portNumbers, strconv.Itoa(port))
	}
	if len(portNumbers) == 0 {
		portNumbers = []string{"22"}
	}
	text := fmt.Sprintf(`# Managed by Adam.
[sshd]
enabled = true
port = %s
backend = %s
banaction = %s
bantime = %s
findtime = %s
maxretry = %s
ignoreip = %s
`, strings.Join(portNumbers, ","), cfg.Backend, m.banAction(ctx), cfg.BanTime, cfg.FindTime, cfg.MaxRetry, strings.Join(ignore, " "))
	return publishJail([]byte(text))
}

func publishJail(contents []byte) error {
	if err := os.MkdirAll(filepath.Dir(jailFile), 0o755); err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(jailFile), ".adam-sshd-*")
	if err != nil {
		return err
	}
	defer file.Close()
	defer os.Remove(file.Name())
	if _, err := file.Write(contents); err != nil {
		return err
	}
	if err := file.Chmod(0o644); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), jailFile)
}
