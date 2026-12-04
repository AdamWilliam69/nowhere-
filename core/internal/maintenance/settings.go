package maintenance

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/xray"
)

type Preference struct {
	Name      string
	Label     string
	path      string
	key       string
	defaultOn bool
	binary    string
}

var Preferences = []Preference{
	{"watchdog", "保活巡检（每 5 分钟；服务异常先重启，失败自动二段修复）", StatePath, "MAINT_WATCHDOG", true, ""},
	{"script", "管理脚本自动从仓库拉取更新（每日）", StatePath, "MAINT_SCRIPT_AUTO", false, ""},
	{"snell", "Snell", "/etc/snell/adam-snell.env", "SNELL_AUTO_UPDATE", false, "/usr/local/bin/snell-server"},
	{"xray", "Xray", xray.StatePath, "XRAY_AUTO_UPDATE", false, "/opt/adam-xray/xray"},
	{"nowhere", "Nowhere 跟随官方发布自动更新（仅 NW3 同代）", StatePath, "MAINT_NOWHERE_AUTO", false, ""},
	{"realm", "Realm 跟随官方发布自动更新", StatePath, "MAINT_REALM_AUTO", false, ""},
	{"caddy", "Caddy 跟随官方发布自动更新", StatePath, "MAINT_CADDY_AUTO", false, ""},
	{"restart", "每日定时重启 Snell / Xray / Nowhere / Realm（随每日维护执行）", StatePath, "MAINT_DAILY_RESTART", false, ""},
	{"tunnel", "cloudflared 跟随官方发布自动更新", StatePath, "MAINT_CF_TUNNEL_AUTO", false, ""},
	{"strict-sha", "脚本自更新强制 SHA-256 校验（推荐开启）", StatePath, "MAINT_SCRIPT_STRICT_SHA", true, ""},
}

func (p Preference) enabled(value string) bool {
	if p.defaultOn {
		return value != "0"
	}
	return value == "1"
}

func (p Preference) Enabled() (bool, error) {
	values, err := readSettingsFile(p.path)
	return p.enabled(values[p.key]), err
}

func (m Manager) SetPreference(ctx context.Context, p Preference, action string) (bool, error) {
	var lease maintenanceLease
	if err := lease.take(ctx, 30*time.Second); err != nil {
		return false, err
	}
	defer lease.close()
	if p.binary != "" {
		if info, err := os.Stat(p.binary); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			return false, fmt.Errorf("%s is not installed", p.Name)
		}
	}
	values, err := readSettingsFile(p.path)
	if err != nil {
		return false, err
	}
	original := values[p.key]
	previous := p.enabled(original)
	next := previous
	switch action {
	case "on":
		next = true
	case "off":
		next = false
	case "toggle":
		next = !previous
	default:
		return false, fmt.Errorf("expected on, off, or toggle")
	}
	if next == previous {
		return next, nil
	}
	values[p.key] = "0"
	if next {
		values[p.key] = "1"
	}
	if err := writeSettingsFile(p.path, values); err != nil {
		return previous, err
	}
	if p.Name == "strict-sha" || (p.binary != "" && !next) {
		return next, nil
	}
	watchdog, err := WatchdogEnabled()
	if err == nil {
		err = m.Timers.Install(ctx, watchdog)
	}
	if err == nil {
		return next, nil
	}
	if original == "" {
		delete(values, p.key)
	} else {
		values[p.key] = original
	}
	restore := writeSettingsFile(p.path, values)
	if p.Name == "watchdog" {
		restore = errors.Join(restore, m.Timers.Install(ctx, previous))
	}
	return previous, errors.Join(err, restore)
}

func readSettingsFile(path string) (map[string]string, error) {
	values, err := config.ParseSafeEnvFile(path, nil)
	if os.IsNotExist(err) {
		return map[string]string{}, nil
	}
	return values, err
}

func writeSettingsFile(path string, values map[string]string) error {
	dir, err := os.Lstat(filepath.Dir(path))
	if err == nil && !dir.IsDir() {
		return fmt.Errorf("settings directory must be a regular directory")
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	mode := os.FileMode(0o750)
	if filepath.Dir(path) == "/etc/adam" {
		mode = 0o755
	}
	return config.WriteSafeEnvAtomic(path, values, mode, 0o600)
}

func GitHubTokenConfigured() (source string, length int, err error) {
	values, err := readSettingsFile(StatePath)
	if err != nil {
		return "", 0, err
	}
	if token := os.Getenv("GITHUB_TOKEN"); netdl.ValidGitHubToken(token) {
		return "environment", len(token), nil
	}
	if token := values["GITHUB_TOKEN"]; netdl.ValidGitHubToken(token) {
		return "saved", len(token), nil
	}
	return "", 0, nil
}

func SaveGitHubToken(ctx context.Context, token string) error {
	if token != "" && !netdl.ValidGitHubToken(token) {
		return fmt.Errorf("invalid GitHub token format")
	}
	var lease maintenanceLease
	if err := lease.take(ctx, 30*time.Second); err != nil {
		return err
	}
	defer lease.close()
	values, err := readSettingsFile(StatePath)
	if err != nil {
		return err
	}
	if token == "" {
		delete(values, "GITHUB_TOKEN")
	} else {
		values["GITHUB_TOKEN"] = token
	}
	return writeSettingsFile(StatePath, values)
}

// AskScriptUpdates records the answer to the one-time installer prompt.
func (m Manager) AskScriptUpdates(ctx context.Context, confirm func() (bool, error)) error {
	values, err := readSettingsFile(StatePath)
	if err != nil || values["MAINT_SCRIPT_ASKED"] == "1" || values["MAINT_SCRIPT_AUTO"] != "" {
		return err
	}
	enabled, err := confirm()
	if err != nil {
		return err
	}
	var lease maintenanceLease
	if err := lease.take(ctx, 30*time.Second); err != nil {
		return err
	}
	defer lease.close()
	values, err = readSettingsFile(StatePath)
	if err != nil || values["MAINT_SCRIPT_ASKED"] == "1" || values["MAINT_SCRIPT_AUTO"] != "" {
		return err
	}
	values["MAINT_SCRIPT_ASKED"] = "1"
	values["MAINT_SCRIPT_AUTO"] = "0"
	if enabled {
		values["MAINT_SCRIPT_AUTO"] = "1"
	}
	return writeSettingsFile(StatePath, values)
}
