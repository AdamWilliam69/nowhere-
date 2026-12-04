package proxy

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

const (
	caddyBin      = "/usr/local/bin/caddy"
	caddyDir      = "/etc/adam-caddy"
	caddyFile     = caddyDir + "/Caddyfile"
	caddySites    = caddyDir + "/sites"
	caddyData     = "/var/lib/adam-caddy"
	caddyState    = caddyDir + "/adam-caddy.env"
	caddyUnit     = "adam-caddy"
	caddyRootMode = caddyDir + "/run-as-root"
)

var siteName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

type site struct {
	name, content string
	ports         []int
}

func RepairCaddy(ctx context.Context, control service.Controller) error {
	lease, err := acquireLock(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	return repairCaddyLocked(ctx, control)
}

func repairCaddyLocked(ctx context.Context, control service.Controller) error {
	if info, err := os.Stat(caddyBin); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("Caddy executable is missing")
	}
	if err := os.MkdirAll(caddySites, 0o750); err != nil {
		return err
	}
	if err := os.MkdirAll(caddyData, 0o700); err != nil {
		return err
	}
	for _, dir := range []string{caddyDir, caddySites, caddyData} {
		if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
			return fmt.Errorf("invalid Caddy directory %s", dir)
		}
	}
	sites, err := readSites()
	if err != nil {
		return err
	}
	if err := publishCaddyConfig(ctx, sites); err != nil {
		return err
	}
	name, gid := "root", 0
	if _, err := os.Stat(caddyRootMode); os.IsNotExist(err) {
		if group, err := service.EnsureSystemUser(ctx, caddyUnit); err == nil {
			name, gid = caddyUnit, group
		}
	}
	if err := setupCaddy(control.Init, name, gid); err != nil {
		return err
	}
	if control.Init == "none" {
		control.Report("无 init 环境，Caddy 配置已保存，服务未启动")
		return nil
	}
	if len(sites) == 0 {
		if control.Init == "systemd" {
			if err := control.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
				return err
			}
		}
		if control.Control(ctx, "is-enabled", caddyUnit) == nil || control.Control(ctx, "is-active", caddyUnit) == nil {
			if err := control.Control(ctx, "disable", caddyUnit); err != nil {
				return err
			}
		}
		control.Report("当前无已启用的 Caddy 站点，已完成权限与配置修复")
		return nil
	}
	startErr := activateCaddy(ctx, control, sites)
	if startErr == nil || name == "root" {
		return startErr
	}
	if err := setupCaddy(control.Init, "root", 0); err != nil {
		return errors.Join(startErr, err)
	}
	if err := activateCaddy(ctx, control, sites); err != nil {
		restore := setupCaddy(control.Init, name, gid)
		if restore == nil && control.Init == "systemd" {
			restore = control.Runner.Run(ctx, "systemctl", "daemon-reload")
		}
		return errors.Join(startErr, err, restore)
	}
	return config.WriteAtomic(caddyRootMode, nil, 0o600)
}

func readSites() ([]site, error) {
	dir, err := os.ReadDir(caddySites)
	if err != nil {
		return nil, err
	}
	var result []site
	for _, entry := range dir {
		if strings.HasSuffix(entry.Name(), ".caddy") && !entry.Type().IsRegular() {
			return nil, fmt.Errorf("Caddy fragment %s is not a regular file", entry.Name())
		}
		name, ok := strings.CutSuffix(entry.Name(), ".env")
		if !ok || !siteName.MatchString(name) || !entry.Type().IsRegular() {
			continue
		}
		data, err := config.ParseSafeEnvFile(filepath.Join(caddySites, entry.Name()), nil)
		if err != nil {
			return nil, err
		}
		if data["SITE_ENABLED"] != "1" {
			continue
		}
		item, err := renderSite(name, data)
		if err != nil {
			return nil, fmt.Errorf("Caddy site %s: %w", name, err)
		}
		result = append(result, item)
	}
	return result, nil
}

func renderSite(name string, cfg map[string]string) (site, error) {
	domain := strings.ToLower(strings.TrimSpace(cfg["SITE_DOMAIN"]))
	up := cfg["SITE_UPSTREAM"]
	if !config.IsValidDomain(domain) || !ValidUpstream(up) {
		return site{}, fmt.Errorf("invalid domain or upstream")
	}
	addr := domain
	endpoints := []int{80, 443}
	if cfg["SITE_MODE"] == "http" {
		value := cfg["SITE_PORT"]
		if value == "" {
			value = "80"
		}
		port, err := strconv.ParseUint(value, 10, 16)
		if err != nil || port == 0 {
			return site{}, fmt.Errorf("invalid HTTP port")
		}
		addr = fmt.Sprintf("http://%s:%d", domain, port)
		endpoints = []int{int(port)}
	}
	var text strings.Builder
	fmt.Fprintf(&text, "%s {\n\tencode zstd gzip\n\treverse_proxy %s {\n", addr, up)
	if cfg["SITE_MODE"] == "remote" {
		text.WriteString("\t\theader_up Host {upstream_hostport}\n")
	} else {
		text.WriteString("\t\tflush_interval -1\n")
	}
	text.WriteString("\t\theader_up X-Real-IP {remote_host}\n")
	if cfg["SITE_INSECURE"] == "1" {
		text.WriteString("\t\ttransport http {\n\t\t\ttls_insecure_skip_verify\n\t\t}\n")
	}
	text.WriteString("\t}\n}\n")
	return site{name, text.String(), endpoints}, nil
}

func ValidUpstream(raw string) bool {
	if strings.ContainsAny(raw, " \t\r\n{}#\x00\\\"'") {
		return false
	}
	address := raw
	required := true
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		_, address, _ = strings.Cut(raw, "://")
		required = false
	}
	u, err := url.Parse("//" + address)
	if err != nil || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || !config.IsSafeHost(u.Hostname()) {
		return false
	}
	if u.Port() == "" {
		return !required && !strings.HasSuffix(u.Host, ":")
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	return err == nil && port != 0
}

func publishCaddyConfig(ctx context.Context, sites []site) error {
	values, err := config.ParseSafeEnvFile(caddyState, nil)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	header := "{\n\tadmin off\n"
	if email := strings.TrimSpace(values["CADDY_EMAIL"]); config.IsValidEmail(email) {
		header += "\temail " + email + "\n"
	}
	header += "}\n\n"
	if len(sites) > 0 {
		folder, err := os.MkdirTemp("", "adam-caddy-validate-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(folder)
		var text strings.Builder
		text.WriteString(header)
		for _, site := range sites {
			text.WriteString(site.content + "\n")
		}
		file := filepath.Join(folder, "Caddyfile")
		if err := os.WriteFile(file, []byte(text.String()), 0o600); err != nil {
			return err
		}
		runner := execx.Runner{Env: []string{"XDG_DATA_HOME=" + folder, "XDG_CONFIG_HOME=" + folder}}
		if err := runner.Run(ctx, caddyBin, "validate", "--config", file, "--adapter", "caddyfile"); err != nil {
			return fmt.Errorf("validate Caddy configuration: %w", err)
		}
	}
	if err := config.WriteAtomic(caddyFile, []byte(header+"import "+caddySites+"/*.caddy\n"), 0o640); err != nil {
		return err
	}
	keep := make(map[string]bool)
	for _, item := range sites {
		name := item.name + ".caddy"
		keep[name] = true
		if err := config.WriteAtomic(filepath.Join(caddySites, name), []byte(item.content), 0o640); err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(caddySites)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Type().IsRegular() && strings.HasSuffix(entry.Name(), ".caddy") && !keep[entry.Name()] {
			if err := os.Remove(filepath.Join(caddySites, entry.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

func setupCaddy(backend, name string, gid int) error {
	for _, path := range []string{caddyDir, caddySites} {
		if err := service.ProtectPath(path, 0o750, gid); err != nil {
			return err
		}
	}
	if err := service.ProtectPath(caddyFile, 0o640, gid); err != nil {
		return err
	}
	if err := service.ProtectPath(caddyState, 0o600, 0); err != nil {
		return err
	}
	entries, err := os.ReadDir(caddySites)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		var mode os.FileMode
		group := gid
		switch filepath.Ext(entry.Name()) {
		case ".env":
			mode, group = 0o600, 0
		case ".caddy":
			mode = 0o640
		default:
			continue
		}
		if err := service.ProtectPath(filepath.Join(caddySites, entry.Name()), mode, group); err != nil {
			return err
		}
	}
	uid := 0
	if name != "root" {
		account, err := user.Lookup(name)
		if err != nil {
			return err
		}
		uid, err = strconv.Atoi(account.Uid)
		if err != nil || uid <= 0 {
			return fmt.Errorf("invalid Caddy service UID")
		}
	}
	if err := filepath.WalkDir(caddyData, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && !entry.Type().IsRegular() {
			return nil
		}
		return os.Lchown(path, uid, gid)
	}); err != nil {
		return err
	}
	if err := os.Chmod(caddyData, 0o700); err != nil {
		return err
	}
	dir := "/etc/adam/services"
	if backend == "systemd" {
		dir = "/etc/systemd/system"
	} else if backend == "openrc" {
		dir = "/etc/init.d"
	}
	_, err = service.InstallUnit(backend, dir, service.UnitSpec{
		Name: caddyUnit, Description: "Adam Caddy Reverse Proxy", ExecStart: caddyBin + " run --environ --config " + caddyFile + " --adapter caddyfile",
		User: name, Group: name, ReadWriteDir: caddyData, NetBindCap: true,
		Environment: []string{"XDG_DATA_HOME=" + caddyData, "XDG_CONFIG_HOME=" + caddyData},
	})
	return err
}

func activateCaddy(ctx context.Context, control service.Controller, sites []site) error {
	if control.Init == "systemd" {
		if err := control.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			return err
		}
	}
	_ = control.Control(ctx, "reset-failed", caddyUnit)
	if err := control.Control(ctx, "enable", caddyUnit); err != nil {
		return err
	}
	if err := control.Control(ctx, "restart", caddyUnit); err != nil {
		return err
	}
	wait, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return service.WaitHealthy(wait, func() error {
		if err := control.Control(wait, "is-active", caddyUnit); err != nil {
			return err
		}
		for _, site := range sites {
			for _, port := range site.ports {
				ok, err := ports.Listening(wait, "", port, "tcp")
				if err != nil {
					return err
				}
				if !ok {
					return fmt.Errorf("Caddy is not listening on %d/tcp", port)
				}
			}
		}
		return nil
	})
}
