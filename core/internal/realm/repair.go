// Package realm manages Realm forwarding configuration and service state.
package realm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

const (
	binary        = "/usr/local/bin/realm"
	directory     = "/etc/adam-realm"
	configPath    = directory + "/config.toml"
	rulesPath     = directory + "/rules"
	fragmentsPath = directory + "/conf.d"
	unit          = "adam-realm"
	rootMarker    = directory + "/run-as-root"
)

func Repair(ctx context.Context, control service.Controller) error {
	lease, err := acquireLock(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	return repairLocked(ctx, control)
}

func acquireLock(ctx context.Context) (*os.File, error) {
	claim, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return lock.Acquire(claim, "/run/adam-maintain.lock")
}

func repairLocked(ctx context.Context, control service.Controller) error {
	if info, err := os.Stat(binary); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("Realm executable is missing")
	}

	for _, path := range []string{directory, rulesPath, fragmentsPath} {
		if err := os.MkdirAll(path, 0o750); err != nil {
			return err
		}
	}
	if err := service.ProtectPath(rulesPath, 0o700, 0); err != nil {
		return err
	}
	if err := service.ProtectPath(fragmentsPath, 0o750, 0); err != nil {
		return err
	}
	if err := service.ProtectPath(directory+"/version.txt", 0o644, 0); err != nil {
		return err
	}
	files, _ := os.ReadDir(rulesPath)
	for _, file := range files {
		if file.Type().IsRegular() && strings.HasSuffix(file.Name(), ".env") {
			if err := service.ProtectPath(filepath.Join(rulesPath, file.Name()), 0o600, 0); err != nil {
				return err
			}
		}
	}
	warnings := control.Runner.Err
	if warnings == nil {
		warnings = os.Stderr
	}
	rules, err := loadRules(rulesPath, warnings)
	if err != nil {
		return err
	}
	if err := buildConfig(rules); err != nil {
		return err
	}

	name, gid := "root", 0
	if _, err := os.Stat(rootMarker); os.IsNotExist(err) {
		if current, err := service.EnsureSystemUser(ctx, unit); err == nil {
			name, gid = unit, current
		} else {
			control.Report("创建 adam-realm 用户失败，改以 root 运行服务")
		}
	}
	if err := setupService(control.Init, name, gid); err != nil {
		return err
	}
	if control.Init == "none" {
		control.Report("无 init 环境，Realm 配置已保存，服务未启动")
		return nil
	}
	if len(rules) == 0 {
		if control.Init == "systemd" {
			if err := control.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
				return err
			}
		}
		if control.Control(ctx, "is-enabled", unit) == nil || control.Control(ctx, "is-active", unit) == nil {
			if err := control.Control(ctx, "disable", unit); err != nil {
				return err
			}
		}
		control.Report("当前没有已启用的转发规则，adam-realm 已停止")
		return nil
	}
	startErr := activate(ctx, control, rules)
	if startErr == nil || name == "root" {
		return startErr
	}
	control.Report("adam-realm 以专用用户启动失败，改以 root 重试")
	if err := setupService(control.Init, "root", 0); err != nil {
		control.Report("改写服务文件失败")
		return errors.Join(startErr, err)
	}
	if err := activate(ctx, control, rules); err != nil {
		restore := setupService(control.Init, name, gid)
		if restore == nil && control.Init == "systemd" {
			restore = control.Runner.Run(ctx, "systemctl", "daemon-reload")
		}
		return errors.Join(startErr, err, restore)
	}
	if err := config.WriteAtomic(rootMarker, nil, 0o600); err != nil {
		return err
	}
	control.Report("已记录 root 运行标记，下次安装不再写入专用用户：", rootMarker)
	return nil
}

func buildConfig(rules []rule) error {
	basePath := filepath.Join(fragmentsPath, "00-base.toml")
	base, err := os.ReadFile(basePath)
	if os.IsNotExist(err) {
		base = []byte(baseConfig)
		err = config.WriteAtomic(basePath, base, 0o640)
	}
	if err != nil {
		return err
	}
	var text strings.Builder
	if len(rules) == 0 {
		text.WriteString("endpoints = []\n\n")
	}
	text.WriteString(emptyEndpoints.ReplaceAllString(string(base), ""))
	preserved := make(map[string]bool)
	for _, r := range rules {
		name := "rule-" + r.name + ".toml"
		preserved[name] = true
		if err := config.WriteAtomic(filepath.Join(fragmentsPath, name), []byte(r.fragment), 0o640); err != nil {
			return err
		}
		text.WriteString("\n" + r.fragment)
	}
	entries, err := os.ReadDir(fragmentsPath)
	if err != nil {
		return err
	}
	for _, file := range entries {
		name := file.Name()
		if file.Type().IsRegular() && strings.HasPrefix(name, "rule-") && strings.HasSuffix(name, ".toml") && !preserved[name] {
			if err := os.Remove(filepath.Join(fragmentsPath, name)); err != nil {
				return err
			}
		}
	}
	return config.WriteAtomic(configPath, []byte(text.String()), 0o600)
}

func setupService(backend, user string, gid int) error {
	if err := service.ProtectPath(directory, 0o750, gid); err != nil {
		return err
	}
	mode := os.FileMode(0o640)
	if gid == 0 {
		mode = 0o600
	}
	if err := service.ProtectPath(configPath, mode, gid); err != nil {
		return err
	}
	unitPath := "/etc/adam/services"
	switch backend {
	case "openrc":
		unitPath = "/etc/init.d"
	case "systemd":
		unitPath = "/etc/systemd/system"
	}
	_, err := service.InstallUnit(backend, unitPath, service.UnitSpec{
		Name: unit, Description: "Adam Realm Port Forwarder", ExecStart: binary + " -c " + configPath,
		User: user, Group: user, NetBindCap: true, NetRawCap: true,
	})
	return err
}

func activate(ctx context.Context, control service.Controller, rules []rule) error {
	if control.Init == "systemd" {
		if err := control.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			return err
		}
	}
	_ = control.Control(ctx, "reset-failed", unit)
	if err := control.Control(ctx, "enable", unit); err != nil {
		return err
	}
	if err := control.Control(ctx, "restart", unit); err != nil {
		return err
	}
	return waitForListeners(ctx, control, rules)
}

func waitForListeners(ctx context.Context, control service.Controller, rules []rule) error {
	wait, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	return service.WaitHealthy(wait, func() error {
		if err := control.Control(wait, "is-active", unit); err != nil {
			return err
		}
		for _, r := range rules {
			for _, proto := range []string{"tcp", "udp"} {
				if (proto == "tcp" && !r.tcp) || (proto == "udp" && !r.udp) {
					continue
				}
				ok, err := ports.Listening(wait, "", r.port, proto)
				if err != nil {
					return err
				}
				if !ok {
					return fmt.Errorf("Realm rule %s is not listening on %d/%s", r.name, r.port, proto)
				}
			}
		}
		return nil
	})
}
