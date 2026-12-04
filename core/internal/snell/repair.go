// Package snell manages Snell service deployment and configuration.
package snell

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

const (
	Binary     = "/usr/local/bin/snell-server"
	configDir  = "/etc/snell"
	mainConfig = configDir + "/snell-server.conf"
	extraDir   = configDir + "/ports"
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
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return lock.Acquire(wait, "/run/adam-maintain.lock")
}

func repairLocked(ctx context.Context, control service.Controller) error {
	if info, err := os.Stat(Binary); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("Snell executable is missing")
	}
	paths := ports.Paths{SnellConf: mainConfig, SnellPortDir: extraDir}
	mainPort, extras := ports.SnellPorts(paths)
	if mainPort == 0 {
		return fmt.Errorf("Snell primary listen port is missing or invalid")
	}
	type listener struct {
		name, path string
		port       int
	}
	listeners := []listener{{"snell", mainConfig, mainPort}}
	admitted := map[int]bool{mainPort: true}
	for _, port := range extras {
		file := filepath.Join(extraDir, strconv.Itoa(port)+".conf")
		if _, err := os.Lstat(file); os.IsNotExist(err) {
			continue
		}
		configured, _ := ports.SnellPorts(ports.Paths{SnellConf: file})
		if configured != port || admitted[port] {
			return fmt.Errorf("Snell extra port %d must have a matching listen address and a unique port", port)
		}
		admitted[port] = true
		listeners = append(listeners, listener{"snell-port@" + strconv.Itoa(port), file, port})
	}
	gid, err := service.EnsureSystemUser(ctx, "snell")
	if err != nil {
		return fmt.Errorf("prepare Snell service account: %w", err)
	}
	for _, target := range []string{configDir, extraDir} {
		if err := service.ProtectPath(target, 0o750, gid); err != nil {
			return err
		}
	}
	for _, node := range listeners {
		if err := service.ProtectPath(node.path, 0o640, gid); err != nil {
			return err
		}
	}
	for _, file := range []struct {
		path string
		mode os.FileMode
	}{
		{configDir + "/adam-snell.env", 0o600}, {configDir + "/version.txt", 0o644}, {Binary, 0o755},
	} {
		if err := service.ProtectPath(file.path, file.mode, 0); err != nil {
			return err
		}
	}

	backend, unitDir := control.Init, "/etc/adam/services"
	switch backend {
	case "systemd":
		unitDir = "/etc/systemd/system"
	case "openrc":
		unitDir = "/etc/init.d"
	}
	for _, node := range listeners {
		if backend == "systemd" && node.name != "snell" {
			continue
		}
		if _, err := service.InstallUnit(backend, unitDir, unitSpec(node.name, node.path)); err != nil {
			return err
		}
	}
	if backend == "none" {
		return nil
	}
	if backend == "systemd" {
		if len(listeners) > 1 {
			template := unitSpec("snell-port@", extraDir+"/%i.conf")
			if _, err := service.InstallUnit(backend, unitDir, template); err != nil {
				return err
			}
		}
		if err := control.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			return err
		}
		delete(admitted, mainPort)
		if err := disableOrphans(ctx, control, admitted); err != nil {
			return err
		}
	}
	var result error
	for _, node := range listeners {
		_ = control.Control(ctx, "reset-failed", node.name)
		if err := control.Control(ctx, "enable", node.name); err != nil {
			result = errors.Join(result, err)
			continue
		}
		if err := control.Control(ctx, "restart", node.name); err != nil {
			result = errors.Join(result, err)
			continue
		}
	}
	wait, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	health := service.WaitHealthy(wait, func() error {
		for _, node := range listeners {
			if err := control.Control(wait, "is-active", node.name); err != nil {
				return err
			}
			listening, err := ports.Listening(wait, "", node.port, "tcp")
			if err != nil {
				return err
			}
			if !listening {
				return fmt.Errorf("%s is not listening on %d/tcp", node.name, node.port)
			}
		}
		return nil
	})
	if result == nil && health == nil {
		for _, node := range listeners[1:] {
			control.Report("已恢复附加端口", node.port)
		}
	} else if len(listeners) > 1 {
		control.Report("Snell 端口未能全部通过健康检查，请检查各附加实例的日志")
	}
	return errors.Join(result, health)
}

func unitSpec(name, path string) service.UnitSpec {
	return service.UnitSpec{
		Name: name, Description: "Snell Proxy Service", ExecStart: Binary + " -l info -c " + path,
		User: "snell", Group: "snell", NetBindCap: true,
	}
}

func disableOrphans(ctx context.Context, control service.Controller, admitted map[int]bool) error {
	out, err := (execx.Runner{}).Output(ctx, "systemctl", "list-units", "--all", "--plain", "snell-port@*.service", "--no-legend")
	if err != nil {
		return err
	}
	var result error
	for line := range strings.SplitSeq(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		unit, found := strings.CutPrefix(fields[0], "snell-port@")
		number, suffix := strings.CutSuffix(unit, ".service")
		port, err := strconv.ParseUint(number, 10, 16)
		if found && suffix && err == nil && port > 0 && !admitted[int(port)] {
			err := control.Control(ctx, "disable", fields[0])
			result = errors.Join(result, err)
			if err == nil {
				control.Report("已停用多余的 Snell 附加端口实例：", port)
			}
		}
	}
	return result
}
