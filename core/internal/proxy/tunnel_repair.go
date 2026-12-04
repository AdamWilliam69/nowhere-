package proxy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/service"
)

const (
	tunnelBin      = "/usr/local/bin/cloudflared"
	tunnelDir      = "/etc/adam-cloudflared"
	tunnelEnv      = tunnelDir + "/tunnel.env"
	tunnelUnit     = "adam-cloudflared"
	tunnelRootMode = tunnelDir + "/run-as-root"
)

var tunnelArgs = []string{tunnelBin, "--no-autoupdate", "tunnel", "run"}

func RepairTunnel(ctx context.Context, control service.Controller, adam string) error {
	lease, err := acquireLock(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	return repairTunnelLocked(ctx, control, adam)
}

func repairTunnelLocked(ctx context.Context, control service.Controller, adam string) error {
	if info, err := os.Stat(tunnelBin); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("cloudflared executable is missing")
	}
	if err := service.ProtectPath(tunnelDir, 0o700, 0); err != nil {
		return err
	}
	if err := service.ProtectPath(tunnelEnv, 0o600, 0); err != nil {
		return err
	}
	token, err := readTunnelToken()
	if err != nil {
		return err
	}
	if token == "" {
		control.Report("未检测到持久化 Tunnel Token，已完成权限收敛")
		return nil
	}
	runAs := "root"
	if _, err := os.Stat(tunnelRootMode); os.IsNotExist(err) {
		if _, err := service.EnsureSystemUser(ctx, tunnelUnit); err == nil {
			runAs = tunnelUnit
		}
	}
	if err := writeTunnelService(control.Init, adam, runAs); err != nil {
		return err
	}
	if control.Init == "none" {
		return nil
	}
	startErr := activateTunnel(ctx, control)
	if startErr == nil || runAs == "root" {
		return startErr
	}
	if err := writeTunnelService(control.Init, adam, "root"); err != nil {
		return errors.Join(startErr, err)
	}
	if err := activateTunnel(ctx, control); err != nil {
		restore := writeTunnelService(control.Init, adam, runAs)
		if restore == nil && control.Init == "systemd" {
			restore = control.Runner.Run(ctx, "systemctl", "daemon-reload")
		}
		return errors.Join(startErr, err, restore)
	}
	return config.WriteAtomic(tunnelRootMode, nil, 0o600)
}

func readTunnelToken() (string, error) {
	data, err := config.ParseSafeEnvFile(tunnelEnv, map[string]bool{"TUNNEL_TOKEN": true})
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	token := data["TUNNEL_TOKEN"]
	if strings.ContainsAny(token, "\r\n\t\x00") {
		return "", fmt.Errorf("invalid Cloudflare Tunnel token")
	}
	return token, nil
}

func activateTunnel(ctx context.Context, control service.Controller) error {
	if control.Init == "systemd" {
		if err := control.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			return err
		}
	}
	_ = control.Control(ctx, "reset-failed", tunnelUnit)
	if err := control.Control(ctx, "enable", tunnelUnit); err != nil {
		return err
	}
	if err := control.Control(ctx, "restart", tunnelUnit); err != nil {
		return err
	}
	wait, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return service.WaitHealthy(wait, func() error { return control.Control(wait, "is-active", tunnelUnit) })
}

func writeTunnelService(backend, adam, runAs string) error {
	switch backend {
	case "systemd":
		_, err := service.InstallUnit(backend, "/etc/systemd/system", service.UnitSpec{
			Name: tunnelUnit, Description: "Adam Cloudflare Tunnel", ExecStart: strings.Join(tunnelArgs, " "),
			User: runAs, Group: runAs, EnvFile: tunnelEnv,
		})
		return err
	case "openrc":
		if !filepath.IsAbs(adam) || strings.ContainsAny(adam, "\r\n\x00") {
			return fmt.Errorf("invalid adam-core executable for OpenRC")
		}
		shell := "'" + strings.ReplaceAll(adam, "'", "'\\''") + "'"
		script := fmt.Sprintf(`#!/sbin/openrc-run
description="Adam Cloudflare Tunnel"
command=%s
command_args="run-tunnel %s"
command_background="yes"
pidfile="/run/adam-cloudflared.pid"

depend() {
    need net
    after firewall
}
`, shell, runAs)
		return config.WriteAtomic("/etc/init.d/"+tunnelUnit, []byte(script), 0o755)
	case "none":
		_, err := service.InstallUnit(backend, "/etc/adam/services", service.UnitSpec{
			Name: tunnelUnit, Description: "Adam Cloudflare Tunnel", ExecStart: adam + " run-tunnel " + runAs,
		})
		return err
	default:
		return fmt.Errorf("unsupported init system %q", backend)
	}
}

// RunTunnel loads the private token before dropping privileges for the OpenRC service.
func RunTunnel(runAs string) error {
	if os.Geteuid() != 0 || (runAs != "root" && runAs != tunnelUnit) {
		return fmt.Errorf("invalid Cloudflare Tunnel service invocation")
	}
	token, err := readTunnelToken()
	if err != nil {
		return err
	}
	if token == "" {
		return fmt.Errorf("no Cloudflare Tunnel token configured")
	}
	if runAs != "root" {
		account, err := user.Lookup(tunnelUnit)
		if err != nil {
			return err
		}
		uid, uidErr := strconv.Atoi(account.Uid)
		gid, gidErr := strconv.Atoi(account.Gid)
		if uidErr != nil || gidErr != nil || uid <= 0 || gid <= 0 {
			return fmt.Errorf("invalid Cloudflare Tunnel service account")
		}
		if err := syscall.Setgroups(nil); err != nil {
			return err
		}
		if err := syscall.Setgid(gid); err != nil {
			return err
		}
		if err := syscall.Setuid(uid); err != nil {
			return err
		}
	}
	env := []string{"TUNNEL_TOKEN=" + token}
	for _, value := range os.Environ() {
		if !strings.HasPrefix(value, "TUNNEL_TOKEN=") {
			env = append(env, value)
		}
	}
	return syscall.Exec(tunnelBin, tunnelArgs, env)
}
