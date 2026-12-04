package proxy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

func acquireLock(ctx context.Context) (*os.File, error) {
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return lock.Acquire(wait, "/run/adam-maintain.lock")
}

func Install(ctx context.Context, control service.Controller, tunnel bool, tag, email, adam string) (string, error) {
	lease, err := acquireLock(ctx)
	if err != nil {
		return "", err
	}
	defer lease.Close()
	target, finder := caddyRelease, caddyAsset
	repair := func(ctx context.Context) error { return repairCaddyLocked(ctx, control) }
	if tunnel {
		target, finder = tunnelRelease, tunnelAsset
		repair = func(ctx context.Context) error { return repairTunnelLocked(ctx, control, adam) }
	}
	if email != "" && (tunnel || !config.IsValidEmail(email)) {
		return "", fmt.Errorf("Caddy requires a valid ACME email")
	}
	if tag == "" && email == "" {
		if _, err := os.Lstat(target.binary); err == nil {
			return target.update(ctx, control, finder)
		} else if !os.IsNotExist(err) {
			return "", err
		}
	}
	client := netdl.New()
	release, err := client.GitHubRelease(ctx, target.repo, tag)
	if err != nil {
		return "", err
	}
	version, err := netdl.ParseVersion(release.Tag)
	if err != nil {
		return "", err
	}
	spec, err := finder(ctx, client, release)
	if err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp("", "adam-proxy-install-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	binary, err := client.FetchBinary(ctx, release, spec, tmp)
	if err != nil {
		return "", err
	}
	actual, err := target.version(ctx, binary)
	if err != nil {
		return "", err
	}
	if actual.Compare(version) != 0 {
		return "", fmt.Errorf("release contains a mismatched binary version")
	}
	installed := executable(target.binary)
	var oldEmail []byte
	if email != "" {
		oldEmail, err = readManaged(caddyState, 65536)
		if err != nil {
			return "", err
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	first := true
	apply := func() error {
		work, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
		defer cancel()
		initial := first
		first = false
		if email != "" {
			if err := ensureDirectory(caddyDir, 0o750); err != nil {
				return err
			}
			if initial {
				state, err := config.ParseSafeEnvFile(caddyState, nil)
				if os.IsNotExist(err) {
					state, err = map[string]string{}, nil
				}
				if err != nil {
					return err
				}
				state["CADDY_EMAIL"] = email
				if err := config.WriteSafeEnvAtomic(caddyState, state, 0o750, 0o600); err != nil {
					return err
				}
			} else if err := replaceManaged(caddyState, oldEmail, 0o600); err != nil {
				return err
			}
		}
		return repair(work)
	}
	if err := service.UpgradeBinary(target.binary, binary, target.backup, apply, nil); err != nil {
		if !installed {
			if email != "" {
				err = errors.Join(err, replaceManaged(caddyState, oldEmail, 0o600))
			}
			err = errors.Join(err, rollbackUnit(context.WithoutCancel(ctx), control, target.unit))
		}
		return "", err
	}
	return release.Tag, nil
}

func executable(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}

func Installed(tunnel bool) bool {
	if tunnel {
		return executable(tunnelBin)
	}
	return executable(caddyBin)
}

func ConfigureTunnel(ctx context.Context, control service.Controller, adam, token string) error {
	token, err := normalizeToken(token)
	if err != nil {
		return err
	}
	lease, err := acquireLock(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	if !executable(tunnelBin) {
		return fmt.Errorf("cloudflared is not installed")
	}
	if err := ensureDirectory(tunnelDir, 0o700); err != nil {
		return err
	}
	old, err := readManaged(tunnelEnv, 65536)
	if err != nil {
		return err
	}
	if err := config.WriteSafeEnvAtomic(tunnelEnv, map[string]string{"TUNNEL_TOKEN": token}, 0o700, 0o600); err != nil {
		return err
	}
	if err := repairTunnelLocked(ctx, control, adam); err != nil {
		recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
		defer cancel()
		err = errors.Join(err, replaceManaged(tunnelEnv, old, 0o600))
		if old == nil {
			return errors.Join(err, rollbackUnit(recovery, control, tunnelUnit))
		}
		return errors.Join(err, repairTunnelLocked(recovery, control, adam))
	}
	return nil
}

func normalizeToken(source string) (string, error) {
	values := strings.Fields(strings.TrimSpace(source))
	raw := strings.TrimSpace(source)
	for i := 0; i+3 < len(values); i++ {
		if filepath.Base(values[i]) == "cloudflared" && values[i+1] == "service" && values[i+2] == "install" {
			raw = values[i+3]
			break
		}
	}
	token := strings.Trim(raw, "'\"")
	if len(token) < 8 || len(token) > 4096 ||
		strings.Trim(token, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+./=-") != "" {
		return "", fmt.Errorf("invalid Cloudflare Tunnel token")
	}
	return token, nil
}

func QuickTunnel(ctx context.Context, runner execx.Runner, port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid Cloudflare Tunnel local port")
	}
	if !executable(tunnelBin) {
		return fmt.Errorf("cloudflared is not installed")
	}
	return runner.Run(ctx, tunnelBin, "--no-autoupdate", "tunnel", "--url", "http://127.0.0.1:"+strconv.Itoa(port))
}

func Config() ([]byte, error) {
	config, err := readManaged(caddyFile, 1<<20)
	if err != nil {
		return nil, err
	}
	if config == nil {
		return nil, fmt.Errorf("Caddy configuration is missing")
	}
	entries, err := os.ReadDir(caddySites)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".caddy") || !entry.Type().IsRegular() {
			continue
		}
		fragment, err := readManaged(filepath.Join(caddySites, entry.Name()), 1<<20)
		if err != nil {
			return nil, err
		}
		config = append(config, '\n')
		config = append(config, fragment...)
	}
	return config, nil
}

func ServiceStatus(ctx context.Context, control service.Controller, tunnel bool) error {
	target := caddyUnit
	if tunnel {
		target = tunnelUnit
	}
	switch control.Init {
	case "systemd":
		return control.Runner.Run(ctx, "systemctl", "status", "--no-pager", "--", target)
	case "openrc":
		return control.Runner.Run(ctx, "rc-service", target, "status")
	}
	if !Installed(tunnel) {
		return fmt.Errorf("proxy component is not installed")
	}
	return nil
}

func ServiceLogs(ctx context.Context, control service.Controller, tunnel, follow bool) error {
	if control.Init != "systemd" {
		return fmt.Errorf("proxy logs use the host's syslog on this init system")
	}
	target := caddyUnit
	if tunnel {
		target = tunnelUnit
	}
	args := []string{"-u", target, "--no-pager", "-n", "50"}
	if follow {
		args = append(args, "-f")
	}
	return control.Runner.Run(ctx, "journalctl", args...)
}

func Uninstall(ctx context.Context, control service.Controller, tunnel, purge bool) error {
	lease, err := acquireLock(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	return UninstallLocked(ctx, control, tunnel, purge)
}

// UninstallLocked removes the module while the caller holds the host maintenance lock.
func UninstallLocked(ctx context.Context, control service.Controller, tunnel, purge bool) error {
	target, dirs := caddyRelease, []string{caddyDir, caddyData}
	owner := "caddy"
	if tunnel {
		target, dirs, owner = tunnelRelease, []string{tunnelDir}, "cloudflared"
	}
	if err := ports.StopManaged(ctx, control, owner, target.binary, target.unit); err != nil {
		return err
	}
	if err := removeUnit(ctx, control, target.unit); err != nil {
		return err
	}
	for _, path := range []string{target.binary, target.backup} {
		if err := replaceManaged(path, nil, 0); err != nil {
			return err
		}
	}
	if purge {
		for _, dir := range dirs {
			if err := os.RemoveAll(dir); err != nil {
				return err
			}
		}
		if err := service.RemoveSystemUser(ctx, target.unit); err != nil {
			return err
		}
	}
	if !tunnel {
		return syncPorts(ctx)
	}
	return nil
}

func rollbackUnit(ctx context.Context, control service.Controller, unit string) error {
	if control.Control(ctx, "is-active", unit) == nil || control.Control(ctx, "is-enabled", unit) == nil {
		if err := control.Control(ctx, "disable", unit); err != nil {
			return err
		}
	}
	return removeUnit(ctx, control, unit)
}

func removeUnit(ctx context.Context, control service.Controller, unit string) error {
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	path := "/etc/adam/services/" + unit + ".env"
	switch control.Init {
	case "systemd":
		path = "/etc/systemd/system/" + unit + ".service"
	case "openrc":
		path = "/etc/init.d/" + unit
	}
	if err := replaceManaged(path, nil, 0); err != nil {
		return err
	}
	if control.Init == "systemd" {
		return control.Runner.Run(wait, "systemctl", "daemon-reload")
	}
	return nil
}

func ensureDirectory(path string, mode os.FileMode) error {
	if err := os.Mkdir(path, mode); err != nil && !os.IsExist(err) {
		return err
	}
	if info, err := os.Lstat(path); err != nil || !info.IsDir() {
		return fmt.Errorf("invalid managed proxy directory %s", path)
	}
	return nil
}

func readManaged(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > max {
		return nil, fmt.Errorf("invalid managed proxy file")
	}
	return os.ReadFile(path)
}

func replaceManaged(path string, data []byte, mode os.FileMode) error {
	if data != nil {
		return config.WriteAtomic(path, data, mode)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func syncPorts(ctx context.Context) error {
	registry := ports.Collect(ports.Discover(ctx, ""))
	err := registry.Reserve()
	err = errors.Join(err, registry.SyncActiveFirewall(ctx))
	return err
}
