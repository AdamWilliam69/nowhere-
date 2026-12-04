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
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

func Install(ctx context.Context, control service.Controller, tag string, reinstall bool, confirm func(current, latest string, same bool) (bool, error)) (string, error) {
	lease, err := acquireLock(ctx)
	if err != nil {
		return "", err
	}
	defer lease.Close()
	arch, err := releaseArchitecture()
	if err != nil {
		return "", err
	}
	client := netdl.New()
	release, err := client.GitHubRelease(ctx, "zhboner/realm", tag)
	if err != nil {
		return "", err
	}
	target, err := netdl.ParseVersion(release.Tag)
	if err != nil {
		return "", err
	}
	installed := requireInstalled() == nil
	var current string
	comparison := -1
	if installed {
		if prior, err := installedVersion(ctx); err == nil {
			if confirm != nil {
				data, _ := os.ReadFile(versionPath)
				current = strings.TrimSpace(string(data))
			}
			comparison = prior.Compare(target)
		}
	}
	if confirm != nil {
		var err error
		reinstall, err = confirm(current, release.Tag, comparison == 0)
		if err != nil {
			return "", err
		}
	}
	if !reinstall && comparison >= 0 {
		return "", nil
	}
	tmp, err := os.MkdirTemp("", "adam-realm-install-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	candidate, err := fetchRelease(ctx, client, release, arch, tmp, target)
	if err != nil {
		return "", &netdl.DownloadError{Err: err}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	apply := func() error {
		activation, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
		defer cancel()
		return repairLocked(activation, control)
	}
	commit := func() error {
		return config.WriteAtomic(versionPath, []byte(release.Tag+"\n"), 0o644)
	}
	if err := control.UpgradeBinaryWithCommit(binary, candidate, binary+".previous", apply, nil, commit); err != nil {
		if !installed {
			err = errors.Join(err, rollbackUnit(context.WithoutCancel(ctx), control))
		}
		return "", err
	}
	if err := syncPorts(ctx); err != nil {
		return release.Tag, err
	}
	return release.Tag, nil
}

func Config() ([]byte, error) {
	return os.ReadFile(configPath)
}

func ServiceStatus(ctx context.Context, control service.Controller) error {
	switch control.Init {
	case "systemd":
		return control.Runner.Run(ctx, "systemctl", "status", "--no-pager", "--", unit)
	case "openrc":
		return control.Runner.Run(ctx, "rc-service", unit, "status")
	default:
		return requireInstalled()
	}
}

func ServiceLogs(ctx context.Context, control service.Controller, follow bool) error {
	if control.Init != "systemd" {
		return fmt.Errorf("Realm logs use the host's syslog on this init system")
	}
	args := []string{"-u", unit, "--no-pager", "-n", "50"}
	if follow {
		args = append(args, "-f")
	}
	return control.Runner.Run(ctx, "journalctl", args...)
}

func Uninstall(ctx context.Context, control service.Controller, purge bool) error {
	lease, err := acquireLock(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	return UninstallLocked(ctx, control, purge)
}

// UninstallLocked removes the module while the caller holds the host maintenance lock.
func UninstallLocked(ctx context.Context, control service.Controller, purge bool) error {
	if err := ports.StopManaged(ctx, control, "realm", binary, unit); err != nil {
		return err
	}
	if err := removeUnit(ctx, control); err != nil {
		return err
	}
	for _, path := range []string{binary, binary + ".previous"} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if purge {
		if err := os.RemoveAll(directory); err != nil {
			return err
		}
		if err := service.RemoveSystemUser(ctx, "adam-realm"); err != nil {
			return err
		}
	}
	return syncPorts(ctx)
}

func rollbackUnit(ctx context.Context, control service.Controller) error {
	if control.Control(ctx, "is-active", unit) == nil || control.Control(ctx, "is-enabled", unit) == nil {
		if err := control.Control(ctx, "disable", unit); err != nil {
			return err
		}
	}
	return removeUnit(ctx, control)
}

func removeUnit(ctx context.Context, control service.Controller) error {
	unitDir, name := "/etc/adam/services", unit+".env"
	switch control.Init {
	case "systemd":
		unitDir, name = "/etc/systemd/system", unit+".service"
	case "openrc":
		unitDir, name = "/etc/init.d", unit
	}
	if err := os.Remove(filepath.Join(unitDir, name)); err != nil && !os.IsNotExist(err) {
		return err
	}
	if control.Init == "systemd" {
		return control.Runner.Run(ctx, "systemctl", "daemon-reload")
	}
	return nil
}
