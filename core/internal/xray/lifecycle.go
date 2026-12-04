package xray

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/service"
)

func unitFile(ctl service.Controller) (fileChange, error) {
	path, mode := "/etc/systemd/system/"+unit+".service", os.FileMode(0o644)
	if ctl.Init == "openrc" {
		path, mode = "/etc/init.d/"+unit, 0o755
	}
	return stageFile(path, mode, 0, nil)
}

func installUnit(ctl service.Controller) error {
	previous, err := unitFile(ctl)
	if err != nil {
		return err
	}
	_, err = service.InstallUnit(ctl.Init, filepath.Dir(previous.path), service.UnitSpec{
		Name: unit, Description: "Xray Service (managed by adam)",
		ExecStart: binary + " run -confdir " + fragmentDir,
		User:      unit, Group: unit, NetBindCap: true,
		Environment: []string{"XRAY_LOCATION_ASSET=" + binaryDir},
	})
	return err
}

func Installed() bool { return installed() }

func DefaultListen() string {
	listener, err := net.Listen("tcp", ":0")
	if err == nil {
		defer listener.Close()
		if address, ok := listener.Addr().(*net.TCPAddr); ok && address.IP.Equal(net.IPv6unspecified) {
			return "::"
		}
	}
	return "0.0.0.0"
}

func Settings() (map[string]string, error) { return state() }

func Version(ctx context.Context) (string, error) { return versionTag(ctx, binary) }

func SetHost(ctx context.Context, host string) error {
	host = strings.ToLower(strings.TrimSpace(host))
	if !config.IsSafeHost(host) {
		return fmt.Errorf("invalid Xray public host")
	}
	return withConfig(ctx, func(_ int) error {
		values, err := state()
		if err != nil {
			return err
		}
		values["XRAY_PUBLIC_HOST"] = strings.Trim(host, "[]")
		return config.WriteSafeEnvAtomic(StatePath, values, 0o750, 0o600)
	})
}

func ChinaBlock(ctx context.Context, ctl service.Controller, on bool) error {
	return withConfig(ctx, func(gid int) error {
		values, err := state()
		if err != nil {
			return err
		}
		values["XRAY_CN_BLOCK"] = "0"
		if on {
			ensureGeo(ctx, ctl)
			if !hasData("geoip.dat") || !hasData("geosite.dat") {
				return fmt.Errorf("Xray China routing requires both geoip.dat and geosite.dat")
			}
			values["XRAY_CN_BLOCK"] = "1"
		}
		change, err := stageEnv(StatePath, values)
		if err != nil {
			return err
		}
		return applyConfiguration(ctx, ctl, gid, []fileChange{change})
	})
}

func Validate(ctx context.Context, ctl service.Controller) error {
	return validateConfig(ctx, ctl, binary, binaryDir)
}

func Health(ctx context.Context, ctl service.Controller) error {
	if !installed() {
		return fmt.Errorf("Xray is not installed")
	}
	if err := validateConfig(ctx, ctl, binary, binaryDir); err != nil {
		return err
	}
	nodes, err := loadNodes()
	if err != nil {
		return err
	}
	forwards, err := forwardRules()
	if err != nil {
		return err
	}
	if expected := listeners(nodes, forwards); ctl.Init != "none" && len(expected) > 0 {
		return waitForXray(ctx, ctl, expected)
	}
	return nil
}

func Restart(ctx context.Context, ctl service.Controller) error {
	return withConfig(ctx, func(gid int) error {
		return applyConfiguration(ctx, ctl, gid, nil)
	})
}

func Status(ctx context.Context, ctl service.Controller) error {
	if !installed() {
		return fmt.Errorf("Xray is not installed")
	}
	version, err := versionTag(ctx, binary)
	if err != nil {
		return err
	}
	if ctl.Runner.Out != nil {
		fmt.Fprintln(ctl.Runner.Out, "Xray "+version)
	}
	switch ctl.Init {
	case "systemd":
		return ctl.Runner.Run(ctx, "systemctl", "status", "--no-pager", "--", unit)
	case "openrc":
		return ctl.Control(ctx, "is-active", unit)
	}
	return nil
}

func Logs(ctx context.Context, ctl service.Controller, follow bool) error {
	if ctl.Init != "systemd" {
		return fmt.Errorf("Xray logs are available through the host's OpenRC logger")
	}
	args := []string{"-u", unit, "-n", "80", "--no-pager"}
	if follow {
		args = append(args, "-f")
	}
	return ctl.Runner.Run(ctx, "journalctl", args...)
}

func Uninstall(ctx context.Context, ctl service.Controller, purge bool) error {
	lease, err := acquire(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	if ctl.Init != "none" {
		file, err := unitFile(ctl)
		if err != nil {
			return err
		}
		if file.before != nil {
			if ctl.Control(ctx, "is-active", unit) == nil || ctl.Control(ctx, "is-enabled", unit) == nil {
				if err := ctl.Control(ctx, "disable", unit); err != nil {
					return err
				}
			}
			if err := file.write(nil); err != nil {
				return err
			}
			if err := reloadInit(ctx, ctl); err != nil {
				return err
			}
		}
	}
	if err := os.Remove("/etc/letsencrypt/renewal-hooks/deploy/sync-adam-xray.sh"); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.RemoveAll(binaryDir); err != nil {
		return err
	}
	if purge {
		if err := os.RemoveAll(configDir); err != nil {
			return err
		}
		if err := service.RemoveSystemUser(ctx, "adam-xray"); err != nil {
			return err
		}
	}
	recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	syncPorts(recovery, ctl)
	return nil
}

func restoreInstallation(ctx context.Context, ctl service.Controller, applied []fileChange, running bool) error {
	err := restoreChanges(applied)
	if ctl.Init != "none" && len(applied) > 0 {
		err = errors.Join(err, reloadInit(ctx, ctl))
		action := "stop"
		if running {
			action = "restart"
		}
		err = errors.Join(err, ctl.Control(ctx, action, unit))
	}
	return err
}
