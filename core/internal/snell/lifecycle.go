package snell

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

const baseline = "v6.0.0"

type InstallUI struct {
	Audit          func(string, ...any)
	ConfirmPreview func(string) (bool, error)
	ManualTag      func() (string, error)
	Resolved       func(tag, arch string)
	NewMajor       func(string)
	StartFailure   func(context.Context)
	Recovery       func(firstInstall, recovered bool)
}

func Install(ctx context.Context, control service.Controller, tag string, next Config, state map[string]string, ui InstallUI) (string, error) {
	lease, err := acquireLock(ctx)
	if err != nil {
		return "", err
	}
	defer lease.Close()
	return installLocked(ctx, control, tag, next, state, ui)
}

func installLocked(ctx context.Context, control service.Controller, tag string, next Config, state map[string]string, ui InstallUI) (string, error) {
	if err := validateSettings(state); err != nil {
		return "", err
	}
	priorConfig, err := readRegular(mainConfig)
	if err != nil {
		return "", err
	}
	priorState, err := readRegular(statePath)
	if err != nil {
		return "", err
	}
	installed := false
	if info, err := os.Lstat(Binary); err == nil {
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			return "", fmt.Errorf("Snell executable must be a regular file")
		}
		installed = true
	} else if !os.IsNotExist(err) {
		return "", err
	}
	settings, err := Settings()
	if err != nil {
		return "", err
	}
	channel := defaultValue(state["SNELL_CHANNEL"], defaultValue(settings["SNELL_CHANNEL"], "beta"))
	priorTag := baseline
	if installed {
		if running, err := installedTag(ctx); err == nil && probeTag.MatchString(running) {
			version, err := netdl.ParseVersion(running)
			if err == nil && version.Major() == supportedMajor {
				priorTag = running
			}
		}
	}
	client := netdl.New().SameOrigin()
	arch := releaseArchitecture()
	if arch == "" {
		return "", fmt.Errorf("unsupported Snell architecture")
	}
	if tag == "" {
		options, err := discover(ctx, client, arch, priorTag)
		if err != nil && ui.ManualTag == nil {
			return "", err
		}
		if major := newerMajor(options); major != "" && ui.NewMajor != nil {
			ui.NewMajor(major)
		}
		tag = latest(options, supportedMajor, channel == "stable")
		if tag == "" && channel == "stable" && ui.ConfirmPreview != nil {
			if preview := latest(options, supportedMajor, false); preview != "" {
				use, err := ui.ConfirmPreview(preview)
				if err != nil || !use {
					return "", err
				}
				state["SNELL_CHANNEL"], tag = "beta", preview
			}
		}
		if tag == "" && ui.ManualTag != nil {
			tag, err = ui.ManualTag()
			if err != nil || tag == "" {
				return "", err
			}
			tag = "v" + strings.TrimPrefix(tag, "v")
		}
		if tag == "" {
			if installed {
				return "", nil
			}
			if found, _ := client.Head(ctx, archiveURL(baseline, arch)); found {
				tag = baseline
			}
		}
	}
	if _, err := supportedTag(tag); err != nil {
		return "", err
	}
	if ui.Resolved != nil {
		ui.Resolved(tag, arch)
	}
	if installed && priorTag != baseline && next == (Config{}) && len(state) == 0 {
		current, _ := netdl.ParseVersion(priorTag)
		target, _ := netdl.ParseVersion(tag)
		if current.Compare(target) >= 0 {
			return "", nil
		}
	}
	if next.Port == 0 && priorConfig == nil {
		next.Port, err = ChoosePort(ctx)
		if err != nil {
			return "", err
		}
	}
	old, _ := ReadConfig(mainConfig)
	if next.Port != 0 && next.Port != old.Port {
		if err := CheckPort(ctx, next.Port); err != nil {
			return "", err
		}
	}
	newConfig, err := encodeConfig(mainConfig, next)
	if err != nil {
		return "", err
	}
	work, err := os.MkdirTemp("", "adam-snell-install-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	candidate, err := fetch(ctx, client, tag, arch, work)
	if err != nil {
		return "", &netdl.DownloadError{Err: err}
	}
	for _, dir := range []string{configDir, extraDir} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return "", err
		}
		if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
			return "", fmt.Errorf("invalid Snell configuration directory")
		}
	}
	auditDownload(control, ui.Audit, candidate, tag, arch)
	if err := ctx.Err(); err != nil {
		return "", err
	}

	first := true
	startFailed := false
	restart := func() error {
		repair, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
		defer cancel()
		data := priorConfig
		activating := first
		if first {
			first = false
			data = newConfig
		}
		if err := (fileEdit{mainConfig, data}).save(); err != nil {
			return err
		}
		if data != nil {
			err := repairLocked(repair, control)
			if activating && err != nil {
				startFailed = true
				if ui.StartFailure != nil {
					ui.StartFailure(repair)
				}
			}
			return err
		}
		return nil
	}
	commit := func() error {
		if len(state) != 0 {
			if err := saveSettings(state); err != nil {
				return err
			}
		}
		if err := config.WriteAtomic(versionPath, []byte(tag+"\n"), 0o644); err != nil {
			if len(state) != 0 {
				err = errors.Join(err, restoreSettings(priorState))
			}
			return err
		}
		return nil
	}
	if err := control.UpgradeBinaryWithCommit(Binary, candidate, Binary+".previous", restart, nil, commit); err != nil {
		recovered := errors.Is(err, service.ErrRolledBack)
		if !installed {
			cleanupErr := errors.Join((fileEdit{mainConfig, priorConfig}).save(), rollbackUnits(context.WithoutCancel(ctx), control, []string{"snell"}))
			_, binaryErr := os.Lstat(Binary)
			recovered = cleanupErr == nil && os.IsNotExist(binaryErr)
			err = errors.Join(err, cleanupErr)
		}
		if startFailed && ui.Recovery != nil {
			ui.Recovery(!installed, recovered)
		}
		return "", err
	}
	return tag, syncPorts(ctx)
}

type UpdateUI struct {
	Audit   func(string, ...any)
	Current func(tag, channel string)
	Review  func(latest, preview, newerMajor string, newer bool) (bool, error)
}

func Update(ctx context.Context, control service.Controller, ui UpdateUI) (string, error) {
	lease, err := acquireLock(ctx)
	if err != nil {
		return "", err
	}
	defer lease.Close()
	state, err := Settings()
	if err != nil {
		return "", err
	}
	return updateLocked(ctx, control, state["SNELL_CHANNEL"], false, ui)
}

func updateLocked(ctx context.Context, control service.Controller, channel string, automatic bool, ui UpdateUI) (string, error) {
	tag, err := installedTag(ctx)
	if err != nil {
		return "", err
	}
	version, err := supportedTag(tag)
	if err != nil {
		if automatic {
			return "", nil
		}
		return "", err
	}
	arch := releaseArchitecture()
	if arch == "" {
		return "", fmt.Errorf("unsupported Snell architecture")
	}

	client := netdl.New().SameOrigin()
	if ui.Current != nil {
		ui.Current(tag, defaultValue(channel, "beta"))
	}
	options, err := discover(ctx, client, arch, tag)
	if err != nil {
		return "", err
	}
	newTag := latest(options, supportedMajor, channel == "stable")
	newVersion, err := netdl.ParseVersion(newTag)
	newer := err == nil && newVersion.Compare(version) > 0
	if ui.Review != nil {
		ok, err := ui.Review(newTag, latest(options, supportedMajor, false), newerMajor(options), newer)
		if err != nil || !ok {
			return "", err
		}
	}
	if !newer {
		return "", nil
	}
	dir, err := os.MkdirTemp("", "adam-snell-update-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	candidate, err := fetch(ctx, client, newTag, arch, dir)
	if err != nil {
		return "", err
	}
	auditDownload(control, ui.Audit, candidate, newTag, arch)
	if err := upgrade(ctx, control, candidate, newTag); err != nil {
		return "", err
	}
	return newTag, nil
}

func supportedTag(tag string) (netdl.Version, error) {
	version, err := netdl.ParseVersion(tag)
	if err != nil || !probeTag.MatchString(tag) || version.Major() != supportedMajor {
		return version, fmt.Errorf("a Snell 6 release tag is required")
	}
	return version, nil
}

func releaseArchitecture() string {
	return map[string]string{"amd64": "amd64", "arm64": "aarch64", "386": "i386", "arm": "armv7l"}[runtime.GOARCH]
}

func restoreSettings(data []byte) error {
	if data == nil {
		if err := os.Remove(statePath); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return config.WriteAtomic(statePath, data, 0o600)
}

func Status(ctx context.Context, control service.Controller) error {
	switch control.Init {
	case "systemd":
		return control.Runner.Run(ctx, "systemctl", "status", "--no-pager", "--", "snell")
	case "openrc":
		return control.Runner.Run(ctx, "rc-service", "snell", "status")
	default:
		_, err := installedTag(ctx)
		return err
	}
}

func Logs(ctx context.Context, control service.Controller, follow bool) error {
	if control.Init != "systemd" {
		return fmt.Errorf("Snell logs use the host's syslog on this init system")
	}
	args := []string{"-u", "snell", "-u", "snell-port@*", "--no-pager", "-n", "50"}
	if follow {
		args = append(args, "-f")
	}
	return control.Runner.Run(ctx, "journalctl", args...)
}

func Version(ctx context.Context) (string, error) {
	return readVersion(ctx, Binary)
}

func ReleaseInfo(ctx context.Context, current, channel string) (latestTag, major string, err error) {
	arch := releaseArchitecture()
	if arch == "" {
		return "", "", fmt.Errorf("unsupported Snell architecture")
	}
	options, err := discover(ctx, netdl.New().SameOrigin(), arch, current)
	return latest(options, supportedMajor, channel == "stable"), newerMajor(options), err
}

func Healthy(ctx context.Context, control service.Controller) error {
	listeners, err := Listeners()
	if err != nil {
		return err
	}
	var result error
	for _, listener := range listeners {
		name := "snell"
		if !listener.Primary {
			name += "-port@" + strconv.Itoa(listener.Port)
		}
		if control.Init != "none" {
			result = errors.Join(result, control.Control(ctx, "is-active", name))
		}
		ok, err := ports.Listening(ctx, "", listener.Port, "tcp")
		if err != nil {
			result = errors.Join(result, err)
		} else if !ok {
			result = errors.Join(result, fmt.Errorf("Snell is not listening on %d/tcp", listener.Port))
		}
	}
	return result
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
	names := []string{"snell"}
	_, extra := ports.SnellPorts(ports.Paths{SnellConf: mainConfig, SnellPortDir: extraDir})
	for _, p := range extra {
		names = append(names, "snell-port@"+strconv.Itoa(p))
	}
	// Configured instances are normally enough. Include stale enabled units
	// and PID files from incomplete removal or an earlier configuration.
	for _, pattern := range []string{"/etc/systemd/system/*.wants/snell-port@*.service", "/etc/init.d/snell-port@*", "/run/snell-port@*.pid"} {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return err
		}
		for _, match := range matches {
			unit := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(match), ".service"), ".pid")
			port, err := strconv.ParseUint(strings.TrimPrefix(unit, "snell-port@"), 10, 16)
			if err == nil && port != 0 && !slices.Contains(names, unit) {
				names = append(names, unit)
			}
		}
	}
	if err := ports.StopManaged(ctx, control, "snell", Binary, names...); err != nil {
		return err
	}
	if err := removeUnits(ctx, control, names); err != nil {
		return err
	}
	for _, path := range []string{Binary, Binary + ".previous", versionPath} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if purge {
		if err := os.RemoveAll(configDir); err != nil {
			return err
		}
		if err := service.RemoveSystemUser(ctx, "snell"); err != nil {
			return err
		}
	}
	return syncPorts(ctx)
}

func rollbackUnits(ctx context.Context, control service.Controller, units []string) error {
	var result error
	for _, unit := range units {
		if control.Control(ctx, "is-active", unit) == nil || control.Control(ctx, "is-enabled", unit) == nil {
			result = errors.Join(result, control.Control(ctx, "disable", unit))
		}
	}
	return errors.Join(result, removeUnits(ctx, control, units))
}

func removeUnits(ctx context.Context, control service.Controller, units []string) error {
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var result error
	for _, unit := range units {
		dir, name := "/etc/adam/services", unit+".env"
		switch control.Init {
		case "openrc":
			dir, name = "/etc/init.d", unit
		case "systemd":
			dir, name = "/etc/systemd/system", unit+".service"
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
			result = errors.Join(result, err)
		}
	}
	if control.Init == "systemd" {
		if err := os.Remove("/etc/systemd/system/snell-port@.service"); err != nil && !os.IsNotExist(err) {
			result = errors.Join(result, err)
		}
		result = errors.Join(result, control.Runner.Run(wait, "systemctl", "daemon-reload"))
	}
	return result
}

// ApplyLocked reconciles the primary listener while the caller holds the host maintenance lock.
func ApplyLocked(ctx context.Context, control service.Controller, next Config) error {
	info, err := os.Lstat(Binary)
	if os.IsNotExist(err) {
		_, err = installLocked(ctx, control, "", next, nil, InstallUI{})
		return err
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("Snell executable must be a regular file")
	}
	if _, err := os.Lstat(mainConfig); os.IsNotExist(err) {
		raw, err := encodeConfig(mainConfig, next)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(extraDir, 0o750); err != nil {
			return err
		}
		return applyConfig(ctx, control, []fileEdit{{mainConfig, raw}}, 0)
	} else if err != nil {
		return err
	}
	return configureLocked(ctx, control, "edit", next)
}
