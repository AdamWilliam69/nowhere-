package nowhere

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/nowhere/portal"
	"github.com/siyep/nowhere-/core/internal/nowhere/probe"
	"github.com/siyep/nowhere-/core/internal/nowhere/sharelink"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

func Version(ctx context.Context) (string, error) {
	if !Installed() {
		return "", fmt.Errorf("Nowhere is not installed")
	}
	v, err := binaryVersion(ctx, binary)
	if err != nil {
		return "", err
	}
	return "v" + strings.TrimPrefix(v, "v"), nil
}

func LatestRelease(ctx context.Context) (string, error) {
	release, err := netdl.New().GitHubRelease(ctx, repository, "")
	return release.Tag, err
}

func ReleaseTags(ctx context.Context) ([]string, error) {
	releases, err := netdl.New().GitHubReleases(ctx, repository)
	if err != nil {
		return nil, err
	}
	var tags []string
	for _, item := range releases {
		if version, err := netdl.ParseVersion(item.Tag); err == nil && version.Major() == 3 && !item.Draft {
			tags = append(tags, item.Tag)
		}
	}
	return tags, nil
}

func Update(ctx context.Context, ctl service.Controller, options InstallOptions, review func(options *InstallOptions, current, latest string) (bool, error)) (previous, version string, err error) {
	lease, err := hostLock(ctx)
	if err != nil {
		return "", "", err
	}
	defer lease.Close()
	options.Role = Role()
	if options.Role == "" {
		return "", "", fmt.Errorf("Nowhere has no active role")
	}
	if Installed() || options.Tag == "" {
		previous, err = Version(ctx)
		if err != nil {
			return "", "", err
		}
	}
	if options.Tag == "" {
		latest, err := netdl.New().GitHubRelease(ctx, repository, "")
		if err != nil {
			return "", "", err
		}
		if review != nil {
			ok, err := review(&options, previous, latest.Tag)
			if err != nil || !ok {
				return previous, "", err
			}
		}
		from, fromErr := netdl.ParseVersion(previous)
		to, toErr := netdl.ParseVersion(latest.Tag)
		if fromErr != nil || toErr != nil || to.Major() != 3 || latest.Draft {
			return "", "", fmt.Errorf("latest Nowhere version is incompatible with NW3")
		}
		if from.Compare(to) >= 0 {
			return previous, previous, nil
		}
		options.Tag = latest.Tag
	}
	options.Reconfigure = true
	version, err = InstallLocked(ctx, ctl, options)
	return previous, version, err
}

func expectedListeners() ([]portal.Listener, error) {
	if Role() == "egress" {
		return nil, nil
	}
	values, err := Settings("portal")
	if err != nil {
		return nil, err
	}
	_, expected, err := portal.BuildURL(values)
	return expected, err
}

func Rollback(ctx context.Context, ctl service.Controller) (string, error) {
	lease, err := hostLock(ctx)
	if err != nil {
		return "", err
	}
	defer lease.Close()
	role := Role()
	if role == "" {
		return "", fmt.Errorf("Nowhere has no active role")
	}
	saved, err := snapshot([]string{binary, binary + ".previous", versionPath, previousVersionPath, probe.PinPath})
	if err != nil {
		return "", err
	}
	if saved[binary+".previous"].data == nil || saved[binary+".previous"].mode&0o111 == 0 {
		return "", fmt.Errorf("no saved Nowhere binary is available to roll back")
	}
	prior, err := binaryVersion(ctx, binary+".previous")
	if err != nil {
		return "", err
	}
	target, err := netdl.ParseVersion(prior)
	if err != nil || target.Major() != 3 {
		return "", fmt.Errorf("rollback candidate is outside the supported NW3 protocol")
	}
	minimum, err := minVersion(role)
	if err != nil || target.Compare(minimum) < 0 {
		return "", errors.Join(err, fmt.Errorf("rollback candidate does not support the active Nowhere configuration"))
	}
	current, err := Version(ctx)
	if err != nil {
		return "", err
	}
	prior = "v" + strings.TrimPrefix(prior, "v")
	if err := publishRelease(binary+".previous", current, prior, saved[binary].data); err != nil {
		return "", errors.Join(err, saved.restore())
	}
	if ctl.Init == "none" {
		return prior, nil
	}
	running := ctl.Control(ctx, "is-active", "nowhere") == nil
	if running {
		expected, err := expectedListeners()
		if err == nil {
			err = ctl.Control(ctx, "restart", "nowhere")
		}
		if err == nil {
			err = waitForNowhere(ctx, ctl, expected)
		}
		if err != nil {
			recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
			defer cancel()
			return "", errors.Join(err, saved.restore(), ctl.Control(recovery, "restart", "nowhere"))
		}
		refreshPin(ctx, ctl)
	}
	return prior, nil
}

func PublicHost(ctx context.Context, values map[string]string) string {
	for _, field := range []string{"PUBLIC_HOST_VALUE", "DOMAIN_VALUE"} {
		if host := values[field]; config.IsSafeHost(host) {
			return host
		}
	}
	return netdl.PublicHost(ctx)
}

func Links(ctx context.Context, init string) (sharelink.Links, error) {
	values, err := Settings("portal")
	if err != nil {
		return sharelink.Links{}, err
	}
	pin := ""
	if values["TLS_MODE_VALUE"] != "2" {
		pin = probe.CurrentPin(ctx, init, values)
	}
	return sharelink.Render(values, PublicHost(ctx, values), pin)
}

func Fingerprint(ctx context.Context, init string) (string, error) {
	pin, _, err := FingerprintSource(ctx, init)
	return pin, err
}

func FingerprintSource(ctx context.Context, init string) (string, bool, error) {
	if Role() == "egress" {
		return "", false, fmt.Errorf("fingerprint is available on the Nowhere Portal")
	}
	values, err := Settings("portal")
	if err != nil {
		return "", false, err
	}
	if values["TLS_MODE_VALUE"] == "2" {
		path := values["CRT_RUNTIME_VALUE"]
		if path == "" {
			path = values["CRT_VALUE"]
		}
		pin, err := cert.FingerprintSHA256(path)
		return pin, false, err
	}
	return probe.RefreshPinSource(ctx, init)
}

func Restart(ctx context.Context, ctl service.Controller) error {
	lease, err := hostLock(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	expected, err := expectedListeners()
	if err != nil {
		return err
	}
	if err := ctl.Control(ctx, "restart", "nowhere"); err != nil {
		return err
	}
	if err := waitForNowhere(ctx, ctl, expected); err != nil {
		return err
	}
	refreshPin(ctx, ctl)
	return nil
}

func refreshPin(ctx context.Context, ctl service.Controller) {
	if _, err := probe.RefreshPin(ctx, ctl.Init); err != nil && ctl.Runner.Err != nil {
		fmt.Fprintln(ctl.Runner.Err, err)
	}
}

func Status(ctx context.Context, ctl service.Controller) error {
	tag, err := Version(ctx)
	if err != nil {
		return err
	}
	if ctl.Runner.Out != nil {
		fmt.Fprintf(ctl.Runner.Out, "Nowhere %s (%s)\n", tag, Role())
	}
	switch ctl.Init {
	case "systemd":
		return ctl.Runner.Run(ctx, "systemctl", "status", "--no-pager", "--", "nowhere")
	case "openrc":
		return ctl.Control(ctx, "is-active", "nowhere")
	}
	return nil
}

func Logs(ctx context.Context, ctl service.Controller, follow bool) error {
	if ctl.Init != "systemd" {
		return fmt.Errorf("Nowhere logs are available through the host's OpenRC logger")
	}
	args := []string{"-u", "nowhere", "-n", "80", "--no-pager"}
	if follow {
		args = append(args, "-f")
	}
	return ctl.Runner.Run(ctx, "journalctl", args...)
}

func Uninstall(ctx context.Context, ctl service.Controller, purge bool) error {
	lease, err := hostLock(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	return UninstallLocked(ctx, ctl, purge)
}

// UninstallLocked removes the module while the caller holds the host maintenance lock.
func UninstallLocked(ctx context.Context, ctl service.Controller, purge bool) error {
	if err := ports.StopManaged(ctx, ctl, "nowhere", binary, "nowhere"); err != nil {
		return err
	}
	const hooks = "/etc/letsencrypt/renewal-hooks/"
	files := []string{
		binary, binary + ".previous", unitPath(ctl.Init), runtimeFile, probe.PinPath, dir + "/role",
		dir + "/cert-sync.sh", dir + "/.cert-restart-pending", hooks + "deploy/adam-sync-nowhere.sh", hooks + "deploy/restart-nowhere.sh",
		hooks + "pre/stop-nowhere.sh", hooks + "post/start-nowhere.sh",
		"/run/nowhere-stopped-by-certbot", "/run/nowhere-certbot-renewing",
	}
	for _, path := range files {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if ctl.Init == "systemd" {
		if err := ctl.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			return err
		}
	}
	if purge {
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
	}
	return syncPorts(ctx, ctl)
}

func syncPorts(ctx context.Context, ctl service.Controller) error {
	registry := ports.Collect(ports.Discover(ctx, ""))
	err := registry.Reserve()
	err = errors.Join(err, registry.SyncActiveFirewall(ctx))
	return err
}
