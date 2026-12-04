package proxy

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

type proxyRelease struct {
	binary, backup, unit, repo string
	versionArgs                []string
	index                      int
}

var caddyRelease = proxyRelease{caddyBin, caddyBin + ".previous", caddyUnit, "caddyserver/caddy", []string{"version"}, 0}
var tunnelRelease = proxyRelease{tunnelBin, tunnelBin + ".previous", tunnelUnit, "cloudflare/cloudflared", []string{"--version"}, 2}

func AutoUpdateCaddy(ctx context.Context, control service.Controller) (string, error) {
	return caddyRelease.update(ctx, control, caddyAsset)
}

func AutoUpdateTunnel(ctx context.Context, control service.Controller) (string, error) {
	return tunnelRelease.update(ctx, control, tunnelAsset)
}

func caddyAsset(ctx context.Context, client *netdl.Client, release netdl.Release) (netdl.BinaryAsset, error) {
	arch, ok := map[string]string{"amd64": "amd64", "arm64": "arm64", "arm": "armv7"}[runtime.GOARCH]
	if !ok {
		return netdl.BinaryAsset{}, fmt.Errorf("Caddy release is unsupported on %s", runtime.GOARCH)
	}
	version := strings.TrimPrefix(release.Tag, "v")
	name := "caddy_" + version + "_linux_" + arch + ".tar.gz"
	spec := netdl.BinaryAsset{Name: name, Member: "caddy"}
	binary, ok := release.Asset(name)
	if !ok {
		return spec, fmt.Errorf("Caddy release %s has no %s asset", release.Tag, name)
	}

	if binary.Digest == "" {
		list := "caddy_" + version + "_checksums.txt"
		address := "https://github.com/" + caddyRelease.repo + "/releases/download/" + release.Tag + "/" + list
		content, err := client.Read(ctx, address, 256<<10)
		if err != nil {
			return spec, fmt.Errorf("Caddy checksum listing: %w", err)
		}
		spec.Digest = netdl.FileChecksum(string(content), name, false)
		if spec.Digest == "" {
			return spec, fmt.Errorf("Caddy release asset %s has no trusted checksum", name)
		}
	}
	return spec, nil
}
func tunnelAsset(_ context.Context, _ *netdl.Client, release netdl.Release) (netdl.BinaryAsset, error) {
	arch, ok := map[string]string{"amd64": "amd64", "arm64": "arm64", "arm": "arm"}[runtime.GOARCH]
	if !ok {
		return netdl.BinaryAsset{}, fmt.Errorf("cloudflared release is unsupported on %s", runtime.GOARCH)
	}
	name := "cloudflared-linux-" + arch
	digest := release.NotesChecksum(name)
	if asset, ok := release.Asset(name); ok && asset.Digest != "" {
		digest = asset.Digest
	}
	return netdl.BinaryAsset{Name: name, Digest: digest}, nil
}

func (p proxyRelease) update(ctx context.Context, control service.Controller, spec func(context.Context, *netdl.Client, netdl.Release) (netdl.BinaryAsset, error)) (string, error) {
	info, err := os.Lstat(p.binary)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("%s must be a regular executable", p.binary)
	}
	current, err := p.version(ctx, p.binary)
	if err != nil {
		return "", err
	}
	client := netdl.New()
	release, err := client.GitHubRelease(ctx, p.repo, "")
	if err != nil {
		return "", err
	}
	latest, err := netdl.ParseVersion(release.Tag)
	if err != nil || current.Compare(latest) >= 0 {
		return "", err
	}
	asset, err := spec(ctx, client, release)
	if err != nil {
		return "", err
	}
	stage, err := os.MkdirTemp("", "adam-proxy-update-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stage)
	candidate, err := client.FetchBinary(ctx, release, asset, stage)
	if err != nil {
		return "", err
	}
	actual, err := p.version(ctx, candidate)
	if err != nil {
		return "", err
	}
	if actual.Compare(latest) != 0 {
		return "", fmt.Errorf("release %s contains a mismatched binary version", release.Tag)
	}

	var restart, health func() error
	if control.Init != "none" && (control.Control(ctx, "is-active", p.unit) == nil || control.Control(ctx, "is-enabled", p.unit) == nil) {
		var listeners []ports.Reservation
		if p.unit == caddyUnit {
			runner := execx.Runner{Env: []string{"XDG_DATA_HOME=" + stage, "XDG_CONFIG_HOME=" + stage}}
			validate, cancel := context.WithTimeout(ctx, 20*time.Second)
			err := runner.Run(validate, candidate, "validate", "--config", caddyFile, "--adapter", "caddyfile")
			cancel()
			if err != nil {
				return "", fmt.Errorf("validate current Caddy configuration with candidate: %w", err)
			}
			for _, entry := range ports.CollectListeners(ports.Paths{CaddySites: caddySites}).Entries {
				if entry.Service == "caddy" {
					listeners = append(listeners, entry)
				}
			}
		}
		restart = func() error {
			recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			return control.Control(recovery, "restart", p.unit)
		}
		health = func() error {
			wait, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			return service.WaitHealthy(wait, func() error {
				if err := control.Control(wait, "is-active", p.unit); err != nil {
					return err
				}
				for _, entry := range listeners {
					ok, err := ports.Listening(wait, "", entry.Port, entry.Proto)
					if err != nil {
						return err
					}
					if !ok {
						return fmt.Errorf("Caddy is not listening on %s", entry.Spec())
					}
				}
				return nil
			})
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := service.UpgradeBinary(p.binary, candidate, p.backup, restart, health); err != nil {
		return "", err
	}
	return release.Tag, nil
}

func (p proxyRelease) version(ctx context.Context, path string) (netdl.Version, error) {
	check, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	output, err := (execx.Runner{}).Output(check, path, p.versionArgs...)
	if err != nil {
		return netdl.Version{}, err
	}
	fields := strings.Fields(string(output))
	if p.index >= len(fields) {
		return netdl.Version{}, fmt.Errorf("could not read %s version", p.unit)
	}
	return netdl.ParseVersion(fields[p.index])
}
