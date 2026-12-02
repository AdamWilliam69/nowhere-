package realm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/service"
)

const versionPath = directory + "/version.txt"

func AutoUpdate(ctx context.Context, control service.Controller) (string, error) {
	info, err := os.Lstat(binary)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("Realm binary must be a regular executable")
	}
	arch, err := releaseArchitecture()
	if err != nil {
		return "", err
	}
	version, err := installedVersion(ctx)
	if err != nil {
		return "", err
	}
	client := netdl.New()
	release, err := client.GitHubRelease(ctx, "zhboner/realm", "")
	if err != nil {
		return "", err
	}
	target, err := netdl.ParseVersion(release.Tag)
	if err != nil || version.Compare(target) >= 0 {
		return "", err
	}
	tmp, err := os.MkdirTemp("", "adam-realm-download-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	candidate, err := fetchRelease(ctx, client, release, arch, tmp, target)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(directory, 0o750); err != nil {
		return "", err
	}
	if info, err := os.Lstat(directory); err != nil || !info.IsDir() {
		return "", fmt.Errorf("Realm state directory must be a regular directory")
	}
	warnings := control.Runner.Err
	if warnings == nil {
		warnings = io.Discard
	}
	rules, err := loadRules(rulesPath, warnings)
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	var restart, health func() error
	if len(rules) > 0 && control.Init != "none" &&
		(control.Control(ctx, "is-active", unit) == nil || control.Control(ctx, "is-enabled", unit) == nil) {
		restart = func() error {
			start, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			return control.Control(start, "restart", unit)
		}
		health = func() error {
			return waitForListeners(context.WithoutCancel(ctx), control, rules)
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := service.UpgradeBinaryWithCommit(binary, candidate, binary+".previous", restart, health, func() error {
		return config.WriteAtomic(versionPath, []byte(release.Tag+"\n"), 0o644)
	}); err != nil {
		return "", err
	}
	return release.Tag, nil
}

func releaseArchitecture() (string, error) {
	switch runtime.GOARCH {
	case "amd64":
		return "x86_64", nil
	case "arm64":
		return "aarch64", nil
	default:
		return "", fmt.Errorf("Realm releases are unsupported on %s", runtime.GOARCH)
	}
}

func fetchRelease(ctx context.Context, client *netdl.Client, release netdl.Release, arch, dir string, target netdl.Version) (string, error) {
	var result error
	for _, libc := range []string{"musl", "gnu"} {
		scratch := filepath.Join(dir, libc)
		if err := os.Mkdir(scratch, 0o700); err != nil {
			return "", err
		}
		asset := "realm-" + arch + "-unknown-linux-" + libc + ".tar.gz"
		candidate, err := client.FetchBinary(ctx, release, netdl.BinaryAsset{Name: asset, Member: "realm"}, scratch)
		if err == nil {
			actual, versionErr := realmVersion(ctx, candidate)
			switch {
			case versionErr != nil:
				err = versionErr
			case actual.Compare(target) != 0:
				err = fmt.Errorf("release contains a different Realm version")
			default:
				return candidate, nil
			}
		}
		result = errors.Join(result, fmt.Errorf("%s: %w", libc, err))
	}
	return "", result
}

func installedVersion(ctx context.Context) (netdl.Version, error) {
	if info, err := os.Lstat(versionPath); err == nil && info.Mode().IsRegular() && info.Size() <= 128 {
		if data, err := os.ReadFile(versionPath); err == nil {
			if version, err := netdl.ParseVersion(string(data)); err == nil {
				return version, nil
			}
		}
	}
	return realmVersion(ctx, binary)
}

func realmVersion(ctx context.Context, path string) (netdl.Version, error) {
	probe, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := (execx.Runner{}).Output(probe, path, "--version")
	if err != nil {
		return netdl.Version{}, err
	}
	fields := strings.Fields(string(out))
	// Upstream appends a feature list after the program name and version.
	if len(fields) >= 2 && strings.EqualFold(fields[0], "realm") {
		return netdl.ParseVersion(fields[1])
	}
	if len(fields) == 1 {
		return netdl.ParseVersion(fields[0])
	}
	return netdl.Version{}, fmt.Errorf("could not read Realm version")
}
