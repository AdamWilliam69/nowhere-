package selfupdate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/service"
)

const repository = "siyep/nowhere-"
const assetOrigin = "https://github.com/" + repository + "/releases/download/"

// ReleaseTag is assigned only when staging a release.
var ReleaseTag string

var releaseName = regexp.MustCompile(`^nowhereV[0-9]+(?:\.[0-9]+){1,3}$`)
var errAlreadyCurrent = errors.New("Adam is already up to date")

// ValidReleaseTag reports whether tag is an official Adam release name.
func ValidReleaseTag(tag string) bool {
	return releaseName.MatchString(tag)
}

func Identity() string {
	if ReleaseTag == "" {
		return "adam-core-native development"
	}
	return "adam-core-native " + ReleaseTag
}

func Update(ctx context.Context, executable, currentVersion, tag string) (string, error) {
	return update(ctx, executable, currentVersion, tag, false)
}

// Reinstall permits an explicitly requested update to the currently installed version.
func Reinstall(ctx context.Context, executable, currentVersion, tag string) (string, error) {
	return update(ctx, executable, currentVersion, tag, true)
}

func update(ctx context.Context, executable, currentVersion, tag string, force bool) (string, error) {
	if filepath.Base(executable) != "adam-core" {
		return "", fmt.Errorf("install adam-core before updating it")
	}
	if tag != "" && !ValidReleaseTag(tag) {
		return "", fmt.Errorf("invalid Adam release tag")
	}
	if ReleaseTag != "" {
		currentVersion = strings.TrimPrefix(ReleaseTag, "nowhereV")
	}
	// An open menu can outlive the executable it was launched from.
	if installed, err := releaseIdentity(ctx, executable); err == nil && ValidReleaseTag(installed) {
		currentVersion = strings.TrimPrefix(installed, "nowhereV")
	}
	current, err := netdl.ParseVersion(currentVersion)
	if err != nil {
		return "", err
	}
	client := netdl.New()
	release, err := client.GitHubRelease(ctx, repository, tag)
	if err != nil {
		return "", err
	}
	if !ValidReleaseTag(release.Tag) || tag == "" && release.Prerelease {
		return "", fmt.Errorf("unsupported Adam release")
	}
	next, err := netdl.ParseVersion(strings.TrimPrefix(release.Tag, "nowhereV"))
	if err != nil {
		return "", err
	}
	switch comparison := current.Compare(next); {
	case comparison == 0 && !force:
		return "", nil
	case comparison > 0:
		return "", fmt.Errorf("Adam updates cannot downgrade the installed version")
	}
	name := "adam-core-linux-" + runtime.GOARCH
	origin := assetOrigin + release.Tag + "/"
	asset, exists := release.Asset(name)
	if !exists || asset.URL != origin+name {
		return "", fmt.Errorf("release does not provide the official %s binary", name)
	}
	var digest string
	for _, checksum := range []string{name + ".sha256", "SHA256SUMS"} {
		entry, ok := release.Asset(checksum)
		if !ok || entry.URL != origin+checksum {
			continue
		}
		raw, err := client.Read(ctx, entry.URL, 64<<10)
		if err != nil {
			return "", err
		}
		digest = netdl.FileChecksum(string(raw), name, false)
		break
	}
	if !strings.HasPrefix(digest, "sha256:") {
		return "", fmt.Errorf("release is missing the published SHA-256 checksum for %s", name)
	}
	if asset.Digest != "" && !strings.EqualFold(asset.Digest, digest) {
		return "", fmt.Errorf("Adam release checksums disagree")
	}
	work, err := os.MkdirTemp("", "adam-core-update-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	candidate, err := client.FetchBinary(ctx, release, netdl.BinaryAsset{Name: name, Digest: digest}, work)
	if err != nil {
		return "", err
	}
	if err := install(ctx, candidate, filepath.Dir(executable), release.Tag, !force); errors.Is(err, errAlreadyCurrent) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	return release.Tag, nil
}

func Install(ctx context.Context, source, dir, tag string) error {
	return install(ctx, source, dir, tag, false)
}

// AcquireInstallLock serializes changes to the installed manager and shortcuts.
func AcquireInstallLock(ctx context.Context, dir string) (*os.File, error) {
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return lock.Acquire(wait, filepath.Join(dir, ".adam-core-install.lock"))
}

func install(ctx context.Context, source, dir, tag string, skipCurrent bool) error {
	if !filepath.IsAbs(dir) || tag != "" && !ValidReleaseTag(tag) {
		return fmt.Errorf("use an absolute installation directory and valid release tag")
	}
	destination := filepath.Join(dir, "adam-core")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := netdl.VerifyELF(source); err != nil {
		return err
	}
	lease, err := AcquireInstallLock(ctx, dir)
	if err != nil {
		return err
	}
	defer lease.Close()
	if info, err := os.Lstat(destination); err == nil && !info.Mode().IsRegular() || err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("destination adam-core must be a regular file")
	}
	if existing, err := releaseIdentity(ctx, destination); err == nil && ValidReleaseTag(existing) {
		before, _ := netdl.ParseVersion(strings.TrimPrefix(existing, "nowhereV"))
		if tag == "" {
			return fmt.Errorf("an installed release requires a tagged replacement")
		}
		after, _ := netdl.ParseVersion(strings.TrimPrefix(tag, "nowhereV"))
		switch compare := before.Compare(after); {
		case compare > 0:
			return fmt.Errorf("Adam updates cannot downgrade the installed version")
		case compare == 0 && skipCurrent:
			return errAlreadyCurrent
		}
	}
	if err := smoke(ctx, source, tag); err != nil {
		return err
	}
	if source == destination {
		return Shortcuts(destination)
	}
	return service.UpgradeBinaryWithCommit(destination, source, destination+".previous", nil, nil, func() error {
		if err := smoke(ctx, destination, tag); err != nil {
			return err
		}
		return Shortcuts(destination)
	})
}

func smoke(ctx context.Context, path, tag string) error {
	identity, err := releaseIdentity(ctx, path)
	if err != nil || (tag != "" && identity != tag) {
		return fmt.Errorf("adam-core did not pass the native release smoke test")
	}
	return nil
}

func releaseIdentity(ctx context.Context, path string) (string, error) {
	try, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	runner := execx.Runner{Env: []string{"ADAM_LEGACY_SCRIPT=/nonexistent"}}
	out, err := runner.Output(try, path, "internal-release")
	identity, found := strings.CutPrefix(strings.TrimSpace(string(out)), "adam-core-native ")
	if err != nil || !found || identity != "development" && !ValidReleaseTag(identity) {
		return "", fmt.Errorf("unrecognized native Adam release")
	}
	return identity, nil
}
