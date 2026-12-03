package nowhere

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

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/nowhere/egress"
	"github.com/siyep/nowhere-/core/internal/nowhere/portal"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

const versionPath = dir + "/version.txt"
const previousVersionPath = dir + "/version.previous.txt"
const repository = "NodePassProject/Nowhere"

var responseVersion = regexp.MustCompile(`v?[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.]+)?`)

func AutoUpdate(ctx context.Context, control service.Controller) (string, error) {
	st, err := os.Lstat(binary)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("Nowhere binary must be a regular executable")
	}
	prior, err := readVersionFile(versionPath)
	if err != nil {
		return "", err
	}
	currentTag := strings.TrimSpace(string(prior))
	if currentTag == "" {
		currentTag, err = binaryVersion(ctx, binary)
		if err != nil {
			return "", err
		}
	}
	current, err := netdl.ParseVersion(currentTag)
	if err != nil || current.Major() != 3 {
		return "", err
	}
	client := netdl.New()
	release, err := client.GitHubRelease(ctx, repository, "")
	if err != nil {
		return "", err
	}
	next, err := netdl.ParseVersion(release.Tag)
	if err != nil || next.Major() != 3 || current.Compare(next) >= 0 {
		return "", err
	}
	role := currentRole()
	prelude, _ := netdl.ParseVersion("v3.2.0")
	if role == "portal" && current.Compare(prelude) < 0 && next.Compare(prelude) >= 0 {
		return "", fmt.Errorf("Nowhere Portal upgrades across v3.2.0 require upgrading its peers first")
	}
	required, err := minVersion(role)
	if err != nil {
		return "", err
	}
	if next.Compare(required) < 0 {
		return "", fmt.Errorf("Nowhere %s does not support the configured transport and Morph options", release.Tag)
	}
	work, err := os.MkdirTemp("", "adam-nowhere-update-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	candidate, err := verifiedCandidate(ctx, client, release, work)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return "", fmt.Errorf("Nowhere state directory must be a regular directory")
	}
	history, err := readVersionFile(previousVersionPath)
	if err != nil {
		return "", err
	}
	// Keep the last known rollback binary in place until the upgrade commits.
	backupDir, err := os.MkdirTemp(filepath.Dir(binary), ".adam-nowhere-previous-")
	if err != nil {
		return "", err
	}
	backup := filepath.Join(backupDir, "previous")
	committed := false
	defer func() {
		if committed {
			os.RemoveAll(backupDir)
		}
	}()
	var restart, health func() error
	if control.Init != "none" &&
		(control.Control(ctx, "is-active", "nowhere") == nil || control.Control(ctx, "is-enabled", "nowhere") == nil) {
		restart = func() error {
			run, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			return control.Control(run, "restart", "nowhere")
		}
		var expected []portal.Listener
		if role == "portal" {
			paths := ports.Paths{NowhereEnv: dir + "/nowhere.env", NowhereRole: dir + "/role"}
			for _, entry := range ports.CollectListeners(paths).Entries {
				if entry.Service == "nowhere" {
					expected = append(expected, portal.Listener{Port: entry.Port, Protocol: entry.Proto})
				}
			}
		}
		health = func() error { return waitForNowhere(context.WithoutCancel(ctx), control, expected) }
	}
	if err := ctx.Err(); err != nil {
		committed = true
		return "", err
	}
	err = service.UpgradeBinaryWithCommit(binary, candidate, backup, restart, health, func() error {
		return commitVersion(release.Tag, currentTag, prior, history, backup)
	})
	if err != nil {
		if errors.Is(err, service.ErrRolledBack) {
			committed = true
		} else if _, statErr := os.Stat(backup); os.IsNotExist(statErr) {
			committed = true
		} else {
			err = errors.Join(err, fmt.Errorf("Nowhere recovery binary retained at %s", backup))
		}
		return "", err
	}
	committed = true
	return release.Tag, nil
}

func currentRole() string {
	role, _ := os.ReadFile(dir + "/role")
	switch raw := strings.TrimSpace(string(role)); raw {
	case "portal", "egress":
		return raw
	}
	if unit, err := os.ReadFile("/etc/systemd/system/nowhere.service"); err == nil && strings.Contains(string(unit), "NOWHERE_EGRESS") {
		return "egress"
	}
	if _, err := os.Stat(dir + "/nowhere.env"); err == nil {
		return "portal"
	}
	return ""
}

func minVersion(role string) (netdl.Version, error) {
	morph, grade, cipher, carrier := false, "", "", ""
	switch role {
	case "portal":
		values, err := config.ParseSafeEnvFile(dir+"/nowhere.env", nil)
		if err != nil {
			return netdl.Version{}, err
		}
		morph, grade, cipher = values["MORPH_VALUE"] != "0", values["MORPH_GRADE_VALUE"], values["MORPH_CIPHER_VALUE"]
	case "egress":
		values, err := config.ParseSafeEnvFile(dir+"/egress.env", nil)
		if err != nil {
			return netdl.Version{}, err
		}
		settings, err := egress.Parse(values["NOWHERE_EGRESS"])
		if err != nil {
			return netdl.Version{}, err
		}
		morph, grade, cipher, carrier = settings.Morph, settings.Grade, settings.Cipher, settings.Carrier
	}
	return minimumVersion(morph, grade, cipher, carrier), nil
}

func minimumVersion(morph bool, grade, cipher, carrier string) netdl.Version {
	version, _ := netdl.ParseVersion(EgressMinimumTag(egress.Connection{Morph: morph, Grade: grade, Cipher: cipher, Carrier: carrier}))
	return version
}

// EgressMinimumTag is the earliest supported release for the selected connection options.
func EgressMinimumTag(c egress.Connection) string {
	switch {
	case c.Morph && c.Grade == "core":
		return "v3.5.0"
	case c.Morph && c.Cipher == "aes":
		return "v3.4.0"
	case c.Carrier == "tcp":
		return "v3.3.0"
	default:
		return "v3.0.0"
	}
}

func binaryVersion(ctx context.Context, path string) (string, error) {
	probe, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := (execx.Runner{}).CombinedOutput(probe, path, "--version")
	if err != nil {
		return "", err
	}
	if version := responseVersion.FindString(string(out)); version != "" {
		return version, nil
	}
	return "", fmt.Errorf("could not read the Nowhere binary version")
}

func verifiedCandidate(ctx context.Context, client *netdl.Client, release netdl.Release, work string) (string, error) {
	expected, err := netdl.ParseVersion(release.Tag)
	if err != nil || expected.Major() != 3 {
		return "", fmt.Errorf("not a supported Nowhere NW3 release")
	}
	candidate, err := fetchCandidate(ctx, client, release, work)
	if err != nil {
		return "", err
	}
	tag, err := binaryVersion(ctx, candidate)
	if err != nil {
		return "", err
	}
	actual, err := netdl.ParseVersion(tag)
	if err != nil || actual.Compare(expected) != 0 {
		return "", fmt.Errorf("release %s contains a mismatched Nowhere binary", release.Tag)
	}
	return candidate, nil
}

func fetchCandidate(ctx context.Context, client *netdl.Client, release netdl.Release, work string) (string, error) {
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	if arch == "" {
		return "", fmt.Errorf("Nowhere releases are unsupported on %s", runtime.GOARCH)
	}
	libc := "gnu"
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	ldd, _ := (execx.Runner{}).CombinedOutput(probe, "ldd", "--version")
	cancel()
	if strings.Contains(strings.ToLower(string(ldd)), "musl") || service.DetectDistro("") == "alpine" {
		libc = "musl"
	}
	name := "nowhere-" + arch + "-unknown-linux-" + libc + ".tar.gz"
	spec := netdl.BinaryAsset{Name: name, Member: "nowhere"}
	asset, ok := release.Asset(name)
	if !ok {
		return "", fmt.Errorf("Nowhere release does not contain %s", name)
	}
	if asset.Digest == "" {
		for _, listing := range []string{"SHA256SUMS", "sha256sums.txt", "checksums.txt"} {
			sums, ok := release.Asset(listing)
			if !ok {
				continue
			}
			content, err := client.Read(ctx, sums.URL, 256<<10)
			if err == nil {
				spec.Digest = netdl.FileChecksum(string(content), name, false)
				if strings.HasPrefix(spec.Digest, "sha256:") {
					break
				}
				spec.Digest = ""
			}
		}
	}
	return client.FetchBinary(ctx, release, spec, work)
}

func readVersionFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 128 {
		return nil, fmt.Errorf("invalid Nowhere version file %s", filepath.Base(path))
	}
	return os.ReadFile(path)
}

func commitVersion(next, priorTag string, prior, history []byte, stagedBinary string) error {
	if err := config.WriteAtomic(previousVersionPath, []byte(priorTag+"\n"), 0o644); err != nil {
		return err
	}
	if err := config.WriteAtomic(versionPath, []byte(next+"\n"), 0o644); err != nil {
		return errors.Join(err, restoreVersionFile(previousVersionPath, history))
	}
	if err := os.Rename(stagedBinary, binary+".previous"); err != nil {
		return errors.Join(err, restoreVersionFile(versionPath, prior), restoreVersionFile(previousVersionPath, history))
	}
	return nil
}

func restoreVersionFile(path string, data []byte) error {
	if data == nil {
		err := os.Remove(path)
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return config.WriteAtomic(path, data, 0o644)
}
