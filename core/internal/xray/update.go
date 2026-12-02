package xray

import (
	"bytes"
	"context"
	"encoding/hex"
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
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/service"
)

const repository = "XTLS/Xray-core"

var sha256Line = regexp.MustCompile(`^sha(?:2-)?256(?:[	 :=(]|$)`)

var calver = regexp.MustCompile(`^v?[0-9]+(?:\.[0-9]+){1,3}$`)

func AutoUpdate(ctx context.Context, ctl service.Controller) (string, error) {
	if !installed() {
		return "", nil
	}
	state, err := config.ParseSafeEnvFile(StatePath, nil)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if state["XRAY_AUTO_UPDATE"] != "1" || state["XRAY_CHANNEL"] == "pin" {
		return "", nil
	}
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	lease, err := lock.Acquire(wait, "/run/adam-xray-config.lock")
	cancel()
	if err != nil {
		return "", err
	}
	defer lease.Close()
	current, err := binaryVersion(ctx, binary)
	if err != nil {
		return "", err
	}
	client := netdl.New()
	release, err := newestRelease(ctx, client, state["XRAY_CHANNEL"] == "stable")
	if err != nil {
		return "", err
	}
	next, err := netdl.ParseVersion(release.Tag)
	if err != nil || current.Compare(next) >= 0 {
		return "", err
	}
	work, err := os.MkdirTemp("", "adam-xray-update-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	candidate, geo, err := fetchCandidate(ctx, client, release, work, next)
	if err != nil {
		return "", err
	}
	nodes, err := loadNodes()
	if err != nil {
		return "", err
	}
	forwards, err := forwardRules()
	if err != nil {
		return "", err
	}
	inUse := len(nodes)+len(forwards) > 0
	if inUse {
		if err := validateConfig(ctx, ctl, candidate, work); err != nil {
			return "", err
		}
	}
	running := inUse && ctl.Init != "none" &&
		(ctl.Control(ctx, "is-active", unit) == nil || ctl.Control(ctx, "is-enabled", unit) == nil)
	first := true
	var applied []fileChange
	restart := func() error {
		var err error
		if first {
			first = false
			for _, change := range geo {
				if change.before != nil {
					if err := config.WriteAtomic(change.path+".previous", change.before, 0o644); err != nil {
						return err
					}
				}
				applied = append(applied, change)
				if err := change.write(change.after); err != nil {
					return err
				}
			}
		} else {
			for i := len(applied) - 1; i >= 0; i-- {
				err = errors.Join(err, applied[i].write(applied[i].before))
			}
		}
		if running {
			recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			err = errors.Join(err, ctl.Control(recovery, "restart", unit))
		}
		return err
	}
	var health func() error
	if running {
		expected := listeners(nodes, forwards)
		health = func() error {
			return waitForXray(context.WithoutCancel(ctx), ctl, expected)
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := service.UpgradeBinary(binary, candidate, binary+".previous", restart, health); err != nil {
		return "", err
	}
	return release.Tag, nil
}

func newestRelease(ctx context.Context, client *netdl.Client, stable bool) (netdl.Release, error) {
	list, listErr := client.GitHubReleases(ctx, repository)
	var latest netdl.Release
	var best netdl.Version
	for _, release := range list {
		if release.Draft || (stable && release.Prerelease) || !calver.MatchString(release.Tag) {
			continue
		}
		if candidate, err := netdl.ParseVersion(release.Tag); err == nil && (latest.Tag == "" || candidate.Compare(best) > 0) {
			latest, best = release, candidate
		}
	}
	if latest.Tag != "" {
		return latest, nil
	}
	if stable {
		release, err := client.GitHubRelease(ctx, repository, "")
		if err == nil && !release.Prerelease && calver.MatchString(release.Tag) {
			return release, nil
		}
		listErr = errors.Join(listErr, err)
	}
	return latest, errors.Join(fmt.Errorf("no Xray release matched the configured channel"), listErr)
}

func binaryVersion(ctx context.Context, path string) (netdl.Version, error) {
	probe, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := (execx.Runner{}).Output(probe, path, "version")
	if err != nil {
		return netdl.Version{}, err
	}
	fields := strings.Fields(string(out))
	if len(fields) < 2 || !calver.MatchString(fields[1]) {
		return netdl.Version{}, fmt.Errorf("could not read Xray version")
	}
	return netdl.ParseVersion(fields[1])
}

func fetchCandidate(ctx context.Context, client *netdl.Client, release netdl.Release, work string, expected netdl.Version) (string, []fileChange, error) {
	name := map[string]string{
		"amd64": "Xray-linux-64.zip", "arm64": "Xray-linux-arm64-v8a.zip", "386": "Xray-linux-32.zip", "arm": "Xray-linux-arm32-v7a.zip",
	}[runtime.GOARCH]
	if name == "" {
		return "", nil, fmt.Errorf("Xray releases are unsupported on %s", runtime.GOARCH)
	}
	asset, ok := release.Asset(name)
	dgst, hasDigest := release.Asset(name + ".dgst")
	if !ok || !hasDigest {
		return "", nil, fmt.Errorf("Xray release is missing %s or its .dgst", name)
	}
	data, err := client.Read(ctx, dgst.URL, 128<<10)
	if err != nil {
		return "", nil, err
	}
	digest := officialSHA256(string(data))
	if digest == "" || (asset.Digest != "" && strings.TrimPrefix(strings.ToLower(asset.Digest), "sha256:") != digest) {
		return "", nil, fmt.Errorf("Xray asset %s checksum could not be corroborated", name)
	}
	candidate, err := client.FetchBinary(ctx, release, netdl.BinaryAsset{Name: name, Member: "xray", Digest: digest}, work)
	if err != nil {
		return "", nil, err
	}
	actual, err := binaryVersion(ctx, candidate)
	if err != nil {
		return "", nil, err
	}
	if actual.Compare(expected) != 0 {
		return "", nil, fmt.Errorf("release contains a different Xray version")
	}
	var changes []fileChange
	for _, file := range []string{"geoip.dat", "geosite.dat"} {
		path := filepath.Join(work, file)
		err := netdl.ExtractMember(filepath.Join(work, name), path, file, 128<<20)
		installed := filepath.Join(binaryDir, file)
		if errors.Is(err, os.ErrNotExist) {
			if hasData(file) {
				if err := os.Symlink(installed, path); err != nil {
					return "", nil, err
				}
			}
			continue
		}
		if err != nil {
			return "", nil, err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return "", nil, err
		}
		change, err := stageFile(installed, 0o644, 0, data)
		if err != nil {
			return "", nil, err
		}
		if !bytes.Equal(change.before, change.after) {
			changes = append(changes, change)
		}
	}
	return candidate, changes, nil
}

func officialSHA256(text string) string {
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.ToLower(strings.TrimSpace(line))
		if !sha256Line.MatchString(line) {
			continue
		}
		fields := strings.Fields(line)
		hash := fields[len(fields)-1]
		if digest, err := hex.DecodeString(hash); err == nil && len(digest) == 32 {
			return hash
		}
	}
	return ""
}
