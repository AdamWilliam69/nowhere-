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
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/service"
)

const repository = "XTLS/Xray-core"

var sha256Line = regexp.MustCompile(`^sha(?:2-)?256(?:[	 :=(]|$)`)

var calver = regexp.MustCompile(`^v?[0-9]+(?:\.[0-9]+){1,3}$`)

type InstallOptions struct {
	Tag, Channel, Host string
	Auto               *bool
	Reinstall          bool
	ConfirmPrerelease  func(tag string) (bool, error)
	Resolved           func(tag, asset string)
	ReviewUpdate       func(current, latest string, prerelease bool) (bool, error)
}

// ReleaseLookupError identifies a failure to resolve the selected upstream release.
type ReleaseLookupError struct{ Err error }

func (e *ReleaseLookupError) Error() string { return e.Err.Error() }
func (e *ReleaseLookupError) Unwrap() error { return e.Err }

// LatestVersion reports the newest release in the requested update channel.
func LatestVersion(ctx context.Context, channel string) (string, error) {
	release, err := newestRelease(ctx, netdl.New(), channel != "prerelease")
	return release.Tag, err
}

func AutoUpdate(ctx context.Context, ctl service.Controller) (string, error) {
	return install(ctx, ctl, InstallOptions{}, true)
}

func Install(ctx context.Context, ctl service.Controller, options InstallOptions) (string, error) {
	return install(ctx, ctl, options, false)
}

func install(ctx context.Context, ctl service.Controller, options InstallOptions, automatic bool) (version string, result error) {
	lease, err := acquire(ctx)
	if err != nil {
		return "", err
	}
	defer lease.Close()
	existing := installed()
	if automatic && !existing {
		return "", nil
	}
	values, err := state()
	if err != nil {
		return "", err
	}
	if automatic && (values["XRAY_AUTO_UPDATE"] != "1" || values["XRAY_CHANNEL"] == "pin") {
		return "", nil
	}
	channel, tag := options.Channel, options.Tag
	if channel == "" {
		channel = values["XRAY_CHANNEL"]
		if channel == "" {
			channel = "stable"
		}
	}
	if tag != "" {
		channel = "pin"
	}
	if channel == "pin" && tag == "" {
		tag = values["XRAY_PIN_VERSION"]
	}
	if channel != "stable" && channel != "prerelease" && !(channel == "pin" && calver.MatchString(tag)) {
		return "", fmt.Errorf("choose stable, prerelease or an official Xray release tag")
	}
	host := options.Host
	if host == "" {
		host = values["XRAY_PUBLIC_HOST"]
	}
	if host == "" && !automatic {
		host = netdl.PublicHost(ctx)
	}
	if !automatic && !config.IsSafeHost(host) {
		return "", fmt.Errorf("a valid Xray public host is required")
	}
	client := netdl.New()
	var release netdl.Release
	if channel == "pin" {
		release, err = client.GitHubRelease(ctx, repository, "v"+strings.TrimPrefix(tag, "v"))
		if err == nil && (release.Draft || strings.TrimPrefix(release.Tag, "v") != strings.TrimPrefix(tag, "v")) {
			err = fmt.Errorf("Xray pinned release did not match %s", tag)
		}
	} else {
		release, err = newestRelease(ctx, client, channel == "stable")
		if err != nil && channel == "stable" && options.ConfirmPrerelease != nil {
			if preview, previewErr := newestRelease(ctx, client, false); previewErr == nil && preview.Prerelease {
				use, promptErr := options.ConfirmPrerelease(preview.Tag)
				if promptErr != nil || !use {
					return "", promptErr
				}
				release, channel, err = preview, "prerelease", nil
			}
		}
	}
	if err != nil {
		return "", &ReleaseLookupError{Err: err}
	}
	if options.Resolved != nil {
		options.Resolved(release.Tag, releaseAssetName())
	}
	next, err := netdl.ParseVersion(release.Tag)
	if err != nil {
		return "", err
	}
	if options.ReviewUpdate != nil {
		current, err := Version(ctx)
		if err != nil {
			return "", err
		}
		ok, err := options.ReviewUpdate(current, release.Tag, release.Prerelease)
		if err != nil || !ok {
			return "", err
		}
	}
	if existing && (automatic || !options.Reinstall && options.Tag == "" && options.Channel == "" && options.Host == "" && options.Auto == nil) {
		current, err := binaryVersion(ctx, binary)
		if err != nil {
			return "", err
		}
		if current.Compare(next) >= 0 {
			return "", nil
		}
	}
	if err := configureDir(binaryDir, 0o755, 0); err != nil {
		return "", err
	}
	work, err := os.MkdirTemp("", "adam-xray-update-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	candidate, geo, err := fetchCandidate(ctx, client, release, work, next)
	if err != nil {
		return "", &netdl.DownloadError{Err: err}
	}
	ctl.Report("SHA256 校验通过（官方 .dgst）")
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
	managed := ctl.Init != "none"
	running := inUse && managed && (ctl.Control(ctx, "is-active", unit) == nil || ctl.Control(ctx, "is-enabled", unit) == nil)
	shouldRun := inUse && managed && (!automatic || running)
	var applied []fileChange
	var gid int
	if !automatic {
		gid, err = service.EnsureSystemUser(ctx, unit)
		if err != nil {
			return "", err
		}
		if err := protectPaths(gid, false); err != nil {
			return "", err
		}
		values["XRAY_CHANNEL"], values["XRAY_PIN_VERSION"] = channel, tag
		values["XRAY_PUBLIC_HOST"] = strings.Trim(strings.ToLower(host), "[]")
		if channel == "pin" || options.Auto != nil && !*options.Auto {
			values["XRAY_AUTO_UPDATE"] = "0"
		} else if options.Auto != nil || values["XRAY_AUTO_UPDATE"] == "" {
			values["XRAY_AUTO_UPDATE"] = "1"
		}
	}
	defer func() {
		if result != nil && !existing && len(applied) > 0 {
			recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
			defer cancel()
			result = errors.Join(result, restoreInstallation(recovery, ctl, applied, false))
		}
	}()
	first := true
	restart := func() error {
		if !first {
			recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			return restoreInstallation(recovery, ctl, applied, running)
		}
		first = false
		for _, change := range geo {
			if change.before != nil {
				if err := config.WriteAtomic(change.path+".previous", change.before, 0o644); err != nil {
					return err
				}
			}
		}
		if err := applyChanges(geo, &applied); err != nil {
			return err
		}
		if !automatic {
			if !hasData("geoip.dat") || !hasData("geosite.dat") {
				ctl.Report("geo 数据缺失：本次安装先不开启大陆拦截，稍后用 Xray 菜单 15 再开")
				values["XRAY_CN_BLOCK"] = "0"
			} else if values["XRAY_CN_BLOCK"] == "" {
				values["XRAY_CN_BLOCK"] = "1"
			}
			settings, err := stageEnv(StatePath, values)
			if err != nil {
				return err
			}
			base, err := baseChanges(forwards, values["XRAY_CN_BLOCK"] == "1", gid)
			if err != nil {
				return err
			}
			if err := applyChanges(append(base, settings), &applied); err != nil {
				return err
			}
			if err := validateConfig(ctx, ctl, binary, binaryDir); err != nil {
				return err
			}
			if managed {
				file, err := unitFile(ctl)
				if err != nil {
					return err
				}
				applied = append(applied, file)
				if err := installUnit(ctl); err != nil {
					return err
				}
				if err := reloadInit(ctx, ctl); err != nil {
					return err
				}
			}
		}
		if shouldRun {
			return ctl.Control(ctx, "restart", unit)
		}
		return nil
	}
	var health func() error
	if shouldRun {
		expected := listeners(nodes, forwards)
		health = func() error {
			return waitForXray(context.WithoutCancel(ctx), ctl, expected)
		}
	}
	var commit func() error
	if !automatic && shouldRun {
		commit = func() error { return ctl.Control(ctx, "enable", unit) }
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := ctl.UpgradeBinaryWithCommit(binary, candidate, binary+".previous", restart, health, commit); err != nil {
		return "", err
	}
	if existing && shouldRun {
		ctl.Report("现有节点已随新内核重启")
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
	tag, err := versionTag(ctx, path)
	if err != nil {
		return netdl.Version{}, err
	}
	return netdl.ParseVersion(tag)
}

func versionTag(ctx context.Context, path string) (string, error) {
	probe, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := (execx.Runner{}).Output(probe, path, "version")
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(out))
	if len(fields) < 2 || !calver.MatchString(fields[1]) {
		return "", fmt.Errorf("could not read Xray version")
	}
	return fields[1], nil
}

func releaseAssetName() string {
	return map[string]string{
		"amd64": "Xray-linux-64.zip", "arm64": "Xray-linux-arm64-v8a.zip", "386": "Xray-linux-32.zip", "arm": "Xray-linux-arm32-v7a.zip",
	}[runtime.GOARCH]
}

func fetchCandidate(ctx context.Context, client *netdl.Client, release netdl.Release, work string, expected netdl.Version) (string, []fileChange, error) {
	name := releaseAssetName()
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
