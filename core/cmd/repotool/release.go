package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/siyep/nowhere-/core/internal/selfupdate"
)

const legacyBridgeName = "nowhere-install.sh"

func stage(root, out, tag string) error {
	if !selfupdate.ValidReleaseTag(tag) {
		return fmt.Errorf("invalid transition tag %q", tag)
	}
	out, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	out, err = filepath.EvalSymlinks(out)
	if err != nil {
		return err
	}
	if out == root || strings.HasPrefix(out, root+string(filepath.Separator)) {
		return fmt.Errorf("stage outside the repository checkout")
	}
	if err := build(root, out, tag); err != nil {
		return err
	}
	if err := stageLegacyBridge(out, tag); err != nil {
		return err
	}
	var manifest strings.Builder
	for _, name := range releasePayloads() {
		sum, err := fileSum(filepath.Join(out, name))
		if err != nil {
			return err
		}
		line := sum + "  " + name + "\n"
		manifest.WriteString(line)
		if err := newFile(filepath.Join(out, name+".sha256"), strings.NewReader(line), 0o644); err != nil {
			return err
		}
	}
	if err := newFile(filepath.Join(out, "SHA256SUMS"), strings.NewReader(manifest.String()), 0o644); err != nil {
		return err
	}
	if err := verifyAssets(out); err != nil {
		return err
	}
	got, err := capture(filepath.Join(out, "adam-core-linux-"+runtime.GOARCH), "internal-release")
	if err != nil {
		return err
	}
	if got != "adam-core-native "+tag {
		return fmt.Errorf("unexpected release identity %q", got)
	}
	return nil
}

func fileSum(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}

func releasePayloads() []string {
	names := []string{legacyBridgeName}
	for _, binary := range binaries {
		for _, arch := range architectures {
			names = append(names, binary.name+"-linux-"+arch.goarch)
		}
	}
	return names
}

func verifyAssets(out string) error {
	manifest, err := os.ReadFile(filepath.Join(out, "SHA256SUMS"))
	if err != nil {
		return err
	}
	var expected strings.Builder
	for _, name := range releasePayloads() {
		sum, err := fileSum(filepath.Join(out, name))
		if err != nil {
			return err
		}
		line := sum + "  " + name + "\n"
		expected.WriteString(line)
		data, err := os.ReadFile(filepath.Join(out, name+".sha256"))
		if err != nil {
			return err
		}
		if string(data) != line {
			return fmt.Errorf("invalid checksum for %s", name)
		}
	}
	if expected.String() != string(manifest) {
		return fmt.Errorf("release manifest does not match payload checksums")
	}
	return nil
}

func verifyTag(tag string) error {
	if !selfupdate.ValidReleaseTag(tag) || tag == "nowhereV8.9" {
		return fmt.Errorf("invalid publishable release tag %q", tag)
	}
	head, err := capture("git", "rev-parse", "--verify", "HEAD")
	if err != nil {
		return err
	}
	ref, err := capture("git", "rev-parse", "--verify", "refs/tags/"+tag+"^{commit}")
	if err != nil {
		return err
	}
	if ref != head {
		return fmt.Errorf("release tag %s does not point to HEAD", tag)
	}
	return nil
}

func publish(out, tag, repo string) error {
	if repo == "" || os.Getenv("RUNNER_TEMP") == "" {
		return fmt.Errorf("GITHUB_REPOSITORY and RUNNER_TEMP are required")
	}
	if err := verifyAssets(out); err != nil {
		return err
	}
	args := []string{"release", "upload", tag, "--repo", repo, "--clobber"} // --clobber overwrites same-name assets when re-staging a v9+ release.
	if _, err := capture("gh", "release", "view", tag, "--repo", repo); err != nil {
		args = []string{"release", "create", tag, "--repo", repo, "--verify-tag", "--generate-notes"}
	}
	args = append(args, "SHA256SUMS")
	for _, name := range releasePayloads() {
		args = append(args, name, name+".sha256")
	}
	return call(out, nil, "gh", args...)
}
