package maintenance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/service"
)

const managerSource = "https://raw.githubusercontent.com/siyep/nowhere-/main/nowhere-install.sh"
const managerSize = 4 << 20

var scriptVersion = regexp.MustCompile(`(?m)^SCRIPT_VERSION="([0-9]+(?:\.[0-9]+){1,3})"`)

// updateCompanion covers only the v8.9 manager during the migration.
func (m Manager) updateCompanion(ctx context.Context, strict bool) (string, error) {
	path := m.LegacyScript
	if path == "" {
		return "", nil
	}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() > managerSize {
		return "", fmt.Errorf("invalid companion manager file")
	}
	old, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	current, _, err := companionVersion(old)
	if err != nil {
		return "", err
	}

	client := netdl.New().SameOrigin()
	source, err := client.Read(ctx, managerSource, managerSize)
	if err != nil {
		return "", err
	}
	next, tag, err := companionVersion(source)
	if err != nil {
		return "", err
	}
	if current.Compare(next) >= 0 {
		return "", nil
	}
	work, err := os.MkdirTemp("", "adam-companion-update-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	candidate := filepath.Join(work, "manager.sh")
	sum, err := client.Read(ctx, managerSource+".sha256", 4096)
	digest := netdl.FileChecksum(string(sum), "nowhere-install.sh", true)
	if err == nil && strings.HasPrefix(digest, "sha256:") {
		if !strings.EqualFold(fmt.Sprintf("sha256:%x", sha256.Sum256(source)), digest) {
			return "", fmt.Errorf("the companion SHA-256 checksum does not match")
		}
	} else {
		if strict {
			return "", fmt.Errorf("the companion checksum is unavailable")
		}
		m.log(ctx, "[daily] Companion checksum unavailable (strict verification disabled)")
	}
	if err := os.WriteFile(candidate, source, 0o600); err != nil {
		return "", err
	}
	if !bytes.Contains(source, []byte("Adam Nowhere")) || !bytes.Contains(source, []byte(`case "$ACTION" in`)) {
		return "", fmt.Errorf("incomplete companion manager")
	}
	if err := checkCompanion(ctx, candidate, true); err != nil {
		return "", err
	}
	if err := checkCompanion(ctx, candidate, false); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := service.UpgradeBinary(path, candidate, path+".bak", nil, func() error {
		return checkCompanion(context.WithoutCancel(ctx), path, false)
	}); err != nil {
		return "", err
	}
	return tag, nil
}

func companionVersion(source []byte) (netdl.Version, string, error) {
	match := scriptVersion.FindSubmatch(source)
	if match == nil {
		return netdl.Version{}, "", fmt.Errorf("cannot read the companion manager version")
	}
	tag := string(match[1])
	version, err := netdl.ParseVersion(tag)
	return version, tag, err
}

func checkCompanion(ctx context.Context, path string, syntax bool) error {
	check, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	runner := execx.Runner{Env: []string{"BASH_ENV=", "ENV="}}
	args := []string{"--noprofile", "--norc"}
	if syntax {
		args = append(args, "-n", "--", path)
	} else {
		args = append(args, "--", path, "--version")
	}
	if err := runner.Run(check, "bash", args...); err != nil {
		return fmt.Errorf("companion self-test: %w", err)
	}
	return nil
}
