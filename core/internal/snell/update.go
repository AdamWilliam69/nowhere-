package snell

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

const statePath = configDir + "/adam-snell.env"
const versionPath = configDir + "/version.txt"
const downloadAuditPath = configDir + "/download-sha256.txt"
const supportedMajor = 6

func AutoUpdate(ctx context.Context, ctl service.Controller) (string, error) {
	info, err := os.Lstat(Binary)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("Snell binary must be a regular executable")
	}
	state, err := config.ParseSafeEnvFile(statePath, nil)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil || state["SNELL_AUTO_UPDATE"] != "1" {
		return "", err
	}
	return updateLocked(ctx, ctl, state["SNELL_CHANNEL"], true, UpdateUI{})
}

func upgrade(ctx context.Context, ctl service.Controller, candidate, tag string) error {
	stateDir, err := os.Lstat(configDir)
	if err != nil || !stateDir.IsDir() {
		return fmt.Errorf("Snell state directory must be a regular directory")
	}

	type listener struct {
		unit string
		port int
	}
	main, extras := ports.SnellPorts(ports.Paths{SnellConf: mainConfig, SnellPortDir: extraDir})
	all := []listener{{"snell", main}}
	for _, p := range extras {
		all = append(all, listener{"snell-port@" + strconv.Itoa(p), p})
	}
	var running []listener
	if ctl.Init != "none" {
		for _, unit := range all {
			if unit.port > 0 && (ctl.Control(ctx, "is-active", unit.unit) == nil || ctl.Control(ctx, "is-enabled", unit.unit) == nil) {
				running = append(running, unit)
			}
		}
	}
	var restart, health func() error
	if len(running) > 0 {
		restart = func() error {
			start, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			var err error
			for _, unit := range running {
				err = errors.Join(err, ctl.Control(start, "restart", unit.unit))
			}
			return err
		}
		health = func() error {
			wait, cancel := context.WithTimeout(context.WithoutCancel(ctx), 14*time.Second)
			defer cancel()
			return service.WaitHealthy(wait, func() error {
				for _, unit := range running {
					if err := ctl.Control(wait, "is-active", unit.unit); err != nil {
						return err
					}
					ok, err := ports.Listening(wait, "", unit.port, "tcp")
					if err != nil {
						return err
					}
					if !ok {
						return fmt.Errorf("%s is not listening on %d/tcp", unit.unit, unit.port)
					}
				}
				return nil
			})
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := service.UpgradeBinaryWithCommit(Binary, candidate, Binary+".previous", restart, health, func() error {
		return config.WriteAtomic(versionPath, []byte(tag+"\n"), 0o644)
	}); err != nil {
		return err
	}
	return nil
}

func installedTag(ctx context.Context) (string, error) {
	if info, err := os.Lstat(versionPath); err == nil && info.Mode().IsRegular() && info.Size() <= 128 {
		if data, err := os.ReadFile(versionPath); err == nil {
			version := strings.TrimSpace(string(data))
			if match := releaseTag.FindString(version); match != "" && match == version {
				return version, nil
			}
		}
	}
	return readVersion(ctx, Binary)
}

func readVersion(ctx context.Context, path string) (string, error) {
	wait, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	output, err := (execx.Runner{}).CombinedOutput(wait, path, "-v")
	text := strings.ToLower(string(output))
	if wait.Err() != nil {
		return "", wait.Err()
	}
	_, ran := execx.ExitCode(err)
	if !ran || strings.Contains(text, "cannot execute") || strings.Contains(text, "glibc") || strings.Contains(text, "error while loading shared libraries") {
		return "", fmt.Errorf("Snell binary cannot be executed")
	}
	tag := releaseTag.FindString(text)
	if tag == "" {
		return "", fmt.Errorf("Snell binary did not report a version")
	}
	return tag, nil
}

func fetch(ctx context.Context, client *netdl.Client, tag, arch, dir string) (string, error) {
	// Surge publishes the archive over HTTPS without a separate digest. Check
	// the ZIP CRC, ELF and executable version before offering it for activation.
	data, err := client.Read(ctx, archiveURL(tag, arch), 64<<20)
	if err != nil {
		return "", err
	}
	source := filepath.Join(dir, "snell.zip")
	if err := os.WriteFile(source, data, 0o600); err != nil {
		return "", err
	}
	candidate := filepath.Join(dir, "snell-server")
	if err := netdl.ExtractMember(source, candidate, "snell-server", 64<<20); err != nil {
		return "", err
	}
	if err := netdl.VerifyELF(candidate); err != nil {
		return "", err
	}
	if err := os.Chmod(candidate, 0o755); err != nil {
		return "", err
	}
	actual, err := readVersion(ctx, candidate)
	if err != nil {
		return "", err
	}
	numeric := tag
	if match := probeTag.FindStringSubmatch(tag); match != nil {
		numeric = "v" + strings.Join(match[1:4], ".")
	}
	if actual != tag && actual != numeric {
		return "", fmt.Errorf("downloaded Snell %s reported %s", tag, actual)
	}
	return candidate, nil
}

// auditDownload records the verified candidate before activation, including
// candidates whose service activation later rolls back.
func auditDownload(control service.Controller, localize func(string, ...any), path, tag, arch string) {
	report := func(label, english string, value any) {
		if localize != nil {
			localize(label, value)
			return
		}
		if control.Progress != nil {
			control.Report(label, value)
		} else if control.Runner.Out != nil {
			fmt.Fprintln(control.Runner.Out, english, value)
		}
	}
	binary, err := os.Open(path)
	if err == nil {
		hash := sha256.New()
		_, err = io.Copy(hash, binary)
		err = errors.Join(err, binary.Close())
		if err == nil {
			sum := fmt.Sprintf("%x", hash.Sum(nil))
			report("Snell SHA-256（本地计算，官方未提供摘要）：", "Snell SHA-256 (locally computed for audit):", sum)
			record := fmt.Sprintf("%s %s %s\n", tag, arch, sum)
			err = config.WriteAtomic(downloadAuditPath, []byte(record), 0o600)
		}
	}
	if err != nil {
		report("无法记录 Snell SHA-256：", "Could not record the Snell SHA-256:", err)
	}
}
