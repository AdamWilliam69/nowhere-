package xray

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/nowhere/acme"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

type fileChange struct {
	path   string
	mode   os.FileMode
	gid    int
	before []byte
	after  []byte
}

func stageFile(path string, mode os.FileMode, gid int, after []byte) (fileChange, error) {
	change := fileChange{path: path, mode: mode, gid: gid, after: after}
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return change, nil
	}
	if err != nil {
		return change, err
	}
	if !info.Mode().IsRegular() {
		return change, fmt.Errorf("Xray managed file must be a regular file: %s", path)
	}
	change.before, err = os.ReadFile(path)
	return change, err
}

func (c fileChange) write(data []byte) error {
	if data == nil {
		err := os.Remove(c.path)
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if err := config.WriteAtomic(c.path, data, c.mode); err != nil {
		return err
	}
	return service.ProtectPath(c.path, c.mode, c.gid)
}

func configureDir(dir string, mode os.FileMode, gid int) error {
	if err := os.Mkdir(dir, mode); err != nil && !os.IsExist(err) {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("Xray managed directory must be a directory: %s", dir)
	}
	return service.ProtectPath(dir, mode, gid)
}

func installed() bool {
	info, err := os.Lstat(binary)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}

func Repair(ctx context.Context, ctl service.Controller) error {
	if !installed() {
		return fmt.Errorf("Xray is not installed")
	}
	return reconcile(ctx, ctl, 15, true, true)
}

// Daily refreshes externally managed certificates, origin certificates and REALITY names.
func Daily(ctx context.Context, ctl service.Controller) error {
	if !installed() {
		return nil
	}
	nodes, err := loadNodes()
	if err != nil {
		return err
	}
	var renewalErrors error
	seen := make(map[string]bool)
	for _, n := range nodes {
		settings := n.settings
		domain, method := settings["N_DOMAIN"], settings["N_CERT_METHOD"]
		chain, key := settings["N_CERT_SRC"], settings["N_KEY_SRC"]
		if method == "" || !config.IsValidDomain(domain) || seen[chain] || !acme.Due(chain, time.Now()) {
			continue
		}
		seen[chain] = true
		if err := acme.RenewDomain(ctx, ctl, method, domain, chain, key); err != nil {
			renewalErrors = errors.Join(renewalErrors, fmt.Errorf("renew Xray certificate for %s: %w", domain, err))
		}
	}
	return errors.Join(renewalErrors, reconcile(ctx, ctl, 30, false, true))
}

// SyncCertificates refreshes Xray certificates without changing node routing.
func SyncCertificates(ctx context.Context, ctl service.Controller) error {
	if !installed() {
		return nil
	}
	return reconcile(ctx, ctl, 30, false, false)
}

func reconcile(ctx context.Context, ctl service.Controller, minCertDays int, repair, syncReality bool) (result error) {
	lease, err := acquire(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	gid, err := service.EnsureSystemUser(ctx, unit)
	if err != nil {
		return err
	}
	if err := protectPaths(gid, repair); err != nil {
		return err
	}
	nodes, err := loadNodes()
	if err != nil {
		return err
	}
	forwards, err := forwardRules()
	if err != nil {
		return err
	}
	changes, certErrors := stageCertificates(nodes, gid, minCertDays)
	if certErrors != nil && ctl.Runner.Err != nil {
		fmt.Fprintln(ctl.Runner.Err, certErrors)
	}
	if repair {
		fixClock(ctx, ctl)
		state, err := config.ParseSafeEnvFile(StatePath, nil)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		blockChina := state["XRAY_CN_BLOCK"] != "0"
		if blockChina {
			ensureGeo(ctx, ctl)
		}
		files, err := baseChanges(forwards, blockChina, gid)
		if err != nil {
			return err
		}
		changes = append(changes, files...)
	}
	for _, n := range nodes {
		if !syncReality || (n.settings["N_TYPE"] != "vision" && n.settings["N_TYPE"] != "xhttp-reality") {
			continue
		}
		change, err := stageFile(filepath.Join(fragmentDir, "10-in-"+n.tag+".json"), 0o640, gid, nil)
		if err != nil {
			return err
		}
		if change.before == nil {
			continue
		}
		change.after, err = reconcileReality(n, change.before)
		if err != nil {
			return err
		}
		changes = append(changes, change)
	}

	running := ctl.Init != "none" && ctl.Control(ctx, "is-active", unit) == nil
	var applied []fileChange
	restarted := false
	defer func() {
		if result == nil {
			return
		}
		for i := len(applied) - 1; i >= 0; i-- {
			result = errors.Join(result, applied[i].write(applied[i].before))
		}
		if restarted {
			recovery, stop := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
			defer stop()
			action := "stop"
			if running {
				action = "restart"
			}
			result = errors.Join(result, reloadInit(recovery, ctl), ctl.Control(recovery, action, unit))
		}
	}()
	for _, change := range changes {
		if bytes.Equal(change.before, change.after) {
			continue
		}
		applied = append(applied, change)
		if err := change.write(change.after); err != nil {
			return err
		}
	}
	if !repair && len(applied) == 0 {
		return nil
	}
	active := len(nodes)+len(forwards) > 0
	if active {
		if err := validateConfig(ctx, ctl, binary, binaryDir); err != nil {
			return err
		}
	}
	if ctl.Init == "none" || (!repair && !running) {
		if ctl.Init == "none" && active {
			ctl.Report("无 init 环境，Xray 配置校验通过，服务未启动")
		}
		return nil
	}
	if repair {
		previous, err := unitFile(ctl)
		if err != nil {
			return err
		}
		applied = append(applied, previous)
		if err := installUnit(ctl); err != nil {
			return err
		}
		if err := reloadInit(ctx, ctl); err != nil {
			return err
		}
		if !active {
			if ctl.Control(ctx, "is-enabled", unit) == nil || running {
				if err := ctl.Control(ctx, "disable", unit); err != nil {
					return err
				}
			}
			ctl.Report("当前没有节点与转发规则，Xray 服务已停止")
			return nil
		}
		_ = ctl.Control(ctx, "reset-failed", unit)
	}
	restarted = true
	if err := ctl.Control(ctx, "restart", unit); err != nil {
		return err
	}
	err = waitForXray(ctx, ctl, listeners(nodes, forwards))
	if err == nil && repair {
		return ctl.Control(ctx, "enable", unit)
	}
	return err
}

func baseChanges(forwards []inbound, blockChina bool, gid int) ([]fileChange, error) {
	var changes []fileChange
	base, err := renderBase(forwards, blockChina, hasData("geoip.dat"), hasData("geosite.dat"))
	if err != nil {
		return nil, err
	}
	var forwardJSON []byte
	if len(forwards) > 0 {
		forwardJSON, err = formatted(map[string][]inbound{"inbounds": forwards})
		if err != nil {
			return nil, err
		}
	}
	for _, file := range []struct {
		name string
		data []byte
	}{
		{"00-base.json", base}, {"20-forward.json", forwardJSON},
	} {
		change, err := stageFile(filepath.Join(fragmentDir, file.name), 0o640, gid, file.data)
		if err != nil {
			return nil, err
		}
		changes = append(changes, change)
	}
	return changes, nil
}

func validateConfig(ctx context.Context, ctl service.Controller, executable, assets string) error {
	testCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	runner := ctl.Runner
	runner.Env = append(append([]string{}, runner.Env...), "XRAY_LOCATION_ASSET="+assets)
	if err := runner.Run(testCtx, executable, "run", "-test", "-confdir", fragmentDir); err != nil {
		return fmt.Errorf("Xray configuration validation failed: %w", err)
	}
	return nil
}

func waitForXray(ctx context.Context, ctl service.Controller, expected []ports.Reservation) error {
	wait, cancel := context.WithTimeout(ctx, 9*time.Second)
	defer cancel()
	return service.WaitHealthy(wait, func() error {
		if err := ctl.Control(wait, "is-active", unit); err != nil {
			return err
		}
		for _, listener := range expected {
			ok, err := ports.Listening(wait, "", listener.Port, listener.Proto)
			if err == nil && !ok {
				return fmt.Errorf("Xray is not listening on %s", listener.Spec())
			}
		}
		return nil
	})
}

func reloadInit(ctx context.Context, ctl service.Controller) error {
	if ctl.Init == "systemd" {
		return ctl.Runner.Run(ctx, "systemctl", "daemon-reload")
	}
	return nil
}

func protectPaths(gid int, repair bool) error {
	for _, dir := range []string{configDir, fragmentDir, certDir} {
		if err := configureDir(dir, 0o750, gid); err != nil {
			return err
		}
	}
	for _, dir := range []string{nodeDir, forwardDir} {
		if err := configureDir(dir, 0o700, 0); err != nil {
			return err
		}
	}
	for _, dir := range []string{nodeDir, forwardDir, fragmentDir} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			mode, group, suffix := os.FileMode(0o600), 0, ".env"
			if dir == fragmentDir {
				mode, group, suffix = 0o640, gid, ".json"
			}
			if !strings.HasSuffix(entry.Name(), suffix) {
				continue
			}
			if !entry.Type().IsRegular() {
				if dir == fragmentDir {
					return fmt.Errorf("Xray configuration fragment must be a regular file: %s", entry.Name())
				}
				continue
			}
			if err := service.ProtectPath(filepath.Join(dir, entry.Name()), mode, group); err != nil {
				return err
			}
		}
	}
	if repair {
		if err := configureDir(binaryDir, 0o755, 0); err != nil {
			return err
		}
		if err := service.ProtectPath(binary, 0o755, 0); err != nil {
			return err
		}
	}
	return service.ProtectPath(StatePath, 0o600, 0)
}

func hasData(name string) bool {
	info, err := os.Lstat(filepath.Join(binaryDir, name))
	return err == nil && info.Mode().IsRegular() && info.Size() > 0
}

func ensureGeo(ctx context.Context, ctl service.Controller) {
	client := netdl.New()
	for _, asset := range []struct{ name, url string }{
		{"geoip.dat", "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat"},
		{"geosite.dat", "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat"},
	} {
		if hasData(asset.name) {
			continue
		}
		for attempt := 0; attempt < 2; attempt++ {
			checksum, err := client.Read(ctx, asset.url+".sha256sum", 4096)
			fields := strings.Fields(string(checksum))
			if err != nil || len(fields) == 0 {
				continue
			}
			dest := filepath.Join(binaryDir, asset.name)
			if err := client.Download(ctx, asset.url, dest, fields[0], 128<<20); err == nil {
				if stat, err := os.Stat(dest); err == nil && stat.Size() > 10240 {
					_ = service.ProtectPath(dest, 0o644, 0)
					ctl.Report("geo 数据已就位（官方 .sha256sum 校验通过）", asset.name)
					break
				}
				_ = os.Remove(dest)
			}
		}
	}
}

func ClockSync(ctx context.Context, ctl service.Controller) string {
	check, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	output, _ := ctl.Runner.Output(check, "timedatectl", "show", "-p", "NTPSynchronized", "--value")
	status := strings.TrimSpace(string(output))
	if status != "yes" && status != "no" {
		output, _ = ctl.Runner.Output(check, "chronyc", "tracking")
		for line := range strings.SplitSeq(strings.ToLower(string(output)), "\n") {
			key, value, _ := strings.Cut(line, ":")
			if strings.TrimSpace(key) != "leap status" {
				continue
			}
			switch strings.TrimSpace(value) {
			case "normal":
				status = "yes"
			case "not synchronised":
				status = "no"
			}
			break
		}
	}
	if status != "yes" && status != "no" {
		if _, err := exec.LookPath("ntpstat"); err == nil {
			if ctl.Runner.Run(check, "ntpstat") == nil {
				status = "yes"
			} else {
				status = "no"
			}
		}
	}
	return status
}

func fixClock(ctx context.Context, ctl service.Controller) {
	if ClockSync(ctx, ctl) != "no" {
		return
	}
	fix, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_ = ctl.Runner.Run(fix, "timedatectl", "set-ntp", "true")
	if ctl.Init != "systemd" {
		return
	}
	for _, candidate := range []string{"systemd-timesyncd", "chrony", "chronyd"} {
		files, err := ctl.Runner.Output(fix, "systemctl", "list-unit-files", candidate+".service", "--no-legend")
		if err == nil && strings.HasPrefix(strings.TrimSpace(string(files)), candidate+".service ") {
			_ = ctl.Runner.Run(fix, "systemctl", "enable", "--now", candidate)
			break
		}
	}
}
