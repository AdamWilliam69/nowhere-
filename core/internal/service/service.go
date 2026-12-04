package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
)

// Capabilities reports detected OS, init, firewall, virtualization, and kernel features.
type Capabilities struct {
	Distro          string `json:"distro"`
	PkgMgr          string `json:"pkg_mgr"`
	Init            string `json:"init"`
	Firewall        string `json:"firewall"`
	Scheduler       string `json:"scheduler"`
	Virt            string `json:"virt"`
	XanModSupported bool   `json:"xanmod_supported"`
	ReservedPortsRW bool   `json:"ip_local_reserved_ports_rw"`
}

// DetectDistro parses osReleasePath (default /etc/os-release) into debian/rhel/alpine/unknown.
func DetectDistro(osReleasePath string) string {
	if osReleasePath == "" {
		osReleasePath = "/etc/os-release"
	}
	raw, err := os.ReadFile(osReleasePath)
	if err != nil {
		if _, err2 := os.Stat("/etc/alpine-release"); err2 == nil {
			return "alpine"
		}
		return "unknown"
	}
	var id, idLike string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ID=") {
			id = strings.ToLower(strings.Trim(strings.TrimPrefix(line, "ID="), `"'`))
		} else if strings.HasPrefix(line, "ID_LIKE=") {
			idLike = strings.ToLower(strings.Trim(strings.TrimPrefix(line, "ID_LIKE="), `"'`))
		}
	}
	switch id {
	case "debian", "ubuntu", "kali", "raspbian", "linuxmint":
		return "debian"
	case "rhel", "centos", "rocky", "almalinux", "fedora", "ol", "amzn":
		return "rhel"
	case "alpine":
		return "alpine"
	}
	padded := " " + idLike + " "
	switch {
	case strings.Contains(padded, " debian "), strings.Contains(padded, " ubuntu "):
		return "debian"
	case strings.Contains(padded, " rhel "), strings.Contains(padded, " fedora "), strings.Contains(padded, " centos "):
		return "rhel"
	case strings.Contains(padded, " alpine "):
		return "alpine"
	default:
		return "unknown"
	}
}

// DetectInit returns systemd, openrc, or none (honors override if non-empty).
func DetectInit(override string) string {
	if override != "" {
		return override
	}
	if st, err := os.Stat("/run/systemd/system"); err == nil && st.IsDir() {
		if _, err := exec.LookPath("systemctl"); err == nil {
			return "systemd"
		}
	}
	if _, err := exec.LookPath("rc-service"); err == nil {
		if _, err1 := os.Stat("/run/openrc"); err1 == nil {
			return "openrc"
		}
		if _, err2 := os.Stat("/sbin/openrc-run"); err2 == nil {
			return "openrc"
		}
	}
	return "none"
}

// DetectVirt detects container/virtualization environment safely without failing on missing tools.
func DetectVirt() string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if out, err := (execx.Runner{}).Output(ctx, "systemd-detect-virt"); err == nil {
		v := strings.TrimSpace(string(out))
		if v != "" && v != "none" {
			return v
		}
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return "docker"
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		return "podman"
	}
	if raw, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		s := string(raw)
		for _, tok := range []string{"docker", "lxc", "kubepods", "containerd"} {
			if strings.Contains(s, tok) {
				return "container"
			}
		}
	}
	return "none"
}

// DetectPkgMgr returns apt, dnf, yum, apk, or none.
func DetectPkgMgr() string {
	for _, m := range [][2]string{{"apt-get", "apt"}, {"dnf", "dnf"}, {"yum", "yum"}, {"apk", "apk"}} {
		if _, err := exec.LookPath(m[0]); err == nil {
			return m[1]
		}
	}
	return "none"
}

// DetectFirewall returns ufw, firewalld, nft, or none.
func DetectFirewall() string {
	for _, m := range [][2]string{{"ufw", "ufw"}, {"firewall-cmd", "firewalld"}, {"nft", "nft"}} {
		if _, err := exec.LookPath(m[0]); err == nil {
			return m[1]
		}
	}
	return "none"
}

// DetectCapabilities builds the complete host capability summary.
func DetectCapabilities(osReleasePath, initOverride string) Capabilities {
	distro := DetectDistro(osReleasePath)
	initB := DetectInit(initOverride)
	virt := DetectVirt()
	sched := "none"
	if initB == "systemd" {
		sched = "systemd-timer"
	} else {
		_, crond := exec.LookPath("crond")
		_, crontab := exec.LookPath("crontab")
		if st, err := os.Stat("/etc/cron.d"); (err == nil && st.IsDir()) || crond == nil || crontab == nil {
			sched = "cron"
		}
	}
	isContainer := false
	switch virt {
	case "docker", "podman", "lxc", "lxc-libvirt", "openvz", "systemd-nspawn", "wsl", "container":
		isContainer = true
	}
	rsvRW := false
	if f, err := os.OpenFile("/proc/sys/net/ipv4/ip_local_reserved_ports", os.O_WRONLY, 0); err == nil {
		_ = f.Close()
		rsvRW = true
	}
	return Capabilities{
		Distro:          distro,
		PkgMgr:          DetectPkgMgr(),
		Init:            initB,
		Firewall:        DetectFirewall(),
		Scheduler:       sched,
		Virt:            virt,
		XanModSupported: distro == "debian" && runtime.GOARCH == "amd64" && !isContainer,
		ReservedPortsRW: rsvRW,
	}
}

// RequireCapability explicitly gates OS/init-dependent operations with clear errors.
func RequireCapability(caps Capabilities, name string) error {
	switch name {
	case "xanmod":
		if !caps.XanModSupported {
			return fmt.Errorf("xanmod unsupported on distro=%s arch=%s virt=%s", caps.Distro, runtime.GOARCH, caps.Virt)
		}
	case "init":
		if caps.Init == "none" {
			return fmt.Errorf("no supported init system (systemd/openrc) detected")
		}
	case "kernel_tuning":
		if !caps.ReservedPortsRW {
			return fmt.Errorf("kernel parameters are read-only or unavailable")
		}
	case "firewall":
		if caps.Firewall == "none" {
			return fmt.Errorf("no supported firewall backend (ufw/firewalld/nft) detected")
		}
	}
	return nil
}

// UnitSpec defines a managed service unit across systemd, OpenRC, and init-less containers.
type UnitSpec struct {
	Name         string
	Description  string
	ExecStart    string
	User         string
	Group        string
	ReadWriteDir string
	NetBindCap   bool
	NetRawCap    bool
	EnvFile      string
	Environment  []string
}

func (s UnitSpec) environmentLines(systemd bool) (string, error) {
	var text strings.Builder
	for _, pair := range s.Environment {
		key, value, ok := strings.Cut(pair, "=")
		if !ok || strings.Trim(key, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_") != "" || key == "" || (key[0] >= '0' && key[0] <= '9') || strings.ContainsAny(value, "\x00\r\n") {
			return "", fmt.Errorf("invalid service environment entry %q", key)
		}
		if systemd {
			fmt.Fprintf(&text, "Environment=%s\n", strconv.Quote(strings.ReplaceAll(pair, "%", "%%")))
		} else {
			fmt.Fprintf(&text, "export %s='%s'\n", key, strings.ReplaceAll(value, "'", "'\\''"))
		}
	}
	return text.String(), nil
}

func (s UnitSpec) capabilities() string {
	var caps []string
	if s.NetBindCap {
		caps = append(caps, "CAP_NET_BIND_SERVICE")
	}
	if s.NetRawCap {
		caps = append(caps, "CAP_NET_RAW")
	}
	return strings.Join(caps, " ")
}

// InstallUnit generates and writes a hardened systemd unit, OpenRC init script, or container manifest.
func InstallUnit(initBackend, baseDir string, spec UnitSpec) (string, error) {
	if spec.User == "" {
		spec.User = "root"
	}
	if spec.Group == "" {
		spec.Group = "root"
	}
	envVars, err := spec.environmentLines(initBackend == "systemd")
	if err != nil {
		return "", err
	}
	switch initBackend {
	case "systemd":
		if err := os.MkdirAll(baseDir, 0o755); err != nil {
			return "", err
		}
		caps := "CapabilityBoundingSet=\n"
		if values := spec.capabilities(); values != "" {
			caps = "AmbientCapabilities=" + values + "\nCapabilityBoundingSet=" + values + "\n"
		}
		envLine := ""
		if spec.EnvFile != "" {
			envLine = fmt.Sprintf("EnvironmentFile=-%s\n", spec.EnvFile)
		}
		rwLine := ""
		if spec.ReadWriteDir != "" {
			rwLine = fmt.Sprintf("ReadWritePaths=%s\n", spec.ReadWriteDir)
		}
		content := fmt.Sprintf(`[Unit]
Description=%s
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=%s
Group=%s
%s%sExecStart=%s
Restart=always
RestartSec=3
LimitNOFILE=1048576
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
%s%s
[Install]
WantedBy=multi-user.target
`, spec.Description, spec.User, spec.Group, envLine, envVars, spec.ExecStart, caps, rwLine)
		target := filepath.Join(baseDir, spec.Name+".service")
		return target, atomicWrite(target, []byte(content), 0o644)

	case "openrc":
		if err := os.MkdirAll(baseDir, 0o755); err != nil {
			return "", err
		}
		parts := strings.SplitN(spec.ExecStart, " ", 2)
		cmd := parts[0]
		args := ""
		if len(parts) == 2 {
			args = parts[1]
		}
		netBind := ""
		if values := spec.capabilities(); values != "" {
			netBind = "capabilities=\"" + strings.ToLower(values) + "\"\n"
		}
		content := fmt.Sprintf(`#!/sbin/openrc-run
# Managed by adam-core Unified Service Lifecycle Manager
name="%s"
description="%s"
command="%s"
command_args="%s"
command_user="%s:%s"
%s%scommand_background="yes"
pidfile="/run/%s.pid"

depend() {
    need net
    after firewall
}
`, spec.Name, spec.Description, cmd, args, spec.User, spec.Group, envVars, netBind, spec.Name)
		target := filepath.Join(baseDir, spec.Name)
		return target, atomicWrite(target, []byte(content), 0o755)

	default:
		if err := os.MkdirAll(baseDir, 0o750); err != nil {
			return "", err
		}
		content := fmt.Sprintf("SVC_NAME=%q\nSVC_DESC=%q\nSVC_USER=%q\nSVC_EXEC=%q\n",
			spec.Name, spec.Description, spec.User, spec.ExecStart)
		target := filepath.Join(baseDir, spec.Name+".env")
		return target, atomicWrite(target, []byte(content), 0o640)
	}
}

var ErrRolledBack = errors.New("rolled back to the previous binary")
var ErrRemovedFailedInstall = errors.New("removed the new binary after installation failed")

// UpgradeBinary atomically backs up targetBin -> backupBin, installs newBin -> targetBin,
// runs restartFn & healthFn, and automatically rolls back to backupBin if healthFn fails.
func UpgradeBinary(targetBin, newBin, backupBin string, restartFn func() error, healthFn func() error) error {
	return UpgradeBinaryWithCommit(targetBin, newBin, backupBin, restartFn, healthFn, nil)
}

// UpgradeBinaryWithCommit calls commit after the new binary passes activation and health checks.
// A commit failure restores the previous binary and service.
func UpgradeBinaryWithCommit(targetBin, newBin, backupBin string, restartFn, healthFn, commit func() error) error {
	return upgradeBinaryWithCommit(targetBin, newBin, backupBin, restartFn, healthFn, commit, nil)
}

func (c Controller) UpgradeBinaryWithCommit(targetBin, newBin, backupBin string, restartFn, healthFn, commit func() error) error {
	return upgradeBinaryWithCommit(targetBin, newBin, backupBin, restartFn, healthFn, commit, c.Progress)
}

func upgradeBinaryWithCommit(targetBin, newBin, backupBin string, restartFn, healthFn, commit func() error, report func(string, ...any)) error {
	if targetBin == newBin || targetBin == backupBin || newBin == backupBin {
		return fmt.Errorf("new, target and backup binary paths must differ")
	}
	newBytes, err := os.ReadFile(newBin)
	if err != nil {
		return fmt.Errorf("read new binary: %w", err)
	}
	previous, err := os.ReadFile(targetBin)
	hadPrevious := err == nil
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read existing binary: %w", err)
	}
	if hadPrevious {
		if err := atomicWrite(backupBin, previous, 0o755); err != nil {
			return fmt.Errorf("backup previous binary: %w", err)
		}
	}
	if err := atomicWrite(targetBin, newBytes, 0o755); err != nil {
		return fmt.Errorf("install new binary: %w", err)
	}
	activate := func() error {
		if restartFn != nil {
			if err := restartFn(); err != nil {
				return fmt.Errorf("restart service: %w", err)
			}
		}
		if healthFn != nil {
			if err := healthFn(); err != nil {
				return fmt.Errorf("check service health: %w", err)
			}
		}
		return nil
	}
	failed := activate()
	if failed == nil && commit != nil {
		if err := commit(); err != nil {
			failed = fmt.Errorf("commit binary upgrade: %w", err)
		}
	}
	if failed == nil {
		return nil
	}
	if !hadPrevious {
		if err := os.Remove(targetBin); err != nil {
			return errors.Join(failed, err)
		}
		return fmt.Errorf("%w: %w", ErrRemovedFailedInstall, failed)
	}
	if report != nil {
		report("新版本未能生效，正在回滚到上一版本")
	}
	if err := atomicWrite(targetBin, previous, 0o755); err != nil {
		return errors.Join(failed, fmt.Errorf("restore previous binary from %s: %w", backupBin, err))
	}
	if err := activate(); err != nil {
		return errors.Join(failed, fmt.Errorf("activate previous binary after rollback: %w", err))
	}
	return fmt.Errorf("%w: %w", ErrRolledBack, failed)
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".adam-svc-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}
