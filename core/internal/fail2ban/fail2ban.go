// Package fail2ban manages the Adam SSH jail through the distribution service.
package fail2ban

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/packages"
	"github.com/siyep/nowhere-/core/internal/service"
)

type Manager struct {
	Control        service.Controller
	Pkg            packages.Manager
	Runner         execx.Runner
	RecoveryReport func(message, details string)
}

var ErrInstallPackage = errors.New("failed to install the Fail2ban package")
var ErrRemovePackage = errors.New("failed to remove the Fail2ban package")
var ErrReloadAfterRemoval = errors.New("failed to reload Fail2ban after removing the managed jail")

func Installed() bool {
	_, err := exec.LookPath("fail2ban-client")
	return err == nil
}

func (m Manager) Install(ctx context.Context, protectSSHClient bool) error {
	settings, err := readSettings()
	if err != nil {
		return err
	}
	settings.Backend = m.backend(ctx)
	pkgs := []string{"fail2ban"}
	if settings.Backend == "systemd" {
		pkgs = append(pkgs, "python3-systemd")
	}
	if _, err := exec.LookPath("nft"); err != nil && m.Runner.Run(ctx, "iptables", "-L", "-n") != nil {
		pkgs = append(pkgs, "nftables")
	}
	if err := m.Pkg.Install(ctx, pkgs...); err != nil {
		return fmt.Errorf("%w: %w", ErrInstallPackage, err)
	}
	if client, ok := SSHClient(); ok && protectSSHClient && !ignored(settings.IgnoreIP, client) {
		settings.IgnoreIP += " " + client.String()
	}
	return m.reconfigure(ctx, settings)
}

func SSHClient() (netip.Addr, bool) {
	fields := strings.Fields(os.Getenv("SSH_CONNECTION"))
	if len(fields) != 4 {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(fields[0])
	return ip.Unmap(), err == nil && ip.Zone() == ""
}

func ignored(list string, addr netip.Addr) bool {
	for _, entry := range strings.Fields(list) {
		if entry == addr.String() {
			return true
		}
		if prefix, err := netip.ParsePrefix(entry); err == nil && prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func (m Manager) SetBanTime(ctx context.Context, input string) error {
	if !hasManagedJail() {
		return fmt.Errorf("managed Fail2ban jail is missing; run adam f2b install")
	}
	value, err := NormalizeBanTime(input)
	if err != nil {
		return err
	}
	settings, err := readSettings()
	if err != nil {
		return err
	}
	settings.BanTime = value
	return m.reconfigure(ctx, settings)
}

func Policy() (banTime, window, retries, whitelist string, err error) {
	if !hasManagedJail() {
		return "", "", "", "", fmt.Errorf("managed Fail2ban jail is missing; run adam f2b install")
	}
	cfg, err := readSettings()
	return cfg.BanTime, cfg.FindTime, cfg.MaxRetry, cfg.IgnoreIP, err
}

func (m Manager) SetTrigger(ctx context.Context, retries, window string) error {
	cfg, err := readSettings()
	if err != nil {
		return err
	}
	window, err = NormalizeBanTime(window)
	if err != nil || window == "-1" {
		return fmt.Errorf("invalid Fail2ban findtime")
	}
	cfg.MaxRetry, cfg.FindTime = retries, window
	return m.reconfigure(ctx, cfg)
}

func (m Manager) EditWhitelist(ctx context.Context, input string, add bool) (string, bool, error) {
	addr, addrErr := netip.ParseAddr(input)
	_, networkErr := netip.ParsePrefix(input)
	if networkErr != nil && (addrErr != nil || addr.Zone() != "") {
		return "", false, fmt.Errorf("invalid IP address or CIDR")
	}
	cfg, err := readSettings()
	if err != nil {
		return "", false, err
	}
	list := strings.Fields(cfg.IgnoreIP)
	exists := slices.Contains(list, input)
	if exists == add {
		return cfg.IgnoreIP, false, nil
	}
	if add {
		list = append(list, input)
	} else {
		list = slices.DeleteFunc(list, func(item string) bool { return item == input })
		if len(list) == 0 {
			list = []string{"127.0.0.1/8", "::1"}
		}
	}
	cfg.IgnoreIP = strings.Join(list, " ")
	return cfg.IgnoreIP, true, m.reconfigure(ctx, cfg)
}

func (m Manager) Restart(ctx context.Context) error {
	if !hasManagedJail() {
		return m.activate(ctx, false)
	}
	settings, err := readSettings()
	if err != nil {
		return err
	}
	return m.reconfigure(ctx, settings)
}

func (m Manager) Start(ctx context.Context) error {
	if m.Control.Init != "none" {
		if err := m.Control.Control(ctx, "enable", "fail2ban"); err != nil {
			return err
		}
		if err := m.Control.Control(ctx, "start", "fail2ban"); err != nil {
			if hasManagedJail() {
				return m.recover(ctx, err)
			}
			return err
		}
	}
	err := m.ready(ctx, hasManagedJail())
	if err != nil && hasManagedJail() {
		return m.recover(ctx, err)
	}
	return err
}

func (m Manager) Stop(ctx context.Context) error {
	if err := m.Control.Control(ctx, "disable", "fail2ban"); err != nil {
		return err
	}
	if m.Control.Control(ctx, "is-active", "fail2ban") == nil {
		return fmt.Errorf("Fail2ban is still running")
	}
	return nil
}

func (m Manager) reconfigure(ctx context.Context, cfg settings) error {
	var previous []byte
	var err error
	hadJail := hasManagedJail()
	if hadJail {
		previous, err = os.ReadFile(jailFile)
		if err != nil {
			return err
		}
	}
	if err := m.writeJail(ctx, cfg); err != nil {
		return err
	}
	if first := m.activate(ctx, true); first != nil {
		if err := m.recover(ctx, first); err != nil {
			if hadJail {
				if restoreErr := publishJail(previous); restoreErr != nil {
					return errors.Join(err, fmt.Errorf("restore previous Fail2ban jail: %w", restoreErr))
				}
			} else if removeErr := os.Remove(jailFile); removeErr != nil && !os.IsNotExist(removeErr) {
				return errors.Join(err, removeErr)
			}
			if m.Control.Init != "none" {
				restoreCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				restartErr := m.Control.Control(restoreCtx, "restart", "fail2ban")
				cancel()
				return errors.Join(err, restartErr)
			}
			return err
		}
	}
	return nil
}

func (m Manager) activate(ctx context.Context, managed bool) error {
	if m.Control.Init != "none" {
		if err := m.Control.Control(ctx, "enable", "fail2ban"); err != nil {
			return err
		}
		if err := m.Control.Control(ctx, "restart", "fail2ban"); err != nil {
			return err
		}
	}
	return m.ready(ctx, managed)
}

func (m Manager) ready(ctx context.Context, managed bool) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return service.WaitHealthy(ctx, func() error {
		runner := execx.Runner{Env: []string{"LC_ALL=C"}}
		if err := runner.Run(ctx, "fail2ban-client", "ping"); err != nil {
			return err
		}
		if managed {
			return runner.Run(ctx, "fail2ban-client", "status", "sshd")
		}
		return nil
	})
}

func (m Manager) recover(ctx context.Context, original error) (result error) {
	report := m.RecoveryReport
	if report == nil {
		report = func(string, string) {}
	}
	defer func() {
		if result != nil && m.RecoveryReport != nil {
			logs, _ := m.Runner.CombinedOutput(ctx, "journalctl", "-u", "fail2ban", "-n", "30", "--no-pager")
			report("Fail2ban 仍未能正常启动，最近日志：", strings.TrimSpace(string(logs)))
		}
	}()
	journal, _ := m.Runner.CombinedOutput(ctx, "journalctl", "-u", "fail2ban", "-n", "40", "--no-pager")
	configTest, _ := m.Runner.CombinedOutput(ctx, "fail2ban-client", "-t")
	log := strings.ToLower(string(journal) + "\n" + string(configTest))
	if strings.Contains(log, "asynchat") || strings.Contains(log, "asyncore") {
		report("fail2ban 与当前 Python 版本不兼容（缺 asynchat/asyncore，常见于 Ubuntu 24.04 的初版软件包），尝试升级 fail2ban ...", "")
		err := m.Pkg.Upgrade(ctx, "fail2ban")
		retry := m.activate(ctx, true)
		if retry == nil {
			return nil
		}
		original = errors.Join(original, err, retry)
	}
	if m.Control.Init != "systemd" {
		return original
	}
	cfg, err := readSettings()
	if err != nil {
		return errors.Join(original, err)
	}
	if cfg.Backend == "systemd" && !strings.Contains(log, "systemd") &&
		m.Runner.Run(ctx, "python3", "-c", "import systemd") == nil {
		return original
	}
	if cfg.Backend == "systemd" {
		report("补装 python3-systemd 并重试 systemd 后端 ...", "")
	} else {
		report("按日志文件方式启动失败（常见原因：系统没有 /var/log/auth.log），改用 systemd journal 后端重试 ...", "")
	}
	err = m.Pkg.Install(ctx, "python3-systemd")
	if err != nil {
		return errors.Join(original, err)
	}
	if cfg.Backend != "systemd" {
		cfg.Backend = "systemd"
		if err := m.writeJail(ctx, cfg); err != nil {
			return errors.Join(original, err)
		}
	}
	if err := m.activate(ctx, true); err != nil {
		return errors.Join(original, err)
	}
	return nil
}

func (m Manager) ChangeBan(ctx context.Context, action, address string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(address))
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("invalid IP address %q", address)
	}
	addr = addr.Unmap()
	var apply error
	switch action {
	case "ban":
		if client, ok := SSHClient(); ok && addr == client {
			return addr, fmt.Errorf("refusing to ban the current SSH client's IP address")
		}
		apply = m.Runner.Run(ctx, "fail2ban-client", "set", "sshd", "banip", addr.String())
	case "unban":
		apply = m.Runner.Run(ctx, "fail2ban-client", "unban", addr.String())
		if apply != nil {
			apply = m.Runner.Run(ctx, "fail2ban-client", "set", "sshd", "unbanip", addr.String())
		}
	default:
		apply = fmt.Errorf("invalid Fail2ban action %q", action)
	}
	return addr, apply
}

func (m Manager) UnbanAll(ctx context.Context) error {
	return m.Runner.Run(ctx, "fail2ban-client", "unban", "--all")
}

func (m Manager) ShowStatus(ctx context.Context, output io.Writer) error {
	runner := m.Runner
	runner.Out = output
	if m.Control.Init == "systemd" {
		_ = runner.Run(ctx, "systemctl", "status", "--no-pager", "--", "fail2ban")
	}
	if hasManagedJail() {
		data, err := os.ReadFile(jailFile)
		if err != nil {
			return err
		}
		fmt.Fprintln(output, strings.TrimSpace(string(data)))
	}
	jails, err := m.Banned(ctx)
	if err == nil {
		for _, status := range jails {
			fmt.Fprint(output, status)
		}
	}
	return nil
}

func (m Manager) Banned(ctx context.Context) ([]string, error) {
	runner := execx.Runner{Env: []string{"LC_ALL=C"}}
	all, err := runner.Output(ctx, "fail2ban-client", "status")
	if err != nil {
		return nil, err
	}
	var statuses []string
	for line := range strings.SplitSeq(string(all), "\n") {
		_, list, ok := strings.Cut(line, "Jail list:")
		if !ok {
			continue
		}
		for _, jail := range strings.Fields(strings.ReplaceAll(list, ",", " ")) {
			if !jailName.MatchString(jail) {
				continue
			}
			out, err := runner.Output(ctx, "fail2ban-client", "status", jail)
			if err != nil {
				return nil, err
			}
			statuses = append(statuses, string(out))
		}
	}
	return statuses, nil
}

func (m Manager) RecentEvents(ctx context.Context) ([]string, error) {
	var input io.Reader
	file, err := os.Open("/var/log/fail2ban.log")
	if err == nil {
		defer file.Close()
		input = file
	} else {
		logs, err := m.Runner.Output(ctx, "journalctl", "-u", "fail2ban", "-n", "2000", "--no-pager")
		if err != nil {
			return nil, err
		}
		input = strings.NewReader(string(logs))
	}
	const max = 20
	scan := bufio.NewScanner(input)
	var entries []string
	for scan.Scan() {
		line := scan.Text()
		if strings.Contains(line, "] Ban ") || strings.Contains(line, "] Unban ") || strings.Contains(line, "] Restore Ban ") {
			if len(entries) == max {
				copy(entries, entries[1:])
				entries = entries[:max-1]
			}
			entries = append(entries, line)
		}
	}
	return entries, scan.Err()
}

func (m Manager) Uninstall(ctx context.Context, removePackage bool) error {
	if removePackage {
		if err := m.Stop(ctx); err != nil {
			return err
		}
	}
	if err := os.Remove(jailFile); err != nil && !os.IsNotExist(err) {
		return err
	}
	if removePackage {
		if err := m.Pkg.Remove(ctx, "fail2ban"); err != nil {
			return fmt.Errorf("%w: %w", ErrRemovePackage, err)
		}
		return nil
	}
	if err := m.activate(ctx, false); err != nil {
		return fmt.Errorf("%w: %w", ErrReloadAfterRemoval, err)
	}
	return nil
}

func hasManagedJail() bool {
	info, err := os.Lstat(jailFile)
	return err == nil && info.Mode().IsRegular()
}
