package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/maintenance"
	"github.com/siyep/nowhere-/core/internal/nowhere"
	"github.com/siyep/nowhere-/core/internal/nowhere/acme"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/proxy"
	"github.com/siyep/nowhere-/core/internal/realm"
	"github.com/siyep/nowhere-/core/internal/selfupdate"
	"github.com/siyep/nowhere-/core/internal/service"
	"github.com/siyep/nowhere-/core/internal/snell"
	"github.com/siyep/nowhere-/core/internal/xray"
)

const managerBinDir = "/usr/local/bin"

func handleUninstallScript(args []string, opts cliOpts, loc i18n.Localizer, out, stderr io.Writer) (removed bool, code int) {
	if len(args) != 0 {
		fmt.Fprintln(stderr, loc.T("用法"), "adam uninstall-script")
		if len(args) == 1 && args[0] == "--help" {
			return false, 0
		}
		return false, 1
	}
	if os.Geteuid() != 0 || os.Getenv("ADAM_ROOT_PREFIX") != "" {
		fmt.Fprintln(stderr, loc.T("此操作需要 root 权限"))
		return false, 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	ctl := service.Controller{Init: service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE")), Runner: execx.Runner{Out: out, Err: stderr}}
	n := nowhereCLI{control: ctl, ui: opts.prompter(stderr), opts: opts, loc: loc, out: out}
	removed, err := n.uninstallScript(ctx)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return false, 1
	}
	return removed, 0
}

func (n nowhereCLI) uninstallScript(ctx context.Context) (bool, error) {
	g := guide{n.out, n.ui, n.loc}
	g.heading("脚本卸载")
	g.print("此操作会停止并删除 Adam 安装的 Nowhere、Snell、Xray、Realm、Caddy 和 Cloudflare Tunnel，并卸载 Adam 自身。")
	ok, err := n.opts.confirmUninstall(n.ui, n.loc, n.out, n.loc.T("继续卸载脚本？")+" [y/N]: ")
	if err != nil || !ok {
		return false, err
	}
	paths := ports.Discover(ctx, "")
	rules := scriptFirewallRules(ports.Collect(paths), paths.SSHPorts)
	_, firewalld := ports.ActiveFirewallBackends(ctx)
	var removeRules, removeCredentials bool
	ask := func(label string) (bool, error) {
		answer, err := g.confirm(label, false)
		if err == io.EOF {
			g.print("已取消")
		}
		return answer, err
	}
	if len(rules) > 0 && (ports.UFWInstalled() || firewalld) {
		var specs []string
		for _, rule := range rules {
			specs = append(specs, rule.String())
		}
		g.print("可清理以下受管端口的防火墙放行规则（SSH 规则保留）：", strings.Join(specs, " "))
		removeRules, err = ask("同时删除这些防火墙放行规则？")
		if err != nil {
			return false, cancelOnEOF(err)
		}
	}
	if exists(acme.CloudflareCredentialsPath) {
		removeCredentials, err = ask("删除保存的 Cloudflare API 凭证（/etc/cloudflare/credentials.ini）？")
		if err != nil {
			return false, cancelOnEOF(err)
		}
	}
	purge, err := ask("彻底清除 /etc/nowhere（含密钥与证书文件）？")
	if err != nil {
		return false, cancelOnEOF(err)
	}
	ok, err = n.opts.confirmUninstall(n.ui, n.loc, n.out, n.loc.T("确认执行以上卸载？")+" [y/N]: ")
	if err != nil || !ok {
		return false, cancelOnEOF(err)
	}

	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	lease, err := lock.Acquire(wait, maintenance.LockPath)
	if err != nil {
		return false, err
	}
	defer lease.Close()
	updateLease, err := selfupdate.AcquireInstallLock(ctx, managerBinDir)
	if err != nil {
		return false, err
	}
	defer updateLease.Close()

	// Re-discover after taking the lock. Only remove rules the user approved.
	paths = ports.Discover(ctx, "")
	current := scriptFirewallRules(ports.Collect(paths), paths.SSHPorts)
	rules = slices.DeleteFunc(rules, func(rule ports.PortRange) bool { return !slices.Contains(current, rule) })
	xrayACME, _ := xrayRenewalUsers(n.control.Init)
	settings, _ := nowhere.Settings("portal")
	for _, module := range []struct {
		name string
		run  func(context.Context, service.Controller) error
	}{
		{"Nowhere", func(ctx context.Context, ctl service.Controller) error {
			return nowhere.UninstallLocked(ctx, ctl, purge)
		}},
		{"Snell", func(ctx context.Context, ctl service.Controller) error { return snell.UninstallLocked(ctx, ctl, true) }},
		{"Xray", func(ctx context.Context, ctl service.Controller) error { return xray.Uninstall(ctx, ctl, true) }},
		{"Realm", func(ctx context.Context, ctl service.Controller) error { return realm.UninstallLocked(ctx, ctl, true) }},
		{"Caddy", func(ctx context.Context, ctl service.Controller) error {
			return proxy.UninstallLocked(ctx, ctl, false, true)
		}},
		{"Cloudflare Tunnel", func(ctx context.Context, ctl service.Controller) error {
			return proxy.UninstallLocked(ctx, ctl, true, true)
		}},
	} {
		if err := module.run(ctx, n.control); err != nil {
			return false, fmt.Errorf("%s: %w", module.name, err)
		}
		fmt.Fprintln(n.out, n.loc.T("已停止并清理"), module.name)
	}
	if removeRules {
		firewall := ports.Firewall{Runner: n.control.Runner, Output: n.out}
		if err := firewall.CloseManaged(ctx, rules, paths.SSHPorts); err != nil {
			return false, err
		}
		g.print("已清理所选防火墙规则（SSH 规则保留）")
	} else if len(rules) > 0 {
		g.print("已保留防火墙规则")
	}
	if removeCredentials {
		if err := os.Remove(acme.CloudflareCredentialsPath); err != nil && !os.IsNotExist(err) {
			return false, err
		}
		g.print("已删除 Cloudflare 凭证")
	} else if exists(acme.CloudflareCredentialsPath) {
		g.print("已保留 Cloudflare 凭证")
	}
	if err := n.removeRenewalCron(ctx, renewalCronCleanup{
		removeCertbot: true, removeACME: xrayACME || settings["CERT_METHOD_VALUE"] == "letsencrypt-dns", removeScheduledAdam: true,
	}); err != nil {
		return false, err
	}
	timers := maintenance.Timers{Init: n.control.Init, Runner: n.control.Runner}
	if err := timers.Remove(ctx); err != nil {
		return false, err
	}
	g.print("已删除 Adam 的定时器和维护计划")
	deleted, err := selfupdate.RemoveManager(managerBinDir)
	if err != nil {
		return false, err
	}
	for _, path := range deleted {
		fmt.Fprintln(n.out, n.loc.T("已删除"), path)
	}
	if !purge && exists("/etc/nowhere") {
		fmt.Fprintf(n.out, "%s /etc/nowhere%s /etc/nowhere\n", n.loc.T("已保留"), n.loc.T("（含密钥配置与证书文件），如需彻底清除请手动: rm -rf"))
	} else if purge {
		fmt.Fprintln(n.out, n.loc.T("已删除"), "/etc/nowhere")
	}
	if path, err := exec.LookPath("adam"); err == nil {
		fmt.Fprintln(n.out, n.loc.T("已保留非 Adam 安装的命令"), path)
	}
	g.print("Adam 脚本已卸载")
	return true, nil
}

func cancelOnEOF(err error) error {
	if err == io.EOF {
		return nil
	}
	return err
}

func scriptFirewallRules(registry ports.Registry, ssh []int) []ports.PortRange {
	var rules []ports.PortRange
	for _, entry := range registry.Entries {
		if entry.Service == "ssh" || entry.Proto == "tcp" && slices.Contains(ssh, entry.Port) {
			continue
		}
		rule := ports.PortRange{First: entry.Port, Last: entry.Port, Protocol: entry.Proto}
		if !slices.Contains(rules, rule) {
			rules = append(rules, rule)
		}
	}
	return rules
}
