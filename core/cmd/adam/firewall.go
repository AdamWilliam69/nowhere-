package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/packages"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/prompt"
	"github.com/siyep/nowhere-/core/internal/service"
)

type firewallCLI struct {
	manager ports.Firewall
	ui      *prompt.Prompter
	opts    cliOpts
	loc     i18n.Localizer
}

func handleFirewall(args []string, stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
	fw := firewallCLI{
		manager: ports.Firewall{Output: stdout, Runner: execx.Runner{Out: stdout, Err: stderr, Env: []string{"LC_ALL=C"}}},
		ui:      prompt.New(os.Stdin, stderr),
		opts:    opts, loc: loc,
	}
	var err error
	if len(args) == 0 || (len(args) == 1 && args[0] == "menu") {
		err = fw.menu()
	} else {
		err = fw.run(args[0], strings.Join(args[1:], ","))
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func (f firewallCLI) confirm(message string, defaultYes, dangerous bool) bool {
	if dangerous && (f.opts.AssumeYes || f.opts.NonInteractive || !f.ui.IsTerminal()) {
		return false
	}
	if f.opts.AssumeYes {
		return true
	}
	if f.opts.NonInteractive {
		return defaultYes
	}
	suffix := " [y/N]: "
	if defaultYes {
		suffix = " [Y/n]: "
	}
	answer, err := f.ui.Line(message + suffix)
	if err != nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "yes", "y":
		return true
	case "":
		return defaultYes
	default:
		return false
	}
}

func (f firewallCLI) run(action, input string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	switch action {
	case "list":
		return f.manager.Show(ctx, true)
	case "status":
		return f.manager.Show(ctx, false)
	}
	if os.Geteuid() != 0 || os.Getenv("ADAM_ROOT_PREFIX") != "" {
		return fmt.Errorf("firewall changes require root on the live host")
	}
	switch action {
	case "install", "sync", "on", "enable", "off", "disable", "allow", "open", "deny", "delete", "close", "delete-number":
	default:
		return fmt.Errorf("usage: adam fw [install|list|status|on|off|allow|deny|delete-number|sync]")
	}
	wait, stop := context.WithTimeout(ctx, 30*time.Second)
	lease, err := lock.Acquire(wait, "/run/adam-maintain.lock")
	stop()
	if err != nil {
		return err
	}
	defer lease.Close()
	if action == "install" && !ports.UFWInstalled() {
		caps := service.DetectCapabilities("", os.Getenv("SVC_INIT_OVERRIDE"))
		pkg := packages.Manager{Distro: caps.Distro, Name: caps.PkgMgr, Runner: f.manager.Runner}
		if err := pkg.Install(ctx, "ufw"); err != nil {
			return err
		}
	}
	registry := ports.Collect(ports.Discover(ctx, ""))
	if action == "sync" && !ports.UFWInstalled() && service.DetectFirewall() == "firewalld" {
		return registry.Sync(ctx, "firewalld")
	}
	if !ports.UFWInstalled() {
		return fmt.Errorf("UFW is missing (adam fw install)")
	}
	var ssh []int
	for _, entry := range registry.Entries {
		if entry.Service == "ssh" {
			ssh = append(ssh, entry.Port)
		}
	}
	remove := func(rule string) bool {
		fmt.Fprintln(f.manager.Output, rule)
		return f.confirm(f.loc.T("删除后可能无法再通过 SSH 登录，确认删除？"), false, true)
	}
	switch action {
	case "sync":
		return registry.SyncFirewall(ctx, "ufw")
	case "allow", "open", "deny", "delete", "close":
		specs, err := ports.ParseFirewallPorts(input)
		if err != nil {
			return err
		}
		if action == "allow" || action == "open" {
			return f.manager.Open(ctx, specs)
		}
		return f.manager.Close(ctx, specs, ssh, remove)
	case "delete-number":
		return f.manager.CloseNumbers(ctx, input, ssh, remove)
	case "off", "disable":
		active, err := f.manager.Active(ctx)
		if err != nil || !active {
			return err
		}
		if f.confirm(f.loc.T("确认停用防火墙？"), false, false) {
			return f.manager.SetActive(ctx, false)
		}
		return nil
	default:
		active, err := f.manager.Active(ctx)
		if err != nil {
			return err
		}
		if active {
			if action == "install" {
				return registry.SyncFirewall(ctx, "ufw")
			}
			return nil
		}
		defaultYes, err := f.manager.PrepareEnable(ctx, registry)
		if err != nil {
			return err
		}
		if f.confirm(f.loc.T("确认启用防火墙？（默认拒绝所有入站，仅放行已添加的端口）"), defaultYes, false) {
			return f.manager.SetActive(ctx, true)
		}
		return nil
	}
}

func (f firewallCLI) menu() error {
	if f.opts.NonInteractive || !f.ui.IsTerminal() {
		return fmt.Errorf("usage: adam fw [install|list|status|on|off|allow|deny|delete-number|sync]")
	}
	options := []struct{ command, label string }{
		{"", "返回主菜单"}, {"install", "安装防火墙（ufw）"},
		{"list", "端口列表（带编号）"}, {"allow", "放行端口"},
		{"deny", "删除已放行的端口"}, {"on", "启用防火墙"},
		{"off", "停用防火墙"}, {"status", "防火墙状态（详细）"},
		{"sync", "一键放行本脚本服务端口（SSH / Nowhere / Snell / Xray / Realm / Caddy）"},
	}
	for {
		fmt.Fprintln(f.manager.Output, f.loc.T("防火墙管理（ufw）"))
		for i, option := range options {
			fmt.Fprintf(f.manager.Output, "  %d) %s\n", i, f.loc.T(option.label))
		}
		answer, err := f.ui.Line(f.loc.T("请选择") + " [0-8]: ")
		if err == io.EOF || answer == "0" {
			return nil
		}
		if err != nil {
			return err
		}
		if len(answer) != 1 || answer[0] < '1' || answer[0] > '8' {
			continue
		}
		command := options[answer[0]-'0'].command
		input := ""
		switch command {
		case "allow":
			input, err = f.ui.Line(f.loc.T("端口:") + " ")
		case "deny":
			_ = f.run("list", "")
			by, choiceErr := f.ui.Line("1) " + f.loc.T("按规则编号（上表方括号里的数字）") + "\n2) " + f.loc.T("按端口") + "\n[1/2]: ")
			if choiceErr != nil {
				return choiceErr
			}
			switch by {
			case "1":
				command = "delete-number"
				input, err = f.ui.Line(f.loc.T("输入要删除的规则编号（逗号分隔，如 3,5）:") + " ")
			case "2":
				input, err = f.ui.Line(f.loc.T("输入要删除的端口（写法同放行，如 80,443 或 400-500）:") + " ")
			default:
				continue
			}
		}
		if err != nil {
			return err
		}
		if err := f.run(command, input); err != nil {
			fmt.Fprintln(f.manager.Output, err)
		}
	}
}
