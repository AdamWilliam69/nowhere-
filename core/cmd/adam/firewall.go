package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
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
		ui:      opts.prompter(stderr),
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
		if f.ui.IsTerminal() && !f.opts.NonInteractive {
			if active, err := f.manager.Active(ctx); err == nil && !active {
				guide{f.manager.Output, f.ui, f.loc}.print("防火墙未启用，以下是已保存、启用后才生效的规则：")
			}
		}
		return f.manager.Show(ctx, true)
	case "status":
		err := f.manager.Show(ctx, false)
		if err != nil && f.ui.IsTerminal() && !f.opts.NonInteractive {
			label := "无法读取 ufw 状态（容器或受限内核可能不支持 netfilter/iptables）"
			if service.DetectFirewall() == "firewalld" {
				label = "无法读取 firewalld 状态"
			}
			return fmt.Errorf("%s: %w", f.loc.T(label), err)
		}
		return err
	}
	if os.Geteuid() != 0 || os.Getenv("ADAM_ROOT_PREFIX") != "" {
		return fmt.Errorf("firewall changes require root on the live host")
	}
	switch action {
	case "install", "sync", "on", "enable", "off", "disable", "allow", "open", "deny", "delete", "close", "delete-number":
	default:
		return fmt.Errorf("usage: adam fw [install|list|status|on|off|allow|deny|delete-number|sync]")
	}
	g := guide{f.manager.Output, f.ui, f.loc}
	interactive := f.ui.IsTerminal() && !f.opts.NonInteractive
	if interactive {
		f.manager.Localize = f.loc.T
	}
	withHint := func(key string, err error) error {
		if interactive && err != nil {
			return fmt.Errorf("%s: %w", f.loc.T(key), err)
		}
		return err
	}
	wait, stop := context.WithTimeout(ctx, 30*time.Second)
	lease, err := lock.Acquire(wait, "/run/adam-maintain.lock")
	stop()
	if err != nil {
		return err
	}
	defer lease.Close()
	if interactive && action == "install" {
		g.heading("安装防火墙（ufw）")
		if ports.UFWInstalled() {
			g.print("ufw 已安装")
		} else {
			g.print("正在安装 ufw ...")
		}
	}
	if action == "install" && !ports.UFWInstalled() {
		caps := service.DetectCapabilities("", os.Getenv("SVC_INIT_OVERRIDE"))
		pkg := packages.Manager{Distro: caps.Distro, Name: caps.PkgMgr, Runner: f.manager.Runner}
		if interactive {
			pkg.Progress = g.serviceProgress
		}
		if err := pkg.Install(ctx, "ufw"); err != nil {
			return withHint("ufw 安装失败，请检查软件源和网络", err)
		}
		if interactive {
			g.print("ufw 安装完成")
		}
	}
	registry := ports.Collect(ports.Discover(ctx, ""))
	if action == "sync" && !ports.UFWInstalled() && service.DetectFirewall() == "firewalld" {
		err := registry.Sync(ctx, "firewalld")
		if interactive && err == nil {
			g.print("已通过 firewalld 同步 SSH 与受管服务端口")
		}
		return err
	}
	if !ports.UFWInstalled() {
		if interactive {
			return fmt.Errorf("%s", f.loc.T("尚未安装 ufw，请在防火墙菜单选择「1) 安装防火墙」或运行 adam fw install"))
		}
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
		if interactive {
			g.print("此规则包含当前 SSH 端口")
		}
		return f.confirm(f.loc.T("删除后可能无法再通过 SSH 登录，确认删除？"), false, true)
	}
	switch action {
	case "sync":
		if err := registry.SyncFirewall(ctx, "ufw"); err != nil {
			return err
		}
		if interactive {
			var specs []string
			for _, port := range ssh {
				specs = append(specs, strconv.Itoa(port)+"/tcp")
			}
			if len(specs) > 0 {
				fmt.Fprintln(g.out, f.loc.T("已确认 SSH 端口放行:"), strings.Join(specs, " "))
			}
			specs = specs[:0]
			for _, entry := range registry.Entries {
				if entry.Service != "ssh" {
					specs = append(specs, entry.Spec())
				}
			}
			if len(specs) == 0 {
				g.print("当前没有由本脚本管理的服务端口需要放行")
			} else {
				fmt.Fprintln(g.out, f.loc.T("已放行本脚本服务端口:"), strings.Join(specs, " "))
			}
		}
		return nil
	case "allow", "open", "deny", "delete", "close":
		specs, err := ports.ParseFirewallPorts(input)
		if err != nil {
			return err
		}
		if action == "allow" || action == "open" {
			if err := f.manager.Open(ctx, specs); err != nil {
				return err
			}
			if interactive {
				for _, spec := range specs {
					fmt.Fprintln(g.out, f.loc.T("已放行"), spec)
				}
				if active, _ := f.manager.Active(ctx); !active {
					g.print("注意：防火墙当前未启用，规则已保存，启用后才生效")
				}
			}
			return nil
		}
		return f.manager.Close(ctx, specs, ssh, remove)
	case "delete-number":
		return f.manager.CloseNumbers(ctx, input, ssh, remove)
	case "off", "disable":
		active, err := f.manager.Active(ctx)
		if err != nil || !active {
			if err == nil && interactive {
				g.print("防火墙当前未启用")
			}
			return err
		}
		if interactive {
			g.print("停用后所有端口不再受 ufw 过滤（已添加的规则会保留，可随时重新启用）")
		}
		if f.confirm(f.loc.T("确认停用防火墙？"), false, false) {
			if err := f.manager.SetActive(ctx, false); err != nil {
				return withHint("停用防火墙失败，请查看: ufw status verbose", err)
			}
			if interactive {
				g.print("防火墙已停用")
			}
		} else if interactive {
			g.print("已取消")
		}
		return nil
	default:
		active, err := f.manager.Active(ctx)
		if err != nil {
			return err
		}
		if active {
			if action == "install" {
				if interactive {
					g.print("防火墙已处于启用状态，补齐 SSH 与本脚本服务端口的放行规则")
				}
				return registry.SyncFirewall(ctx, "ufw")
			}
			if interactive {
				g.print("防火墙已是启用状态")
			}
			return nil
		}
		if interactive {
			var numbers []string
			for _, port := range ssh {
				numbers = append(numbers, strconv.Itoa(port))
			}
			fmt.Fprintf(g.out, "%s%s%s\n", f.loc.T("启用前先放行 SSH 端口（"), strings.Join(numbers, " "), f.loc.T("），避免把自己锁在外面"))
		}
		defaultYes, err := f.manager.PrepareEnable(ctx, registry)
		if err != nil {
			return err
		}
		if f.confirm(f.loc.T("确认启用防火墙？（默认拒绝所有入站，仅放行已添加的端口）"), defaultYes, false) {
			if err := f.manager.SetActive(ctx, true); err != nil {
				return withHint("启用失败，请查看: ufw status verbose", err)
			}
			if interactive {
				g.print("防火墙已启用（开机自动生效）")
			}
		} else if interactive {
			g.print("已取消，防火墙保持未启用")
		}
		return nil
	}
}

func (f firewallCLI) menu() error {
	if f.opts.NonInteractive || !f.ui.IsTerminal() {
		return fmt.Errorf("usage: adam fw [install|list|status|on|off|allow|deny|delete-number|sync]")
	}
	options := []struct{ command, label string }{
		{"", "返回主菜单"}, {"install", "安装防火墙（自动放行 SSH 与本脚本服务端口）"},
		{"list", "端口列表（带编号）"}, {"allow", "放行端口（TCP / UDP）"},
		{"deny", "删除已放行的端口"}, {"on", "启用防火墙"},
		{"off", "停用防火墙"}, {"status", "防火墙状态（详细）"},
		{"sync", "一键放行本脚本服务端口（SSH / Nowhere / Snell / Xray / Realm / Caddy）"},
	}
	for {
		g := guide{f.manager.Output, f.ui, f.loc}
		g.menuHeading("防火墙管理（ufw）")
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		state := "not-installed"
		if ports.UFWInstalled() {
			state = "inactive"
			if active, _ := f.manager.Active(ctx); active {
				state = "active"
			}
		} else if service.DetectFirewall() == "firewalld" {
			state = "firewalld-active"
		}
		fmt.Fprintln(g.out, "  "+f.loc.T("当前状态:"), menuState(f.loc, state), "   "+f.loc.T("SSH 端口:"), ports.SSHPorts(ctx, ""))
		cancel()
		g.print(menuDivider)
		for i, option := range options[1:] {
			fmt.Fprintf(g.out, "  %d) %s\n", i+1, f.loc.T(option.label))
		}
		fmt.Fprintln(g.out, "  0) "+f.loc.T(options[0].label))
		g.print(menuDivider)
		answer, err := f.ui.Line(f.loc.T("请选择") + " [0-8]: ")
		if err == io.EOF || answer == "0" {
			return nil
		}
		if err != nil {
			return err
		}
		if len(answer) != 1 || answer[0] < '1' || answer[0] > '8' {
			g.print("无效选择")
			continue
		}
		command := options[answer[0]-'0'].command
		input := ""
		switch command {
		case "allow":
			g.print("输入要放行的端口：逗号分隔，支持范围与协议后缀",
				"例：80,443,2053    400-500    443/tcp,51820/udp   （不写协议 = TCP 和 UDP 都放行）")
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
		if err := g.pause(); err != nil {
			return nil
		}
	}
}
