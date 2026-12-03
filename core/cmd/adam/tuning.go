package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/prompt"
	"github.com/siyep/nowhere-/core/internal/realm"
	"github.com/siyep/nowhere-/core/internal/service"
	"github.com/siyep/nowhere-/core/internal/snell"
	"github.com/siyep/nowhere-/core/internal/tuning"
	"github.com/siyep/nowhere-/core/internal/xray"
)

type tuningCLI struct {
	manager  tuning.Manager
	ui       *prompt.Prompter
	opts     cliOpts
	loc      i18n.Localizer
	out, err io.Writer
}

func handleTuning(args []string, stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
	runner := execx.Runner{In: os.Stdin, Out: stdout, Err: stderr}
	screen := tuningCLI{
		manager: tuning.Manager{Runner: runner, Control: service.Controller{Init: service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE")), Runner: runner}},
		ui:      opts.prompter(stderr), opts: opts, loc: loc, out: stdout, err: stderr,
	}
	var err error
	if len(args) == 0 || args[0] == "menu" {
		err = screen.menu()
	} else {
		err = screen.run(args[0], args[1:])
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func (t tuningCLI) run(action string, args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	if action == "status" {
		return t.manager.Status(ctx, t.out)
	}
	if action == "dns" && len(args) == 1 && args[0] == "show" {
		return t.manager.DNSStatus(ctx, t.out)
	}
	if os.Geteuid() != 0 || os.Getenv("ADAM_ROOT_PREFIX") != "" {
		return fmt.Errorf("system tuning requires root on the live host")
	}
	switch action {
	case "tcp", "tcpfit", "tcpfit-update":
		return t.tcpfit(ctx, action == "tcpfit-update", args)
	case "dns":
		return t.dns(ctx, args)
	case "prefer":
		if len(args) == 0 {
			var err error
			args, err = t.selection("IPv4 / IPv6 优先级", []choice{{"ipv4", "IPv4 优先"}, {"ipv6", "IPv6 优先"}, {"restore", "恢复为修改前"}})
			if err != nil || len(args) == 0 {
				return err
			}
		}
		if len(args) != 1 {
			return fmt.Errorf("usage: adam tune prefer [ipv4|ipv6|restore]")
		}
		return t.manager.SetPreference(ctx, args[0])
	case "ipv6":
		if len(args) == 0 {
			var err error
			args, err = t.selection("禁用 / 恢复 IPv6", []choice{{"off-temp", "临时禁用（重启恢复）"}, {"off", "永久禁用"}, {"on", "恢复启用"}})
			if err != nil || len(args) == 0 {
				return err
			}
		}
		if len(args) != 1 {
			return fmt.Errorf("usage: adam tune ipv6 [on|off|off-temp]")
		}
		return t.ipv6(ctx, args[0])
	case "xanmod":
		return t.xanmod(ctx)
	case "xanmod-remove":
		if output, err := t.manager.Runner.Output(ctx, "uname", "-r"); err == nil {
			kernel := strings.TrimSpace(string(output))
			if strings.Contains(kernel, "xanmod") {
				fmt.Fprintln(t.err, t.loc.T("当前正运行在 XanMod 内核上（")+kernel+
					t.loc.T("）：卸载后请务必确认 update-grub 成功再重启"))
			}
		}
		ok, err := t.confirm("确认卸载？（卸载后重启会回到发行版内核）", false, true)
		if err != nil || !ok {
			return err
		}
		return t.manager.RemoveXanmod(ctx)
	default:
		return fmt.Errorf("unknown tuning command %q", action)
	}
}

func (t tuningCLI) tcpfit(ctx context.Context, update bool, args []string) error {
	if update || tuning.TCPFitVersion() == "" {
		ok, err := t.confirm("从官方仓库拉取最新版并安装到", true, false)
		if err != nil || !ok {
			return err
		}
		version, err := t.manager.InstallTCPFit(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintln(t.out, "tcpfit "+version)
	}
	if update {
		return nil
	}
	if len(args) == 0 && !t.interactive() {
		return fmt.Errorf("tcpfit menu requires a terminal")
	}
	return t.manager.RunTCPFit(context.Background(), args)
}

func (t tuningCLI) dns(ctx context.Context, args []string) error {
	if len(args) == 0 {
		var err error
		args, err = t.selection("DNS 设置（查看 / 修改 / 恢复）", []choice{{"show", "查看当前 DNS"}, {"set", "设置 DNS"}, {"restore", "恢复为修改前"}})
		if err != nil || len(args) == 0 {
			return err
		}
	}
	switch args[0] {
	case "show":
		return t.manager.DNSStatus(ctx, t.out)
	case "restore":
		return t.manager.RestoreDNS(ctx)
	case "set":
		flags := flag.NewFlagSet("tune dns set", flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		dot := flags.Bool("dot", false, "enable opportunistic DNS over TLS")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		servers := flags.Args()
		if len(servers) == 0 {
			var err error
			servers, *dot, err = t.dnsPrompt()
			if err != nil || len(servers) == 0 {
				return err
			}
		}
		return t.manager.SetDNS(ctx, servers, *dot)
	default:
		return fmt.Errorf("usage: adam tune dns [show|set [--dot] IP...|restore]")
	}
}

func (t tuningCLI) dnsPrompt() ([]string, bool, error) {
	choices := []choice{
		{"cloudflare", "Cloudflare + Google（1.1.1.1 / 8.8.8.8，含 IPv6）"},
		{"google", "Google + Cloudflare（8.8.8.8 / 1.1.1.1，含 IPv6）"},
		{"quad9", "Quad9 + Cloudflare（9.9.9.9 / 1.1.1.1，含 IPv6）"},
		{"custom", "自定义"},
	}
	selection, err := t.selection("DNS", choices)
	if err != nil || len(selection) == 0 {
		return nil, false, err
	}
	presets := map[string][]string{
		choices[0].value: {"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111", "2001:4860:4860::8888"},
		choices[1].value: {"8.8.8.8", "1.1.1.1", "2001:4860:4860::8888", "2606:4700:4700::1111"},
		choices[2].value: {"9.9.9.9", "1.1.1.1", "2620:fe::fe", "2606:4700:4700::1111"},
	}
	if selected, ok := presets[selection[0]]; ok {
		dot, err := t.confirm("启用 DNS over TLS（opportunistic：上游支持就加密，不支持自动回退）？", false, false)
		return selected, dot, err
	}
	raw, err := t.ui.Line(t.loc.T("输入 DNS 服务器 IP（空格分隔，可混合 IPv4 / IPv6）:") + " ")
	return strings.Fields(raw), false, err
}

func (t tuningCLI) ipv6(ctx context.Context, mode string) error {
	if mode != "on" && mode != "off" && mode != "off-temp" {
		return fmt.Errorf("invalid IPv6 action")
	}
	if mode != "on" {
		if risk := t.manager.IPv6Risk(ctx); risk != "" {
			fmt.Fprintln(t.err, risk)
		}
		label := "临时禁用 IPv6（保留现有的持久设置）？"
		if mode == "off" {
			label = "永久禁用 IPv6"
		}
		ok, err := t.confirm(label, false, true)
		if err != nil || !ok {
			return err
		}
	}
	ctl := t.manager.Control
	dualStack := func(ctx context.Context, enable bool) bool {
		if !enable {
			return false
		}
		out, err := t.manager.Runner.Output(ctx, "sysctl", "-n", "net.ipv6.bindv6only")
		return err == nil && strings.TrimSpace(string(out)) == "0"
	}
	return t.manager.SetIPv6(ctx, mode, []tuning.AdaptIPv6{
		func(ctx context.Context, enable bool) error { return snell.AdaptIPv6(ctx, ctl, enable) },
		func(ctx context.Context, enable bool) error { return xray.AdaptIPv6(ctx, ctl, dualStack(ctx, enable)) },
		func(ctx context.Context, enable bool) error { return realm.AdaptIPv6(ctx, ctl, dualStack(ctx, enable)) },
	})
}

func (t tuningCLI) xanmod(ctx context.Context) error {
	host, err := t.manager.XanmodHost(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(t.out, "%s %s x86-64-v%d, /boot %d MB available\n", host.Distro, host.Codename, host.CPU, host.FreeMB)
	if host.FreeMB < 300 || host.SecureBoot {
		fmt.Fprintln(t.err, "Check boot space and Secure Boot before installing an alternate kernel.")
	}
	ok, err := t.confirm("继续安装 / 更新 XanMod 内核？", false, true)
	if err != nil || !ok {
		return err
	}
	name, err := t.manager.InstallXanmod(ctx, host)
	if err != nil {
		return err
	}
	fmt.Fprintln(t.out, name)
	reboot, err := t.confirm("现在重启？", false, true)
	if err != nil || !reboot {
		return err
	}
	return t.manager.Runner.Run(ctx, "reboot")
}

func (t tuningCLI) confirm(label string, defaultYes, dangerous bool) (bool, error) {
	if dangerous && (!t.interactive() || t.opts.AssumeYes) {
		return false, fmt.Errorf("this tuning change requires interactive confirmation")
	}
	if t.opts.AssumeYes {
		return true, nil
	}
	if !t.interactive() {
		return defaultYes, nil
	}
	hint := " [y/N]: "
	if defaultYes {
		hint = " [Y/n]: "
	}
	answer, err := t.ui.Line(t.loc.T(label) + hint)
	return (answer == "" && defaultYes) || yes(answer), err
}

func (t tuningCLI) interactive() bool {
	return t.ui.IsTerminal() && !t.opts.NonInteractive
}

func (t tuningCLI) selection(title string, choices []choice) ([]string, error) {
	if !t.interactive() {
		return nil, fmt.Errorf("%s needs a subcommand when input is non-interactive", title)
	}
	fmt.Fprintln(t.out, t.loc.T(title))
	for i, choice := range choices {
		fmt.Fprintf(t.out, "  %d) %s\n", i+1, t.loc.T(choice.label))
	}
	fmt.Fprintln(t.out, "  0) "+t.loc.T("返回主菜单"))
	input, err := t.ui.Line(t.loc.T("请选择") + " ")
	if err == io.EOF || input == "0" {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	n, err := strconv.Atoi(input)
	if err != nil || n < 1 || n > len(choices) {
		return nil, fmt.Errorf("invalid tuning selection")
	}
	return []string{choices[n-1].value}, nil
}

func (t tuningCLI) menu() error {
	actions := []choice{
		{"tcpfit", "TCP 调优（tcpfit：按本机实测推导参数，可回滚）"},
		{"tcpfit-menu", "tcpfit 状态 / 回滚 / 更新"},
		{"xanmod", "安装 / 更新 XanMod 内核（BBR v3，仅 x86_64）"},
		{"xanmod-remove", "卸载 XanMod 内核"},
		{"dns", "DNS 设置（查看 / 修改 / 恢复）"},
		{"prefer", "IPv4 / IPv6 优先级"},
		{"ipv6", "禁用 / 恢复 IPv6"},
		{"status", "查看当前状态"},
	}
	g := guide{t.out, t.ui, t.loc}
	for {
		next, err := t.selection("系统与网络调优", actions)
		if err != nil || len(next) == 0 {
			return err
		}
		if next[0] == "tcpfit-menu" {
			next, err = t.selection("tcpfit 状态 / 回滚 / 更新", []choice{
				{"status", "查看 tcpfit 状态"},
				{"rollback", "回滚 tcpfit 的全部改动"},
				{"update", "检查并更新 tcpfit"},
			})
			if err != nil {
				return err
			}
			if len(next) != 0 {
				if next[0] == "update" {
					err = t.run("tcpfit-update", nil)
				} else {
					err = t.run("tcpfit", next)
				}
			}
		} else {
			err = t.run(next[0], nil)
		}
		if err != nil {
			fmt.Fprintln(t.err, err)
		}
		if err := g.pause(); err != nil {
			return nil
		}
	}
}
