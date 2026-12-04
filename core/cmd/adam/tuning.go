package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/nowhere"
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
		if t.interactive() {
			return t.status(ctx)
		}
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
		var report func(string)
		if t.interactive() {
			report = func(key string) { fmt.Fprintln(t.out, t.loc.T(key)) }
		}
		err := t.manager.SetPreference(ctx, args[0], report)
		if err == nil && report != nil && args[0] != "restore" {
			fmt.Fprintf(t.out, t.loc.T("已设为 %s 优先。对新启动的程序生效，已运行的服务需要重启。")+"\n", strings.ToUpper(args[0]))
		}
		return err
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
		var report func(string, ...any)
		if t.interactive() {
			report = func(key string, args ...any) { fmt.Fprintf(t.out, t.loc.T(key)+"\n", args...) }
		}
		return t.manager.RemoveXanmod(ctx, report)
	default:
		return fmt.Errorf("unknown tuning command %q", action)
	}
}

func (t tuningCLI) tcpfit(ctx context.Context, update bool, args []string) error {
	g := guide{t.out, t.ui, t.loc}
	interactive := t.interactive()
	current := tuning.TCPFitVersion()
	if interactive && !update && len(args) == 0 {
		g.heading("TCP 调优（tcpfit）")
		g.print("tcpfit 会按本机实测结果推导缓冲区、BBR/fq、限速器拐点与整形参数，而不是套固定值。",
			"进入后选「1 一键调优」即可；所有改动可用其菜单 7 或 tcpfit rollback 回滚。")
	}
	if update || current == "" {
		if interactive {
			if current != "" {
				fmt.Fprintln(t.out, t.loc.T("当前 tcpfit 版本:"), current)
			}
			fmt.Fprintln(t.out, t.loc.T("tcpfit 是第三方开源脚本（")+"https://github.com/Kylin010/tcpfit"+
				t.loc.T("），将以 root 运行并修改 sysctl / qdisc 等网络参数"))
			g.print("它的改动只写在自己的文件里（/etc/sysctl.d/99-tcpfit.conf 等），可用 tcpfit rollback 整体回滚")
		}
		var review func(string, bool) (bool, error)
		if interactive && update && current != "" {
			g.print("正在下载并校验 tcpfit...")
			review = func(version string, identical bool) (bool, error) {
				g.print("SHA256 与仓库 SHA256SUMS 一致")
				if identical {
					fmt.Fprintln(t.out, t.loc.T("本地已是仓库最新版本"), version)
					return false, nil
				}
				fmt.Fprintln(t.out, t.loc.T("仓库版本为"), version)
				return t.confirm("更新 tcpfit？", true, false)
			}
		} else {
			ok, err := t.confirm("从官方仓库拉取最新版并安装到 "+tuning.TCPFitPath+"？", true, false)
			if err != nil || !ok {
				return err
			}
		}
		version, err := t.manager.InstallTCPFit(ctx, review)
		if err != nil {
			if interactive {
				return fmt.Errorf("%s: %w", t.loc.T("tcpfit 下载或校验失败，请检查 GitHub 网络和仓库 SHA256SUMS"), err)
			}
			return err
		}
		if version == "" {
			return nil
		}
		if interactive && update && current != "" {
			fmt.Fprintln(t.out, t.loc.T("tcpfit 已更新到"), version)
		} else {
			fmt.Fprintln(t.out, "tcpfit "+version)
		}
	}
	if update {
		return nil
	}
	if len(args) == 0 && !interactive {
		return errors.New(t.loc.T("tcpfit 的菜单需要在终端里运行，请直接执行: tcpfit"))
	}
	if err := t.manager.RunTCPFit(context.Background(), args); err != nil {
		if interactive {
			return fmt.Errorf("%s: %w", t.loc.T("tcpfit 以非 0 状态退出（如果是你主动退出菜单可忽略）"), err)
		}
		return err
	}
	return nil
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
		return t.restoreDNS(ctx)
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
			servers, *dot, err = t.dnsPrompt(ctx)
			if err != nil || len(servers) == 0 {
				return err
			}
		}
		return t.setDNS(ctx, servers, *dot)
	default:
		return fmt.Errorf("usage: adam tune dns [show|set [--dot] IP...|restore]")
	}
}

func (t tuningCLI) setDNS(ctx context.Context, servers []string, dot bool) error {
	changed, err := t.manager.SetDNS(ctx, servers, dot)
	if !t.interactive() {
		return err
	}
	g := guide{t.out, t.ui, t.loc}
	if errors.Is(err, tuning.ErrResolverImmutable) {
		g.print("/etc/resolv.conf 被加了不可修改属性（chattr +i）—— 通常是 cnblock 的 DNS 黑洞在接管解析",
			"此时改系统 DNS 会让它失效或互相打架，已中止。请先执行 cnblock close，或改它的上游 DNS")
	}
	if err != nil {
		return fmt.Errorf("%s: %w", t.loc.T("DNS 设置失败，请检查配置路径的写权限和挂载状态"), err)
	}
	if changed.Resolved {
		fmt.Fprintln(t.out, t.loc.T("已通过 systemd-resolved 设置 DNS:"), strings.Join(changed.Servers, " "))
	} else {
		fmt.Fprintln(t.out, t.loc.T("已写入 /etc/resolv.conf:"), strings.Join(changed.Servers, " "))
		g.print("如果本机用 DHCP，续租或重启网络时该文件可能被改回（那种情况需在 DHCP / 网络配置里固定 DNS）")
	}
	check, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := t.manager.Runner.Output(check, "getent", "hosts", "www.cloudflare.com"); err != nil {
		g.print("解析测试失败，请检查，或用「恢复 DNS」撤销")
	} else {
		g.print("解析测试通过")
	}
	return nil
}

func (t tuningCLI) restoreDNS(ctx context.Context) error {
	restored, err := t.manager.RestoreDNS(ctx)
	if !t.interactive() {
		return err
	}
	g := guide{t.out, t.ui, t.loc}
	if errors.Is(err, tuning.ErrResolverImmutable) {
		g.print("/etc/resolv.conf 被加了不可修改属性（chattr +i），无法恢复，请先解除锁定")
	}
	if restored.DropInRemoved {
		g.print("已移除本脚本的 systemd-resolved 配置，DNS 恢复为系统原设置")
	}
	if restored.FileRestored {
		g.print("已从备份恢复 /etc/resolv.conf")
	}
	if err == nil && !restored.DropInRemoved && !restored.FileRestored {
		g.print("没有本脚本做过的 DNS 改动可恢复")
	}
	if err != nil {
		return fmt.Errorf("%s: %w", t.loc.T("DNS 恢复失败，请检查配置路径的写权限和挂载状态"), err)
	}
	return nil
}

func (t tuningCLI) dnsPrompt(ctx context.Context) ([]string, bool, error) {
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
		if !t.manager.UsesResolved(ctx) {
			return selected, false, nil
		}
		dot, err := t.confirm("启用 DNS over TLS（opportunistic：上游支持就加密，不支持自动回退）？", false, false)
		return selected, dot, err
	}
	g := guide{t.out, t.ui, t.loc}
	for {
		raw, err := g.line("输入 DNS 服务器 IP（空格分隔，可混合 IPv4 / IPv6）:")
		if err != nil {
			return nil, false, err
		}
		servers := strings.Fields(raw)
		if len(servers) == 0 {
			g.print("没有输入任何服务器")
			continue
		}
		var invalid string
		for _, server := range servers {
			address, err := netip.ParseAddr(server)
			if err != nil || address.Zone() != "" || address.IsUnspecified() || address.IsMulticast() {
				invalid = server
				break
			}
		}
		if invalid == "" {
			return servers, false, nil
		}
		fmt.Fprintln(t.out, t.loc.T("不是合法 IP:"), invalid)
	}
}

func (t tuningCLI) ipv6(ctx context.Context, mode string) error {
	if mode != "on" && mode != "off" && mode != "off-temp" {
		return fmt.Errorf("invalid IPv6 action")
	}
	if mode != "on" {
		var guard string
		switch t.manager.IPv6Risk(ctx) {
		case tuning.IPv6SSH:
			fmt.Fprintln(t.err, t.loc.T("当前 SSH 会话使用 IPv6，禁用后会立即断开，之后只能用 IPv4 登录"))
			guard = "确认本机有可用的 IPv4 登录方式并继续？"
		case tuning.NoIPv4Route:
			fmt.Fprintln(t.err, t.loc.T("未检测到本机 IPv4 默认路由（疑似纯 IPv6 VPS）：禁用 IPv6 将导致本机完全失联！"))
			guard = "仍要强制禁用 IPv6？"
		}
		if guard != "" {
			ok, err := t.confirm(guard, false, true)
			if err != nil || !ok {
				return err
			}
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
	var adjusted []string
	if t.interactive() {
		ctl.Progress = func(label string, _ ...any) { adjusted = append(adjusted, label) }
	}
	dualStack := func(ctx context.Context, enable bool) bool {
		if !enable {
			return false
		}
		out, err := t.manager.Runner.Output(ctx, "sysctl", "-n", "net.ipv6.bindv6only")
		return err == nil && strings.TrimSpace(string(out)) == "0"
	}
	err := t.manager.SetIPv6(ctx, mode, []tuning.AdaptIPv6{
		func(ctx context.Context, enable bool) error { return snell.AdaptIPv6(ctx, ctl, enable) },
		func(ctx context.Context, enable bool) error { return xray.AdaptIPv6(ctx, ctl, dualStack(ctx, enable)) },
		func(ctx context.Context, enable bool) error { return realm.AdaptIPv6(ctx, ctl, dualStack(ctx, enable)) },
	})
	if t.interactive() {
		g := guide{t.out, t.ui, t.loc}
		if err == nil {
			g.print(adjusted...)
			if mode != "on" && nowhere.Role() == "portal" {
				values, _ := nowhere.Settings("portal")
				for _, key := range []string{"LISTEN_HOST_VALUE", "DIAL_VALUE", "DIAL6_VALUE"} {
					ip, err := netip.ParseAddr(strings.Trim(values[key], "[]"))
					if err == nil && ip.Is6() && !ip.IsUnspecified() {
						g.print("检测到 Nowhere 配置含显式 IPv6 地址，禁用 IPv6 后可能需要通过 adam reconfig 调整监听/出站地址")
						break
					}
				}
			}
		}
		switch {
		case err != nil && mode == "on":
			g.print("恢复失败：可能有其他 sysctl 配置文件也禁用了 IPv6（grep -r disable_ipv6 /etc/sysctl.d /etc/sysctl.conf）")
		case err != nil:
			g.print("禁用失败（内核可能未编译 IPv6 或 sysctl 被限制）")
		case mode == "on":
			g.print("IPv6 已恢复启用（网卡的 IPv6 地址可能需要几秒，或重启网络 / 重启系统后才重新获取）")
		case mode == "off":
			g.print("已禁用（永久）")
		default:
			g.print("已禁用（临时，重启恢复）")
		}
	}
	return err
}

func (t tuningCLI) status(ctx context.Context) error {
	g := guide{t.out, t.ui, t.loc}
	g.heading("当前系统与网络状态")
	read := func(program string, args ...string) string {
		output, _ := t.manager.Runner.Output(ctx, program, args...)
		return firstValue(strings.TrimSpace(string(output)), "?")
	}
	sysctl := func(key string) string { return read("sysctl", "-n", key) }
	fmt.Fprintln(t.out, t.loc.T("内核       :"), read("uname", "-r"))
	fmt.Fprintln(t.out, t.loc.T("拥塞控制   :"), sysctl("net.ipv4.tcp_congestion_control"), t.loc.T("可用:"), sysctl("net.ipv4.tcp_available_congestion_control"))
	fmt.Fprintln(t.out, t.loc.T("默认队列   :"), sysctl("net.core.default_qdisc"))
	ipv6 := sysctl("net.ipv6.conf.all.disable_ipv6")
	switch ipv6 {
	case "0":
		ipv6 = t.loc.T("已启用")
	case "1":
		ipv6 = t.loc.T("未启用")
	}
	fmt.Fprintln(t.out, "IPv6       :", ipv6)
	pref := "IPv6 优先"
	if t.manager.IPPreference() == "ipv4" {
		pref = "IPv4 优先"
	}
	fmt.Fprintln(t.out, t.loc.T("地址优先级 :"), t.loc.T(pref))
	fmt.Fprintln(t.out, "tcpfit     :", firstValue(tuning.TCPFitVersion(), t.loc.T("未安装")))
	fmt.Fprintln(t.out, t.loc.T("保留端口   :"), sysctl("net.ipv4.ip_local_reserved_ports"))
	g.print("", "当前 DNS：")
	return t.manager.DNSStatus(ctx, t.out)
}

func (t tuningCLI) xanmod(ctx context.Context) error {
	host, err := t.manager.XanmodHost(ctx)
	if err != nil {
		if t.interactive() && (runtime.GOARCH == "arm64" || runtime.GOARCH == "arm") {
			fmt.Fprintln(t.out, t.loc.T("ARM 主机可使用「TCP 调优」配置发行版内核支持的 BBR 和队列规则"))
		}
		return err
	}
	g := guide{t.out, t.ui, t.loc}
	if host.FreeMB < 300 {
		fmt.Fprintln(t.out, t.loc.T("/boot 可用空间只有"), host.FreeMB,
			t.loc.T("MB（建议"), "≥", t.loc.T("300 MB），装新内核可能失败，请先清理旧内核"))
		ok, err := t.confirm("仍要继续？", false, true)
		if err != nil || !ok {
			return err
		}
	}
	if host.SecureBoot {
		g.print("检测到系统启用了 UEFI Secure Boot：未签名的 XanMod 内核可能导致重启无法引导")
		ok, err := t.confirm("仍要继续安装 XanMod 内核？", false, true)
		if err != nil || !ok {
			return err
		}
	}
	kernel, _ := t.manager.Runner.Output(ctx, "uname", "-r")
	fmt.Fprintf(t.out, "%s%d    %s %s %s    %s %s\n", t.loc.T("CPU 指令集等级: x86-64-v"), host.CPU,
		t.loc.T("发行版:"), host.Distro, host.Codename, t.loc.T("当前内核:"), strings.TrimSpace(string(kernel)))
	if t.interactive() {
		if installed := t.manager.InstalledKernelPackages(ctx, "linux-*xanmod*"); len(installed) > 0 {
			fmt.Fprintln(t.out, t.loc.T("已安装的 XanMod 包:"), strings.Join(installed, " "))
		}
	}
	g.print("更换内核有风险：请确认服务商面板有 VNC / 救援模式，万一新内核起不来可以回到旧内核")
	ok, err := t.confirm("继续安装 / 更新 XanMod 内核？", false, true)
	if err != nil || !ok {
		g.print("已取消")
		return err
	}
	var report func(string)
	if t.interactive() {
		report = func(key string) { fmt.Fprintln(t.out, t.loc.T(key)) }
	}
	name, err := t.manager.InstallXanmod(ctx, host, report)
	if err != nil {
		return err
	}
	fmt.Fprintln(t.out, t.loc.T("XanMod 内核已安装:"), name)
	g.print("需要重启才会切换到新内核。重启后可用本菜单「8) 查看当前状态」确认，再用「1) TCP 调优」启用 BBR",
		"软件源已保留（/etc/apt/sources.list.d/xanmod-release.list），之后 apt upgrade 或再次执行本项即可更新内核")
	reboot, err := t.confirm("现在重启？", false, true)
	if err != nil || !reboot {
		return err
	}
	g.print("3 秒后重启 ...")
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return t.manager.Runner.Run(ctx, "reboot")
	}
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
