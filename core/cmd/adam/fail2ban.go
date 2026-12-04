package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/fail2ban"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/packages"
	"github.com/siyep/nowhere-/core/internal/service"
)

func handleFail2ban(args []string, stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
	if len(args) == 0 || args[0] == "menu" {
		return fail2banMenu(stdout, stderr, opts, loc)
	}
	if len(args) > 2 || (len(args) == 2 && args[0] != "ban" && args[0] != "unban" && args[0] != "bantime") {
		fmt.Fprintln(stderr, "usage: adam f2b <install|status|banned|log|bantime|ban|unban|unban-all|on|off|restart|uninstall>")
		return 1
	}
	value := ""
	if len(args) == 2 {
		value = args[1]
	}
	if err := runFail2ban(args[0], value, stdout, stderr, opts, loc); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func runFail2ban(action, value string, stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) error {
	if os.Getenv("ADAM_ROOT_PREFIX") != "" {
		return fmt.Errorf("Fail2ban management requires a live host")
	}
	if action != "install" && !fail2ban.Installed() {
		if opts.prompter(stderr).IsTerminal() && !opts.NonInteractive {
			return fmt.Errorf("%s", loc.T("尚未安装 Fail2ban，请运行 adam f2b install"))
		}
		return fmt.Errorf("Fail2ban is not installed; run adam f2b install")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	runner := execx.Runner{Err: stderr}
	manager := fail2ban.Manager{
		Control: service.Controller{Init: service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE")), Runner: runner},
		Pkg:     packages.Manager{Distro: service.DetectDistro(""), Name: service.DetectPkgMgr(), Runner: runner},
		Runner:  runner,
	}
	if opts.prompter(stderr).IsTerminal() && !opts.NonInteractive {
		manager.Pkg.Progress = (guide{out: stdout, loc: loc}).serviceProgress
		manager.RecoveryReport = func(message, details string) {
			fmt.Fprintln(stdout, loc.T(message))
			if details != "" {
				fmt.Fprintln(stdout, details)
			}
		}
	}
	switch action {
	case "status":
		if opts.prompter(stderr).IsTerminal() && !opts.NonInteractive && !fail2ban.Installed() {
			fmt.Fprintln(stdout, loc.T("尚未安装 Fail2ban，请运行 adam f2b install"))
		}
		return manager.ShowStatus(ctx, stdout)
	case "live-log":
		fmt.Fprintln(stdout, loc.T("实时日志（Ctrl+C 返回）"))
		logCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		runner.Out = stdout
		var err error
		if exists("/var/log/fail2ban.log") {
			err = runner.Run(logCtx, "tail", "-n", "20", "-f", "/var/log/fail2ban.log")
		} else {
			err = runner.Run(logCtx, "journalctl", "-u", "fail2ban", "-n", "20", "-f")
		}
		if logCtx.Err() != nil {
			return nil
		}
		return err
	case "log", "logs", "list", "banned":
		showLogs := action == "log" || action == "logs"
		ui := opts.prompter(stderr)
		interactive := ui.IsTerminal() && !opts.NonInteractive
		g := guide{stdout, ui, loc}
		if showLogs {
			if interactive {
				g.print("最近的封禁 / 解封记录：")
			}
			lines, _ := manager.RecentEvents(ctx)
			for _, line := range lines {
				fmt.Fprintln(stdout, line)
			}
			if interactive {
				if len(lines) == 0 {
					g.print("（暂无记录）")
				}
				g.print("", "当前封禁列表：")
			}
		}
		summaries, err := manager.Banned(ctx)
		if interactive && err != nil {
			if !fail2ban.Installed() {
				g.print("尚未安装 Fail2ban，请运行 adam f2b install")
			} else {
				g.print("无法读取 Fail2ban 封禁列表，请检查服务状态或运行 adam f2b on")
			}
		}
		for _, summary := range summaries {
			fmt.Fprint(stdout, summary)
		}
		if interactive && err == nil && len(summaries) == 0 {
			g.print("（没有启用的 jail）")
		}
		if showLogs {
			return nil
		}
		return err
	}

	if os.Geteuid() != 0 {
		return fmt.Errorf("Fail2ban changes require root")
	}
	ui := opts.prompter(stderr)
	includeSSH, removePackage := true, false
	switch action {
	case "install":
		if client, ok := fail2ban.SSHClient(); ok && ui.IsTerminal() && !opts.NonInteractive && !opts.AssumeYes {
			answer, err := ui.Line(loc.T("把你当前的登录 IP（") + client.String() + loc.T("）加入白名单，避免输错密码把自己封掉？") + " [Y/n]: ")
			if err != nil {
				return err
			}
			includeSSH = !declines(answer)
		}
	case "bantime":
		if value == "" && ui.IsTerminal() && !opts.NonInteractive {
			if current, _, _, _, err := fail2ban.Policy(); err == nil {
				fmt.Fprintln(stdout, loc.T("当前封禁时长:"), current)
			}
			answer, err := ui.Line(loc.T("新的封禁时长（纯数字=分钟；也可写 10m / 1h / 1d / 1w；-1=永久）") + " [30]: ")
			if err != nil {
				return err
			}
			value = strings.TrimSpace(answer)
			if value == "" {
				value = "30"
			}
		}
	case "unban-all":
		if !opts.AssumeYes && !opts.NonInteractive {
			answer, err := ui.Line(loc.T("确认解封当前所有被封禁的 IP？") + " [Y/n]: ")
			if err == io.EOF || declines(answer) {
				return nil
			}
			if err != nil {
				return err
			}
		}
	case "uninstall":
		if opts.NonInteractive || !ui.IsTerminal() {
			return fmt.Errorf("Fail2ban uninstall requires an interactive terminal")
		}
		fmt.Fprintln(stdout, "1)", loc.T("只移除本脚本的 SSH 防护配置（保留 Fail2ban 及其他 jail）"))
		fmt.Fprintln(stdout, "2)", loc.T("卸载 Fail2ban（保留 /etc/fail2ban 下你自己的其他配置）"))
		choice, err := ui.Line(loc.T("请选择:") + " [0-2]: ")
		if err != nil {
			return err
		}
		switch strings.TrimSpace(choice) {
		case "1":
		case "2":
			if opts.AssumeYes {
				fmt.Fprintln(stdout, loc.T("已取消"))
				return nil
			}
			answer, err := ui.Line(loc.T("确认卸载 Fail2ban？") + " [y/N]: ")
			if err != nil {
				return err
			}
			answer = strings.ToLower(strings.TrimSpace(answer))
			if answer != "y" && answer != "yes" {
				fmt.Fprintln(stdout, loc.T("已取消"))
				return nil
			}
			removePackage = true
		case "0":
			return nil
		default:
			fmt.Fprintln(stdout, loc.T("无效选择"))
			return nil
		}
	case "ban", "unban", "on", "enable", "off", "disable", "restart", "tune", "whitelist":
	default:
		return fmt.Errorf("unknown Fail2ban command %q", action)
	}

	lockCtx, stopWaiting := context.WithTimeout(ctx, 30*time.Second)
	lease, err := lock.Acquire(lockCtx, "/run/adam-maintain.lock")
	stopWaiting()
	if err != nil {
		return err
	}
	defer lease.Close()

	if action == "tune" || action == "whitelist" {
		if !ui.IsTerminal() || opts.NonInteractive {
			return fmt.Errorf("%s", loc.T("此操作需要交互式终端"))
		}
		g := guide{stdout, ui, loc}
		return g.fail2banPolicy(ctx, manager, action)
	}

	var message string
	switch action {
	case "install":
		err = manager.Install(ctx, includeSSH)
		message = "Fail2ban 已启动，SSH 防护生效"
	case "bantime":
		err = manager.SetBanTime(ctx, value)
		message = "封禁时长已改为"
	case "ban", "unban":
		addr, changeErr := manager.ChangeBan(ctx, action, value)
		if changeErr != nil {
			if action == "unban" && ui.IsTerminal() && !opts.NonInteractive {
				return fmt.Errorf("%s: %w", loc.T("解封失败（该 IP 可能本来就没有被封）"), changeErr)
			}
			return changeErr
		}
		label := "已封禁"
		if action == "unban" {
			label = "已解封"
		}
		fmt.Fprintln(stdout, loc.T(label), addr)
		return nil
	case "unban-all":
		err = manager.UnbanAll(ctx)
		message = "已解封所有 IP"
	case "on", "enable":
		err = manager.Start(ctx)
		message = "Fail2ban 已启用（开机自启）"
	case "off", "disable":
		err = manager.Stop(ctx)
		message = "Fail2ban 已停用（现有封禁随服务停止而解除，配置保留）"
	case "restart":
		err = manager.Restart(ctx)
		if err != nil && ui.IsTerminal() && !opts.NonInteractive {
			return fmt.Errorf("%s: %w", loc.T("重启失败: journalctl -u fail2ban -n 30"), err)
		}
		message = "Fail2ban 已重启"
	case "uninstall":
		err = manager.Uninstall(ctx, removePackage)
		message = "已移除本脚本的 SSH 防护配置"
		if removePackage {
			message = "Fail2ban 已卸载"
		}
	}
	if err != nil {
		if ui.IsTerminal() && !opts.NonInteractive {
			hint := map[string]string{
				"unban-all": "解封失败，请查看: fail2ban-client status",
				"off":       "停用 Fail2ban 失败",
				"disable":   "停用 Fail2ban 失败",
			}[action]
			switch {
			case errors.Is(err, fail2ban.ErrInstallPackage):
				hint = "Fail2ban 软件包安装失败，请检查软件源和网络"
			case errors.Is(err, fail2ban.ErrRemovePackage):
				hint = "软件包卸载失败，请手动移除 fail2ban"
			case errors.Is(err, fail2ban.ErrReloadAfterRemoval):
				hint = "Fail2ban 重启后校验失败，请查看: fail2ban-client status"
			}
			if manager.Control.Init == "systemd" && (action == "on" || action == "enable") {
				hint = "启动失败: journalctl -u fail2ban -n 30 --no-pager"
			}
			if hint != "" {
				return fmt.Errorf("%s: %w", loc.T(hint), err)
			}
		}
		return err
	}
	if action == "bantime" {
		value, _ = fail2ban.NormalizeBanTime(value)
		fmt.Fprintln(stdout, loc.T(message), value)
		if ui.IsTerminal() && !opts.NonInteractive {
			fmt.Fprintln(stdout, loc.T("（对之后的新封禁生效）"))
		}
	} else {
		fmt.Fprintln(stdout, loc.T(message))
	}
	return nil
}

func (g guide) fail2banPolicy(ctx context.Context, manager fail2ban.Manager, action string) error {
	_, window, retries, whitelist, err := fail2ban.Policy()
	if err != nil {
		return err
	}
	if action == "tune" {
		fmt.Fprintln(g.out, g.loc.T("当前触发条件:"), window, g.loc.T("内失败"), retries, g.loc.T("次"))
		retries, err = g.field("最大失败次数 maxretry", retries, func(input string) bool {
			n, err := strconv.ParseUint(input, 10, 32)
			return err == nil && n > 0
		}, "maxretry 必须是正整数")
		if err != nil {
			return err
		}
		window, err = g.field("统计窗口 findtime（如 10m / 1h，纯数字=分钟）", window, func(input string) bool {
			normalized, err := fail2ban.NormalizeBanTime(input)
			return err == nil && normalized != "-1"
		}, "findtime 格式不合法")
		if err != nil {
			return err
		}
		window, _ = fail2ban.NormalizeBanTime(window)
		if err := manager.SetTrigger(ctx, retries, window); err != nil {
			return err
		}
		fmt.Fprintln(g.out, g.loc.T("触发条件已改为:"), window, g.loc.T("内失败"), retries, g.loc.T("次"))
		return nil
	}
	fmt.Fprintln(g.out, g.loc.T("当前白名单（这些来源永远不会被封）:"), whitelist)
	next, err := g.choose("", "0", choice{"add", "添加 IP / 网段"}, choice{"remove", "移除 IP / 网段"}, choice{"0", "返回"})
	if err != nil || next == "0" {
		return err
	}
	add := next == "add"
	label := "输入要移除的 IP 或网段:"
	if add {
		label = "输入要加入白名单的 IP 或 CIDR 网段:"
	}
	address, err := g.line(label)
	if err != nil || address == "" {
		return err
	}
	result, changed, err := manager.EditWhitelist(ctx, address, add)
	if err != nil {
		return err
	}
	switch {
	case changed:
		fmt.Fprintln(g.out, g.loc.T("白名单已更新:"), result)
	case add:
		g.print("已在白名单中")
	default:
		fmt.Fprintln(g.out, g.loc.T("白名单里没有"), address)
	}
	return nil
}

func declines(answer string) bool {
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "n" || answer == "no"
}

func fail2banMenu(stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
	if opts.NonInteractive {
		fmt.Fprintln(stdout, "adam f2b install|status|banned|log|bantime|ban|unban|unban-all|on|off|restart|uninstall")
		return 0
	}
	ui := opts.prompter(stderr)
	actions := []struct{ command, label string }{
		{"install", "安装 Fail2ban 并启用 SSH 防护"}, {"bantime", "修改封禁时长"},
		{"unban-all", "解封所有 IP"}, {"log", "封禁日志 / 查看被封 IP"},
		{"ban", "手动封禁一个 IP"}, {"unban", "手动解封一个 IP"},
		{"live-log", "实时日志"}, {"status", "服务状态"}, {"restart", "重启服务"},
		{"on", "启用 Fail2ban（开机自启）"}, {"off", "停用 Fail2ban"},
		{"tune", "修改触发条件（失败次数 / 统计窗口）"}, {"whitelist", "白名单管理"},
		{"uninstall", "卸载"},
	}
	g := guide{stdout, ui, loc}
	for {
		g.menuHeading("Fail2ban 管理（SSH 防爆破）")
		bantime, _, _, _, _ := fail2ban.Policy()
		state := "not-installed"
		if fail2ban.Installed() {
			state = "inactive"
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			ctl := service.Controller{Init: service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE"))}
			if ctl.Control(ctx, "is-active", "fail2ban") == nil {
				state = "active"
			}
			cancel()
		}
		fmt.Fprintln(stdout, "  "+loc.T("当前状态:"), menuState(loc, state), "   "+loc.T("封禁时长:"), firstValue(bantime, "-"))
		g.print(menuDivider)
		for i, action := range actions {
			fmt.Fprintf(stdout, "  %2d) %s\n", i+1, loc.T(action.label))
		}
		fmt.Fprintln(stdout, "   0) "+loc.T("返回主菜单"))
		g.print(menuDivider)
		index, err := g.menuNumber(len(actions))
		if err == io.EOF || index == 0 && err == nil {
			return 0
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if index < 0 {
			continue
		}
		action, value := actions[index-1].command, ""
		if action == "ban" {
			value, err = g.line("输入要封禁的 IP 地址:")
		} else if action == "unban" {
			value, err = g.line("输入要解封的 IP 地址:")
		}
		if err == nil {
			err = runFail2ban(action, value, stdout, stderr, opts, loc)
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
		}
		if err := g.pause(); err != nil {
			return 0
		}
	}
}
