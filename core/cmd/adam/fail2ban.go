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
	switch action {
	case "status":
		return manager.ShowStatus(ctx, stdout)
	case "log", "logs", "list", "banned":
		showLogs := action == "log" || action == "logs"
		if showLogs {
			lines, _ := manager.RecentEvents(ctx)
			for _, line := range lines {
				fmt.Fprintln(stdout, line)
			}
		}
		summaries, err := manager.Banned(ctx)
		for _, summary := range summaries {
			fmt.Fprint(stdout, summary)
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
	case "ban", "unban", "on", "enable", "off", "disable", "restart":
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
		message = "Fail2ban 已重启"
	case "uninstall":
		err = manager.Uninstall(ctx, removePackage)
		message = "已移除本脚本的 SSH 防护配置"
		if removePackage {
			message = "Fail2ban 已卸载"
		}
	}
	if err != nil {
		return err
	}
	if action == "bantime" {
		value, _ = fail2ban.NormalizeBanTime(value)
		fmt.Fprintln(stdout, loc.T(message), value)
	} else {
		fmt.Fprintln(stdout, loc.T(message))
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
	actions := []string{"install", "status", "banned", "log", "bantime", "ban", "unban", "unban-all", "on", "off", "restart", "uninstall"}
	for {
		for i, action := range actions {
			fmt.Fprintf(stdout, "%2d) %s\n", i+1, action)
		}
		answer, err := ui.Line("Fail2ban [0]: ")
		if err == io.EOF || answer == "0" {
			return 0
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		choice, err := strconv.Atoi(answer)
		if err != nil || choice < 1 || choice > len(actions) {
			continue
		}
		action := actions[choice-1]
		value := ""
		if action == "ban" || action == "unban" {
			value, err = ui.Line("IP: ")
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
		}
		if err := runFail2ban(action, value, stdout, stderr, opts, loc); err != nil {
			fmt.Fprintln(stderr, err)
		}
	}
}
