package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/doctor"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/maintenance"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/prompt"
)

type maintenanceUI struct {
	ui       *prompt.Prompter
	out, err io.Writer
	opts     cliOpts
	loc      i18n.Localizer
}

func handleMaintenanceSettings(args []string, stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
	if os.Getenv("ADAM_ROOT_PREFIX") != "" || os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "maintenance requires root on the live host")
		return 1
	}
	screen := maintenanceUI{opts.prompter(stderr), stdout, stderr, opts, loc}
	var err error
	switch args[0] {
	case "menu":
		err = screen.menu()
	case "setting":
		err = screen.setting(args[1:])
	case "github-token":
		err = screen.githubToken(args[1:])
	case "notify":
		err = screen.notification(args[1:])
	case "run-now":
		return screen.runNow()
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func (m maintenanceUI) runNow() int {
	g := guide{m.out, m.ui, m.loc}
	interactive := m.ui.IsTerminal() && !m.opts.NonInteractive
	if interactive {
		g.print("立即执行一次每日维护（脚本自更新 / Snell / Xray 更新检查）...")
	}
	daily := handleMaintenanceJob("maintain", m.out, m.err)
	if interactive {
		g.print("", "立即执行一次保活巡检...")
	}
	var loc *i18n.Localizer
	if interactive {
		loc = &m.loc
	}
	watchdog := runMaintenanceJob("watchdog", m.out, m.err, loc)
	status := max(daily, watchdog)
	if interactive && status == 0 {
		g.print("执行完毕")
	}
	return status
}

func (m maintenanceUI) setting(args []string) error {
	if len(args) > 2 {
		return fmt.Errorf("usage: adam maintain setting [name [on|off|toggle]]")
	}
	for _, p := range maintenance.Preferences {
		if len(args) == 0 {
			enabled, err := p.Enabled()
			if err != nil {
				return err
			}
			fmt.Fprintf(m.out, "%s=%s\n", p.Name, onOff(enabled))
		} else if p.Name == args[0] {
			if len(args) == 1 {
				enabled, err := p.Enabled()
				if err != nil {
					return err
				}
				fmt.Fprintln(m.out, onOff(enabled))
				return nil
			}
			executable, err := os.Executable()
			if err != nil {
				return err
			}
			manager := maintenanceManager(executable, m.out, m.err, nil)
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			enabled, err := manager.SetPreference(ctx, p, args[1])
			if err != nil {
				return err
			}
			if p.Name == "restart" && enabled {
				cfg, _ := config.ParseSafeEnvFile("/etc/nowhere/nowhere.env", nil)
				if cfg["TLS_MODE_VALUE"] == "1" {
					fmt.Fprintln(m.err, m.loc.T("提示：当前 Nowhere 使用 tls=1 临时自签证书，每日重启会导致客户端 pinned 指纹失效（建议迁移至 tls=2）"))
				}
			}
			fmt.Fprintf(m.out, "%s=%s\n", p.Name, onOff(enabled))
			return nil
		}
	}
	if len(args) > 0 {
		return fmt.Errorf("unknown maintenance setting %q", args[0])
	}
	return nil
}

func onOff(enabled bool) string {
	if enabled {
		return "on"
	}
	return "off"
}

func (m maintenanceUI) githubToken(args []string) error {
	if len(args) > 1 || (len(args) != 0 && args[0] != "status" && args[0] != "clear") {
		return fmt.Errorf("usage: adam maintain github-token [status|clear]")
	}
	var token string
	if len(args) != 0 && args[0] == "status" {
		source, _, err := maintenance.GitHubTokenConfigured()
		if err != nil {
			return err
		}
		if source == "" {
			source = "unset"
		}
		fmt.Fprintln(m.out, source)
		return nil
	}
	if len(args) == 0 {
		if m.opts.NonInteractive || !m.ui.IsTerminal() {
			return fmt.Errorf("GitHub token entry requires a terminal")
		}
		g := guide{m.out, m.ui, m.loc}
		g.heading("配置只读 GitHub Token（可选）")
		g.print("仅对 https://api.github.com/ 注入 Bearer Token，避免共享 VPS 出口 IP 触发 60 次/小时匿名限流；留空输入 clear 可清除")
		source, length, err := maintenance.GitHubTokenConfigured()
		if err != nil {
			return err
		}
		switch source {
		case "environment":
			fmt.Fprintf(m.out, m.loc.T("来自环境变量（长度 %d）")+"\n", length)
		case "saved":
			fmt.Fprintf(m.out, m.loc.T("已配置（长度 %d）")+"\n", length)
		}
		token, err = m.ui.Secret(m.loc.T("输入只读 GitHub Token（或输入 clear 清除，直接回车取消）:") + " ")
		if err != nil {
			return err
		}
		token = strings.TrimSpace(token)
		if token == "" {
			return nil
		}
		if token == "clear" {
			token = ""
		}
		if token != "" && !netdl.ValidGitHubToken(token) {
			return fmt.Errorf("%s", m.loc.T("Token 格式无效（仅允许字母/数字/_.-，长度 10-256）"))
		}
	}
	if err := maintenance.SaveGitHubToken(context.Background(), token); err != nil {
		return err
	}
	if len(args) == 0 {
		message := "GitHub Token 已保存（0600 权限，仅对 api.github.com 生效）"
		if token == "" {
			message = "已清除 GitHub Token"
		}
		fmt.Fprintln(m.out, m.loc.T(message))
	}
	return nil
}

func (m maintenanceUI) notification(args []string) error {
	if len(args) == 0 && m.ui.IsTerminal() && !m.opts.NonInteractive {
		return m.notificationWizard()
	}
	provider := "status"
	if len(args) > 1 {
		return fmt.Errorf("usage: adam maintain notify [status|telegram|bark|webhook|toggle|test]")
	}
	if len(args) == 1 {
		provider = args[0]
	}
	switch provider {
	case "status":
		kind, enabled, err := maintenance.NotificationStatus()
		if err != nil {
			return err
		}
		fmt.Fprintf(m.out, "%s %s\n", onOff(enabled), kind)
		return nil
	case "test":
		if handleMaintenanceAlerts("notify-test", m.out, m.err) != 0 {
			return fmt.Errorf("%s", m.loc.T("测试通知发送失败，请检查配置与网络"))
		}
		fmt.Fprintln(m.out, m.loc.T("测试通知发送成功"))
		return nil
	case "toggle":
		if err := maintenance.SaveNotification(context.Background(), provider, "", ""); err != nil {
			return err
		}
		_, enabled, err := maintenance.NotificationStatus()
		if err == nil {
			fmt.Fprintln(m.out, m.loc.T("告警推送已切换为:"), m.loc.T(onOff(enabled)))
		}
		return err
	case "telegram", "bark", "webhook":
		if m.opts.NonInteractive || !m.ui.IsTerminal() {
			return fmt.Errorf("notification credentials require a terminal")
		}
		var chat string
		label := "输入 Webhook 地址（须以 https:// 开头）:"
		if provider == "telegram" {
			label = "输入 Telegram Bot Token（格式 123456:ABC...）:"
		} else if provider == "bark" {
			label = "输入 Bark 推送地址（须以 https:// 开头）:"
		}
		secret, err := m.ui.Secret(m.loc.T(label) + " ")
		if err != nil || secret == "" {
			return err
		}
		if provider == "telegram" {
			chat, err = m.ui.Line(m.loc.T("输入 Chat ID（数字，群组可带负号）:") + " ")
			if err != nil {
				return err
			}
		}
		if err := maintenance.SaveNotification(context.Background(), provider, strings.TrimSpace(secret), strings.TrimSpace(chat)); err != nil {
			return err
		}
		messages := map[string]string{
			"telegram": "Telegram 通知已保存（0600 权限）",
			"bark":     "Bark 通知已保存（0600 权限）",
			"webhook":  "Webhook 通知已保存（0600 权限）",
		}
		fmt.Fprintln(m.out, m.loc.T(messages[provider]))
		return nil
	default:
		return fmt.Errorf("unknown notification command %q", provider)
	}
}

func (m maintenanceUI) notificationWizard() error {
	g := guide{m.out, m.ui, m.loc}
	g.heading("运维告警通知设置（Telegram / Bark / Webhook）")
	kind, enabled, err := maintenance.NotificationStatus()
	if err != nil {
		return err
	}
	fmt.Fprintln(m.out, m.loc.T("当前状态:"), m.loc.T(onOff(enabled)), m.loc.T("通道:"), firstValue(kind, m.loc.T("未配置")))
	selection, err := g.choose(menuDivider, "0",
		choice{"telegram", "配置 Telegram Bot 通知"},
		choice{"bark", "配置 Bark 推送（HTTPS）"},
		choice{"webhook", "配置通用 HTTPS Webhook"},
		choice{"test", "发送测试通知"},
		choice{"toggle", "开启 / 关闭告警推送"},
		choice{"0", "返回"})
	if err == io.EOF || selection == "0" {
		return nil
	}
	if err != nil {
		return err
	}
	return m.notification([]string{selection})
}

func (m maintenanceUI) menu() error {
	if m.opts.NonInteractive || !m.ui.IsTerminal() {
		return fmt.Errorf("maintenance menu requires a terminal")
	}
	type choice struct {
		label  string
		action func() error
		state  func() (bool, error)
	}
	toggles := maintenance.Preferences
	choices := make([]choice, 23)
	for n, index := range []int{1, 2, 3, 4, 5, 6, 7, 8, 18, 22} {
		p := toggles[n]
		choices[index] = choice{label: p.Label, action: func() error { return m.setting([]string{p.Name, "toggle"}) }, state: p.Enabled}
	}
	command := func(args ...string) func() error {
		return func() error {
			// Preserve CLI flags while invoking the shared command handlers.
			opts := m.opts
			opts.Args = args
			if dispatch(opts, i18n.DefaultLangFile, m.loc, m.out, m.err) != 0 {
				return fmt.Errorf("adam %s failed", strings.Join(args, " "))
			}
			return nil
		}
	}
	choices[9] = choice{label: "立即执行一次维护与巡检", action: command("maintain", "run-now")}
	choices[10] = choice{label: "查看维护记录", action: command("maintain-log")}
	choices[11] = choice{label: "重装定时器（修复）", action: command("maintain", "timers", "install")}
	choices[12] = choice{label: "移除全部定时器", action: command("maintain", "timers", "remove")}
	choices[13] = choice{label: "备份全部配置（支持 AES-256-CBC 加密）", action: command("backup")}
	choices[14] = choice{label: "恢复配置（从 .tgz 或 .tgz.enc 备份文件）", action: command("restore")}
	choices[15] = choice{label: "一键诊断", action: command("doctor")}
	choices[16] = choice{label: "清理日志（保留 200M）", action: command("log-cleanup")}
	choices[17] = choice{label: "全局一键修复（全部组件 / 权限 / 证书 / 防火墙）", action: command("repair")}
	choices[19] = choice{label: "告警通知设置（Telegram / Bark / Webhook）", action: m.notificationWizard,
		state: func() (bool, error) { _, enabled, err := maintenance.NotificationStatus(); return enabled, err }}
	choices[20] = choice{label: "导出多客户端配置（Mihomo / sing-box / Surge）", action: command("export")}
	choices[21] = choice{label: "配置只读 GitHub Token（提升 API 限额）", action: func() error { return m.githubToken(nil) }}
	for {
		g := guide{m.out, m.ui, m.loc}
		g.menuHeading("自动维护（保活 / 自动更新）")
		timers := doctor.Collect(doctor.Options{}).Timers
		fmt.Fprintln(m.out, m.loc.T("保活巡检定时器")+":", menuState(m.loc, timers.Watchdog),
			m.loc.T("每日维护定时器")+":", menuState(m.loc, timers.Maintain))
		g.print(menuDivider)
		for i, entry := range choices[1:] {
			label := m.loc.T(entry.label)
			if entry.state != nil {
				if enabled, err := entry.state(); err == nil {
					label += " [" + m.loc.T(onOff(enabled)) + "]"
				}
			}
			fmt.Fprintf(m.out, "  %d) %s\n", i+1, label)
		}
		fmt.Fprintln(m.out, "  0) "+m.loc.T("返回主菜单"))
		answer, err := m.ui.Line(m.loc.T("请选择") + " [0-22]: ")
		if err == io.EOF || answer == "0" {
			return nil
		}
		if err != nil {
			return err
		}
		i, err := strconv.Atoi(strings.TrimSpace(answer))
		if err == nil && i > 0 && i < len(choices) {
			if err := choices[i].action(); err != nil {
				fmt.Fprintln(m.err, err)
			}
			if err := g.pause(); err != nil {
				return nil
			}
		} else {
			g.print("无效选择")
		}
	}
}
