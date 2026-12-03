package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/doctor"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/maintenance"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/prompt"
	"github.com/siyep/nowhere-/core/internal/selfupdate"
	"github.com/siyep/nowhere-/core/internal/service"
	"github.com/siyep/nowhere-/core/internal/snell"
)

func (o cliOpts) prompter(stderr io.Writer) *prompt.Prompter {
	if o.ui != nil {
		return o.ui
	}
	return prompt.New(os.Stdin, stderr)
}

func (o cliOpts) confirmUninstall(ui *prompt.Prompter, loc i18n.Localizer, out io.Writer, label string) (bool, error) {
	if o.AssumeYes || o.NonInteractive || !ui.IsTerminal() {
		return false, fmt.Errorf("uninstall requires interactive confirmation")
	}
	answer, err := ui.Line(label)
	answer = strings.ToLower(strings.TrimSpace(answer))
	ok := answer == "y" || answer == "yes"
	if !ok && err == nil {
		fmt.Fprintln(out, loc.T("已取消"))
	}
	return ok, err
}

type menuEntry struct {
	label string
	args  []string
}

func topMenu(opts cliOpts, langFile string, loc i18n.Localizer, out, stderr io.Writer) int {
	if opts.NonInteractive {
		printUsage(out, loc)
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	host := ""
	if opts.prompter(stderr).IsTerminal() && os.Getenv("ADAM_ROOT_PREFIX") == "" {
		host = netdl.PublicHost(ctx)
	}
	return selectMenu(opts, langFile, &loc, out, stderr, "请选择操作", func(g guide) {
		renderMainMenu(g, host)
	}, []menuEntry{
		{"Nowhere（Portal / Egress：安装、配置、连接信息、证书、版本）", []string{"nowhere"}},
		{"Snell v6（安装、跟随测试版更新、健康检查、配置）", []string{"snell"}},
		{"Xray（SS2022 / VLESS：REALITY Vision、XHTTP REALITY、XHTTP CDN、VLESS Encryption）", []string{"xray"}},
		{"脚本更新（更新本管理脚本 / 重装快捷命令）", []string{"script"}},
		{"防火墙（ufw：安装、放行与删除端口、启停）", []string{"fw"}},
		{"Fail2ban（封禁时长、被封 IP、启停）", []string{"f2b"}},
		{"系统调优（TCP 调优 tcpfit / XanMod 内核 / DNS / IPv4·IPv6 优先级 / 禁用 IPv6）", []string{"tune"}},
		{"自动维护（保活巡检 / 脚本与内核自动更新）", []string{"maintain", "menu"}},
		{"Realm 端口转发（TCP / UDP 转发、负载均衡、WS / TLS 隧道）", []string{"realm"}},
		{"域名反代（Caddy 多域名自动 HTTPS / Cloudflare Tunnel）", []string{"proxy"}},
	})
}

func renderMainMenu(g guide, host string) {
	root := os.Getenv("ADAM_ROOT_PREFIX")
	report := doctor.Collect(doctor.Options{RootPrefix: root})
	g.banner(g.loc.T("Adam Nowhere Portal 一键管理脚本")+" · v"+CoreVersion,
		fmt.Sprintf("Nowhere %s · Snell v6 · Xray · Realm · %s · %s", TargetNWVersion, g.loc.T("反代"), g.loc.T("调优")))
	fmt.Fprintf(g.out, "  %s: %s  IP: %s\n", g.loc.T("时间"), time.Now().Format("2006-01-02 15:04:05"), firstValue(host, g.loc.T("未知")))
	role := ""
	if report.Services.Nowhere.Role != "none" {
		role = " · " + report.Services.Nowhere.Role
	}
	fmt.Fprintf(g.out, "  Nowhere : %s%s\n", menuState(g.loc, report.Services.Nowhere.State), role)
	fmt.Fprintf(g.out, "  Snell   : %s\n", menuState(g.loc, report.Services.Snell.State))
	fmt.Fprintf(g.out, "  Xray    : %s\n", menuState(g.loc, report.Services.Xray.State))
	fmt.Fprintf(g.out, "  Realm   : %s\n", menuState(g.loc, report.Services.Realm.State))
	fmt.Fprintf(g.out, "  %s : Caddy %s / Cloudflare Tunnel %s\n", g.loc.T("反代"),
		menuState(g.loc, report.Services.Caddy.State), menuState(g.loc, report.Services.Cloudflared.State))
	fail2ban := "not-installed"
	if root == "" {
		if _, err := exec.LookPath("fail2ban-client"); err == nil {
			fail2ban = "inactive"
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			ctl := service.Controller{Init: service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE"))}
			if ctl.Control(ctx, "is-active", "fail2ban") == nil {
				fail2ban = "active"
			}
		}
	}
	fmt.Fprintf(g.out, "  %s : %s      Fail2ban : %s      %s : %s\n", g.loc.T("防火墙"), menuState(g.loc, report.Firewall),
		menuState(g.loc, fail2ban), g.loc.T("保活巡检"), menuState(g.loc, report.Timers.Watchdog))
	g.print(menuDivider)
}

func menuState(loc i18n.Localizer, state string) string {
	labels := map[string]string{
		"active": "运行中", "inactive": "未运行", "unconfigured": "尚未配置",
		"not-installed": "未安装", "unknown": "未知", "firewalld-active": "firewalld 运行中",
		"firewalld-inactive": "firewalld 未运行",
	}
	return loc.T(firstValue(labels[state], state))
}

func scriptMenu(opts cliOpts, langFile string, loc *i18n.Localizer, out, stderr io.Writer) int {
	return selectMenu(opts, langFile, loc, out, stderr, "请选择", func(g guide) {
		g.heading("脚本更新")
		enabled, _ := maintenance.Preferences[1].Enabled()
		fmt.Fprintf(out, "  %s: %s    %s: %s\n", g.loc.T("当前版本"), CoreVersion, g.loc.T("每日自动从仓库更新"), g.loc.T(onOff(enabled)))
	}, []menuEntry{
		{"立即更新本管理脚本（从仓库拉取）", []string{"update-script"}}, {"每日自动从仓库更新 开 / 关", []string{"maintain", "setting", "script", "toggle"}},
		{"重装快捷命令（adam / zt / pz / cxpz / cq）", []string{"shortcuts"}}, {"语言（中文 / English）", []string{"lang"}},
	})
}

func selectMenu(opts cliOpts, langFile string, loc *i18n.Localizer, out, stderr io.Writer, label string, header func(guide), entries []menuEntry) int {
	ui := opts.prompter(stderr)
	mainMenu := label == "请选择操作"
	for {
		g := guide{out, ui, *loc}
		if ui.IsTerminal() && os.Getenv("TERM") != "dumb" {
			fmt.Fprint(out, "\033[2J\033[H")
		}
		header(g)
		exit := "返回主菜单"
		for i, entry := range entries {
			if mainMenu && i == 0 {
				fmt.Fprintf(out, "  ── %s ──\n", loc.T("协议安装"))
			}
			if mainMenu && i == 3 {
				fmt.Fprintf(out, "  ── %s ──\n", loc.T("系统管理"))
			}
			fmt.Fprintf(out, "  %2d) %s\n", i+1, loc.T(entry.label))
		}
		if mainMenu {
			exit = "退出"
		}
		fmt.Fprintln(out, "   0) "+loc.T(exit))
		g.print(menuDivider)
		if mainMenu {
			g.print("提示：输入 adam 打开菜单，zt / pz / cxpz / cq 快捷执行，adam help 查看全部子命令。", menuDivider)
		}
		if opts.NonInteractive {
			return 0
		}
		answer, err := ui.Line(fmt.Sprintf("%s [0-%d]: ", loc.T(label), len(entries)))
		if err == io.EOF || strings.TrimSpace(answer) == "0" {
			return 0
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		i, err := strconv.Atoi(strings.TrimSpace(answer))
		if err != nil || i < 1 || i > len(entries) {
			g.print("无效选择")
			continue
		}
		opts.Args = entries[i-1].args
		if opts.Args[0] == "script" {
			scriptMenu(opts, langFile, loc, out, stderr)
			continue
		}
		if opts.Args[0] == "lang" {
			lang, err := g.choose("选择语言 (Language)", loc.Lang, choice{"zh", "中文 (zh)"}, choice{"en", "English (en)"})
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			opts.Args = append([]string{"lang"}, lang)
		}
		if dispatch(opts, langFile, *loc, out, stderr) == 0 && opts.Args[0] == "lang" {
			loc.Lang = i18n.ResolveLang("", "", langFile)
		}
	}
}

func shortcutAction(name string) string {
	switch name {
	case "zt":
		return "status"
	case "pz":
		return "config"
	case "cxpz":
		return "reconfig"
	case "cq":
		return "restart"
	default:
		return ""
	}
}

func installShortcuts(args []string, out, stderr io.Writer) int {
	if len(args) > 0 || os.Getenv("ADAM_ROOT_PREFIX") != "" {
		fmt.Fprintln(stderr, "usage: adam shortcuts")
		return 1
	}
	path, err := os.Executable()
	if err == nil {
		err = selfupdate.Shortcuts(path)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(out, "adam / zt / pz / cxpz / cq")
	return 0
}

func notificationMenu(opts cliOpts, out, stderr io.Writer, loc i18n.Localizer, args []string) int {
	if len(args) == 0 && !opts.NonInteractive {
		choice, err := opts.prompter(stderr).Line("telegram / bark / webhook / test / toggle / status [status]: ")
		if err != nil && err != io.EOF {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if strings.TrimSpace(choice) != "" {
			args = []string{strings.TrimSpace(choice)}
		}
	}
	return handleMaintenanceSettings(append([]string{"notify"}, args...), out, stderr, opts, loc)
}

func handleSnellAutoUpdate(out, stderr io.Writer) int {
	if os.Geteuid() != 0 || os.Getenv("ADAM_ROOT_PREFIX") != "" {
		fmt.Fprintln(stderr, "Snell update requires root on the live host")
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	version, err := snell.Update(ctx, service.Controller{Init: service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE")), Runner: execx.Runner{Out: out, Err: stderr}})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if version != "" {
		fmt.Fprintln(out, version)
	}
	return 0
}
