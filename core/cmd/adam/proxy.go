package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/doctor"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/prompt"
	"github.com/siyep/nowhere-/core/internal/proxy"
	"github.com/siyep/nowhere-/core/internal/service"
)

type proxyCLI struct {
	tunnel  bool
	adam    string
	control service.Controller
	ui      *prompt.Prompter
	opts    cliOpts
	loc     i18n.Localizer
	output  io.Writer
}

func handleProxy(tunnel bool, args []string, stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
	if !tunnel && len(args) > 0 && args[0] == "tunnel" {
		tunnel, args = true, args[1:]
	}
	adam, err := os.Executable()
	if err == nil {
		screen := proxyCLI{
			tunnel: tunnel, adam: adam,
			control: service.Controller{
				Init:   service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE")),
				Runner: execx.Runner{In: os.Stdin, Out: stdout, Err: stderr},
			},
			ui: opts.prompter(stderr), opts: opts, loc: loc, output: stdout,
		}
		if screen.interactive() {
			screen.control.Progress = (guide{stdout, screen.ui, loc}).serviceProgress
		}
		if len(args) == 0 || args[0] == "menu" {
			err = screen.menu()
		} else {
			err = screen.run(args[0], args[1:])
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func (p proxyCLI) run(action string, args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	switch action {
	case "status":
		return proxy.ServiceStatus(ctx, p.control, p.tunnel)
	case "logs":
		g := guide{p.output, p.ui, p.loc}
		logs := func(ctx context.Context, control service.Controller, follow bool) error {
			return proxy.ServiceLogs(ctx, control, p.tunnel, follow)
		}
		return g.serviceLogs(p.interactive(), "实时日志（Ctrl+C 返回）", logs, p.control)
	case "list":
		if !p.tunnel {
			return p.list(len(args) == 1 && args[0] == "--json")
		}
	case "config":
		if !p.tunnel {
			data, err := proxy.Config()
			if err != nil {
				return err
			}
			_, err = p.output.Write(data)
			return err
		}
	}
	if os.Getenv("ADAM_ROOT_PREFIX") != "" || os.Geteuid() != 0 {
		return fmt.Errorf("proxy configuration changes require root on the live host")
	}
	switch action {
	case "install", "update":
		flags := flag.NewFlagSet(action, flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		tag := flags.String("tag", "", "official release tag")
		email := flags.String("email", "", "Caddy ACME email")
		if err := flags.Parse(args); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return fmt.Errorf("unexpected proxy install arguments")
		}
		if action == "install" && len(args) == 0 && p.interactive() {
			g := guide{p.output, p.ui, p.loc}
			title, name, binary, dir, progress := "安装 / 更新 Caddy（官方仓库）", "Caddy",
				"/usr/local/bin/caddy", "/etc/adam-caddy", "正在查询 Caddy 官方最新版本..."
			if p.tunnel {
				title, name, binary, dir, progress = "安装 / 更新 cloudflared（官方仓库）", "Cloudflare Tunnel (cloudflared)",
					"/usr/local/bin/cloudflared", "/etc/adam-cloudflared", "正在查询 cloudflared 官方最新版本..."
			}
			g.heading(title)
			if err := g.preflight(name, binary, dir, p.opts.AssumeYes); err != nil {
				if err == errWizardCanceled {
					g.print("已取消")
					return nil
				}
				return err
			}
			g.print(progress)
		}
		version, err := proxy.Install(ctx, p.control, p.tunnel, *tag, *email, p.adam)
		if err == nil && version != "" {
			fmt.Fprintln(p.output, version)
			if p.interactive() {
				label := "Caddy 安装完成"
				if p.tunnel {
					label = "cloudflared 安装完成"
				}
				guide{p.output, p.ui, p.loc}.print(label)
			}
		}
		return err
	case "auto", "repair", "restart":
		serviceID := "caddy"
		if p.tunnel {
			serviceID = "tunnel"
		}
		if action == "auto" {
			enable := "toggle"
			if len(args) == 1 {
				enable = args[0]
			}
			if handleMaintenanceSettings([]string{"setting", serviceID, enable}, p.output, p.control.Runner.Err, p.opts, p.loc) != 0 {
				return fmt.Errorf("could not change scheduled %s updates", serviceID)
			}
			return nil
		}
		if action == "repair" {
			title := "Caddy 一键修复"
			if p.tunnel {
				title = "Cloudflare Tunnel 一键修复"
			}
			if handleModuleRepair(serviceID+"-repair", title, p.output, p.control.Runner.Err, p.opts, p.loc) != 0 {
				return fmt.Errorf("%s repair failed", serviceID)
			}
			return nil
		}
		var err error
		if p.tunnel {
			err = proxy.RepairTunnel(ctx, p.control, p.adam)
		} else {
			err = proxy.RepairCaddy(ctx, p.control)
		}
		if err == nil && p.interactive() {
			guide{p.output, p.ui, p.loc}.print("已重启")
		}
		return err
	case "uninstall":
		title, question := "卸载 Caddy", "确认卸载 Caddy（含服务与二进制）？"
		if p.tunnel {
			title, question = "停用 / 卸载 cloudflared", "确认卸载 cloudflared（含服务与二进制）？"
		}
		g := guide{p.output, p.ui, p.loc}
		g.heading(title)
		ok, err := p.opts.confirmUninstall(p.ui, p.loc, p.output, p.loc.T(question)+" [y/N]: ")
		if err != nil || !ok {
			return err
		}
		return p.uninstall(ctx)
	}
	if p.tunnel {
		switch action {
		case "token":
			return p.token(ctx, args)
		case "quick":
			return p.quick(ctx, args)
		}
	} else {
		switch action {
		case "add", "edit", "toggle", "delete":
			return p.site(ctx, action, args)
		}
	}
	return fmt.Errorf("unknown proxy command %q", action)
}

func (p proxyCLI) token(ctx context.Context, args []string) error {
	var token string
	var err error
	switch {
	case len(args) == 2 && args[0] == "--file":
		token, err = prompt.SecretFile(args[1], 4096)
	case len(args) == 0 && p.interactive():
		g := guide{p.output, p.ui, p.loc}
		g.heading("配置持久化隧道（粘贴 Zero Trust Token）")
		g.print("在 Cloudflare Zero Trust 面板复制 Token，也可粘贴完整的 cloudflared service install 命令。")
		token, err = p.ui.Secret(p.loc.T("粘贴 Cloudflare Zero Trust Tunnel Token（输入不回显）: ") + " ")
		if strings.Contains(token, "cloudflared service install") {
			g.print("已自动提取 Cloudflare Tunnel Token")
		}
	default:
		return fmt.Errorf("usage: adam tunnel token [--file <path>]")
	}
	if err != nil {
		return err
	}
	if token == "" {
		if p.interactive() {
			return fmt.Errorf("%s", p.loc.T("Token 不能为空"))
		}
		return nil
	}
	if !proxy.Installed(true) {
		if _, err := proxy.Install(ctx, p.control, true, "", "", p.adam); err != nil {
			return err
		}
	}
	if p.interactive() {
		fmt.Fprintln(p.output, p.loc.T("按 Ctrl+C 停止临时隧道 ..."))
	}
	if err := proxy.ConfigureTunnel(ctx, p.control, p.adam, token); err != nil {
		if len(args) == 0 && p.control.Init == "systemd" {
			return fmt.Errorf("%s: %w", p.loc.T("Cloudflare Tunnel 启动失败，请查看日志：journalctl -u adam-cloudflared -n 20 --no-pager"), err)
		}
		return err
	}
	if len(args) == 0 {
		if p.control.Init == "none" {
			fmt.Fprintln(p.output, p.loc.T("未检测到 systemd 运行环境，已保存 Tunnel Token 但跳过启动服务"))
		} else {
			fmt.Fprintln(p.output, p.loc.T("Cloudflare Tunnel 持久化服务已启动"))
		}
	}
	return nil
}

func (p proxyCLI) quick(ctx context.Context, args []string) error {
	var raw string
	switch len(args) {
	case 0:
		if !p.interactive() {
			return fmt.Errorf("quick tunnel requires a local port")
		}
		value, err := p.ui.Line(p.loc.T("输入本地服务端口（如 8080，将映射到 *.trycloudflare.com）: ") + " ")
		if err != nil {
			return err
		}
		raw = value
	case 1:
		raw = args[0]
	default:
		return fmt.Errorf("usage: adam tunnel quick <local-port>")
	}
	port, err := strconv.Atoi(raw)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid local port")
	}
	if !proxy.Installed(true) {
		if _, err := proxy.Install(ctx, p.control, true, "", "", p.adam); err != nil {
			return err
		}
	}
	return proxy.QuickTunnel(context.Background(), p.control.Runner, port)
}

const siteUsage = "usage: adam proxy add --domain <domain> --upstream <host:port> [--mode https|http|remote]"

var siteFlags = []struct{ name, key, label string }{
	{"domain", "SITE_DOMAIN", "域名"},
	{"upstream", "SITE_UPSTREAM", "上游目标地址（如 127.0.0.1:8080 或 https://example.com）: "},
	{"mode", "SITE_MODE", "模式 [https/http/remote]"},
	{"port", "SITE_PORT", "HTTP 监听端口"},
	{"remark", "SITE_REMARK", "规则备注（可选）: "},
}

func (p proxyCLI) site(ctx context.Context, action string, args []string) error {
	var id string
	guided := p.interactive() && len(args) == 0
	if action != "add" {
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			id, args = args[0], args[1:]
		} else if p.interactive() {
			sites, err := proxy.Sites()
			if err != nil {
				return err
			}
			if len(sites) == 0 {
				fmt.Fprintln(p.output, p.loc.T("暂无反代站点"))
				return nil
			}
			options := make([]choice, 0, len(sites)+1)
			for _, site := range sites {
				options = append(options, choice{site.ID, site.ID + " " + site.Values["SITE_DOMAIN"]})
			}
			options = append(options, choice{"0", "返回"})
			g := guide{p.output, p.ui, p.loc}
			id, err = g.choose("请选择站点", "0", options...)
			if err != nil || id == "0" {
				return err
			}
		} else {
			return fmt.Errorf("proxy %s requires a Caddy site ID", action)
		}
	}
	cfg := make(map[string]string)
	if action == "add" || action == "edit" {
		flags := flag.NewFlagSet(action, flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		for _, field := range siteFlags {
			flags.String(field.name, "", field.key)
		}
		flags.Bool("insecure-upstream", false, "skip upstream TLS validation")
		if len(args) == 0 {
			if !p.interactive() {
				return fmt.Errorf("%s", siteUsage)
			}
			values, err := p.siteWizard(ctx, action, id)
			if err != nil {
				return err
			}
			maps.Copy(cfg, values)
		}
		if err := flags.Parse(args); err != nil {
			return err
		}
		if flags.NArg() != 0 {
			return fmt.Errorf("%s", siteUsage)
		}
		flags.Visit(func(f *flag.Flag) {
			if f.Name == "insecure-upstream" {
				if f.Value.String() == "true" {
					cfg["SITE_INSECURE"] = "1"
				} else {
					cfg["SITE_INSECURE"] = "0"
				}
			}
			for _, field := range siteFlags {
				if field.name == f.Name {
					cfg[field.key] = f.Value.String()
					break
				}
			}
		})
		if strings.HasPrefix(cfg["SITE_UPSTREAM"], "https://") && cfg["SITE_INSECURE"] == "" && p.interactive() {
			ok, err := p.confirm("跳过上游 TLS 证书校验（自签上游选 y）？")
			if err != nil {
				return err
			}
			if ok {
				cfg["SITE_INSECURE"] = "1"
			}
		}
	}
	if action == "delete" && !p.opts.AssumeYes && p.interactive() {
		ok, err := p.confirm("删除反代站点")
		if err != nil || !ok {
			return err
		}
	}
	var confirm ports.ConfirmOccupied
	if guided && (action == "add" || action == "edit") {
		confirm = guide{p.output, p.ui, p.loc}.confirmOccupied
	}
	id, err := proxy.ChangeSite(ctx, p.control, action, id, cfg, confirm)
	if err == errWizardCanceled {
		return nil
	}
	if err != nil && guided && (action == "add" || action == "edit") {
		var duplicate *proxy.DuplicateSiteError
		if errors.As(err, &duplicate) {
			return fmt.Errorf("%s (%s)", p.loc.T("该域名与端口组合已存在反代配置，请改用「编辑反代站点」"), duplicate.ID)
		}
		return (guide{p.output, p.ui, p.loc}).serviceFailure(err, p.control, "adam-caddy", "反代站点变更失败，请检查 Caddy 配置")
	}
	if err == nil {
		fmt.Fprintln(p.output, id)
		if guided {
			switch action {
			case "add", "edit":
				if p.control.Init != "none" {
					fmt.Fprintf(p.output, "%s %s → %s\n", p.loc.T("反代站点已生效："), cfg["SITE_DOMAIN"], cfg["SITE_UPSTREAM"])
				}
			case "delete":
				fmt.Fprint(p.output, p.loc.T("已删除反代站点 "), id, "\n")
			case "toggle":
				sites, _ := proxy.Sites()
				for _, site := range sites {
					if site.ID == id {
						state := "停用"
						if site.Values["SITE_ENABLED"] == "1" {
							state = "启用"
						}
						fmt.Fprintln(p.output, p.loc.T("站点状态已切换为："), p.loc.T(state))
						break
					}
				}
			}
		}
	}
	return err
}

func (p proxyCLI) siteWizard(ctx context.Context, action, id string) (map[string]string, error) {
	g := guide{p.output, p.ui, p.loc}
	values := make(map[string]string)
	if action == "edit" {
		g.heading("编辑反代站点")
		sites, err := proxy.Sites()
		if err != nil {
			return nil, err
		}
		for _, site := range sites {
			if site.ID == id {
				maps.Copy(values, site.Values)
				break
			}
		}
		if len(values) == 0 {
			return nil, fmt.Errorf("%s %s", p.loc.T("找不到站点"), id)
		}
	} else {
		g.heading("添加域名反代站点（自动 HTTPS）")
	}
	w := portalWizard{guide: g, v: values}
	w.field("SITE_DOMAIN", "请输入域名（如: nhk.example.com）", values["SITE_DOMAIN"],
		func(s string) bool { return config.IsValidDomain(strings.ToLower(s)) }, "域名格式不正确")
	values["SITE_DOMAIN"] = strings.ToLower(values["SITE_DOMAIN"])
	if action == "add" {
		w.choose("SITE_MODE", "反代模式：", "https",
			choice{"https", "标准反代（本机/内网服务，自动 HTTPS + WebSocket/XHTTP 透传，推荐）"},
			choice{"remote", "反代远程站点（自动改写 Host 头，支持 HTTPS 上游）"},
			choice{"http", "HTTP 明文反代 / 自定义端口（适合套 Cloudflare CDN 灵活模式或非 443 端口）"})
	}
	if values["SITE_MODE"] == "http" {
		w.field("SITE_PORT", "HTTP 监听端口", firstValue(values["SITE_PORT"], "80"), validPort, "端口不合法")
	}
	if action == "add" && values["SITE_MODE"] != "http" && w.err == nil {
		g.domainPrecheck(ctx, values["SITE_DOMAIN"])
	}
	w.field("SITE_UPSTREAM", "上游目标地址（如 127.0.0.1:8080 或 https://example.com）",
		values["SITE_UPSTREAM"], proxy.ValidUpstream, "目标地址格式不合法")
	allowInsecure := strings.HasPrefix(values["SITE_UPSTREAM"], "https://") &&
		w.confirm("跳过上游 TLS 证书校验（自签上游选 y）？", values["SITE_INSECURE"] == "1")
	values["SITE_INSECURE"] = "0"
	if allowInsecure {
		values["SITE_INSECURE"] = "1"
	}
	w.field("SITE_REMARK", "规则备注（可选）", values["SITE_REMARK"], nil, "")
	delete(values, "SITE_ID")
	delete(values, "SITE_ENABLED")
	return values, w.err
}

func (p proxyCLI) list(jsonOut bool) error {
	sites, err := proxy.Sites()
	if err != nil {
		return err
	}
	if jsonOut {
		bytes, err := proxy.SiteJSON(sites)
		if err == nil {
			fmt.Fprintln(p.output, string(bytes))
		}
		return err
	}
	for _, site := range sites {
		values := site.Values
		fmt.Fprintf(p.output, "%-6s %-26s %-6s %-26s %s %s\n", site.ID, values["SITE_DOMAIN"],
			values["SITE_MODE"], values["SITE_UPSTREAM"], onOff(values["SITE_ENABLED"] == "1"), values["SITE_REMARK"])
	}
	return nil
}

func (p proxyCLI) interactive() bool {
	return p.ui.IsTerminal() && !p.opts.NonInteractive
}

func (p proxyCLI) confirm(label string) (bool, error) {
	answer, err := p.ui.Line(p.loc.T(label) + " [y/N]: ")
	return yes(answer), err
}

func (p proxyCLI) menu() error {
	if !p.interactive() {
		return fmt.Errorf("proxy menu requires a terminal")
	}
	title := "一键域名反代管理"
	actions := []struct{ command, label string }{
		{"install", "安装 / 更新 Caddy（官方仓库）"},
		{"add", "添加域名反代站点（自动 HTTPS）"},
		{"list", "查看反代站点列表"},
		{"edit", "编辑反代站点"},
		{"toggle", "启用 / 停用站点"},
		{"delete", "删除反代站点"},
		{"config", "查看当前 Caddyfile 配置"},
		{"auto", "Caddy 自动更新 开 / 关"},
		{"restart", "重启 Caddy / 查看状态与日志"},
		{"repair", "修复 Caddy（重建配置 / 权限收敛 / 同步防火墙并重启）"},
		{"uninstall", "卸载 Caddy"},
		{"tunnel", "Cloudflare Tunnel 管理（Zero Trust / 临时隧道）"},
	}
	if p.tunnel {
		title = "Cloudflare Tunnel 管理（Zero Trust / 临时隧道）"
		actions = []struct{ command, label string }{
			{"install", "安装 / 更新 cloudflared（官方仓库）"},
			{"token", "配置持久化隧道（粘贴 Zero Trust Token）"},
			{"quick", "启动临时快速隧道（trycloudflare.com，免配置）"},
			{"status", "查看隧道状态与日志"},
			{"restart", "重启持久化隧道"},
			{"repair", "修复 Cloudflare Tunnel（权限收敛 / 重写服务单元并重启）"},
			{"auto", "cloudflared 自动更新 开 / 关"},
			{"uninstall", "停用 / 卸载 cloudflared"},
		}
	}
	g := guide{p.output, p.ui, p.loc}
	for {
		g.menuHeading(title)
		state := doctor.Collect(doctor.Options{RootPrefix: os.Getenv("ADAM_ROOT_PREFIX")}).Services
		fmt.Fprint(p.output, "  "+p.loc.T("当前状态:")+" ")
		exit := "返回主菜单"
		setting := "caddy"
		if p.tunnel {
			setting, exit = "tunnel", "返回"
			fmt.Fprintln(p.output, menuState(p.loc, state.Cloudflared.State))
		} else {
			fmt.Fprintf(p.output, "Caddy %s / Cloudflare Tunnel %s\n",
				caddyState(p.loc, os.Getenv("ADAM_ROOT_PREFIX"), state.Caddy), menuState(p.loc, state.Cloudflared.State))
		}
		g.print(menuDivider)
		if !p.tunnel {
			fmt.Fprintln(p.output, "  ── Caddy "+p.loc.T("域名反代")+" ──")
		}
		for i, action := range actions {
			label := p.loc.T(action.label)
			if action.command == "auto" {
				label += preferenceStatus(p.loc, setting)
			}
			if action.command == "tunnel" {
				fmt.Fprintln(p.output, "  ── Cloudflare Tunnel ──")
			}
			fmt.Fprintf(p.output, "  %2d) %s\n", i+1, label)
		}
		fmt.Fprintln(p.output, "   0) "+p.loc.T(exit))
		g.print(menuDivider)
		index, err := g.menuNumber(len(actions))
		if err == io.EOF || index == 0 && err == nil {
			return nil
		}
		if err != nil {
			return err
		}
		if index < 0 {
			continue
		}
		action := actions[index-1].command
		if action == "tunnel" {
			child := p
			child.tunnel = true
			err = child.menu()
		} else {
			err = p.run(action, nil)
			if action == "restart" && !p.tunnel || action == "status" && p.tunnel {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				if !p.tunnel {
					_ = proxy.ServiceStatus(ctx, p.control, false)
				}
				_ = proxy.ServiceLogs(ctx, p.control, p.tunnel, false)
				cancel()
			}
		}
		if err != nil {
			fmt.Fprintln(p.control.Runner.Err, err)
		}
		if err := g.pause(); err != nil {
			return nil
		}
	}
}
