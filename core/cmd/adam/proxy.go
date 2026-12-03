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
		return proxy.ServiceLogs(context.Background(), p.control, p.tunnel, p.interactive())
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
					return nil
				}
				return err
			}
			g.print(progress)
		}
		version, err := proxy.Install(ctx, p.control, p.tunnel, *tag, *email, p.adam)
		if err == nil && version != "" {
			fmt.Fprintln(p.output, version)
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
			if handleMaintenanceJob(serviceID+"-repair", p.output, p.control.Runner.Err) != 0 {
				return fmt.Errorf("%s repair failed", serviceID)
			}
			return nil
		}
		if p.tunnel {
			return proxy.RepairTunnel(ctx, p.control, p.adam)
		}
		return proxy.RepairCaddy(ctx, p.control)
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
		token, err = p.ui.Secret(p.loc.T("配置持久化隧道（粘贴 Zero Trust Token）") + " ")
	default:
		return fmt.Errorf("usage: adam tunnel token [--file <path>]")
	}
	if err != nil || token == "" {
		return err
	}
	if !proxy.Installed(true) {
		if _, err := proxy.Install(ctx, p.control, true, "", "", p.adam); err != nil {
			return err
		}
	}
	return proxy.ConfigureTunnel(ctx, p.control, p.adam, token)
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
	if action != "add" {
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			id, args = args[0], args[1:]
		} else if p.interactive() {
			if err := p.list(false); err != nil {
				return err
			}
			answer, err := p.ui.Line(p.loc.T("请选择") + " ")
			if err != nil || answer == "" {
				return err
			}
			id = answer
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
			for _, field := range siteFlags {
				answer, err := p.ui.Line(p.loc.T(field.label) + " ")
				if err != nil {
					return err
				}
				if answer != "" {
					args = append(args, "--"+field.name, answer)
				}
			}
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
	id, err := proxy.ChangeSite(ctx, p.control, action, id, cfg)
	if err == nil {
		fmt.Fprintln(p.output, id)
	}
	return err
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
	title := "Caddy"
	actions := []string{"install", "add", "list", "edit", "toggle", "delete", "config", "auto", "repair", "restart", "status", "logs", "uninstall", "tunnel"}
	if p.tunnel {
		title = "Cloudflare Tunnel"
		actions = []string{"install", "token", "quick", "auto", "repair", "restart", "status", "logs", "uninstall"}
	}
	for {
		fmt.Fprintln(p.output, title)
		for i, action := range actions {
			fmt.Fprintf(p.output, "  %d) %s\n", i+1, action)
		}
		fmt.Fprintln(p.output, "  0) "+p.loc.T("返回主菜单"))
		answer, err := p.ui.Line(p.loc.T("请选择") + " ")
		if err == io.EOF || answer == "0" {
			return nil
		}
		if err != nil {
			return err
		}
		index, err := strconv.Atoi(answer)
		if err != nil || index < 1 || index > len(actions) {
			continue
		}
		action := actions[index-1]
		if action == "tunnel" {
			child := p
			child.tunnel = true
			err = child.menu()
		} else {
			err = p.run(action, nil)
		}
		if err != nil {
			fmt.Fprintln(p.control.Runner.Err, err)
		}
	}
}
