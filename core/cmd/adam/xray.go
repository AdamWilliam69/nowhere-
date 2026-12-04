package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/prompt"
	"github.com/siyep/nowhere-/core/internal/service"
	"github.com/siyep/nowhere-/core/internal/xray"
)

type xrayCLI struct {
	control service.Controller
	ui      *prompt.Prompter
	opts    cliOpts
	loc     i18n.Localizer
	out     io.Writer
}

func handleXray(args []string, stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
	if len(args) > 0 && args[0] == "repair" {
		return handleModuleRepair("xray-repair", "Xray 一键修复", stdout, stderr, opts, loc)
	}
	screen := xrayCLI{
		control: service.Controller{Init: service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE")), Runner: execx.Runner{Out: stdout, Err: stderr}},
		ui:      opts.prompter(stderr), opts: opts, loc: loc, out: stdout,
	}
	if screen.ui.IsTerminal() && !opts.NonInteractive {
		screen.control.Progress = (guide{stdout, screen.ui, loc}).serviceProgress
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

func (x xrayCLI) run(action string, args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	switch action {
	case "list":
		nodes, err := xray.Nodes()
		if err != nil {
			return err
		}
		if len(args) == 1 && args[0] == "--json" {
			return json.NewEncoder(x.out).Encode(nodes)
		}
		if len(args) != 0 {
			return fmt.Errorf("usage: adam xray list [--json]")
		}
		if x.ui.IsTerminal() && !x.opts.NonInteractive {
			x.listNodes(ctx, nodes)
			return nil
		}
		for _, n := range nodes {
			fmt.Fprintf(x.out, "%s\t%s\t%d\t%s\n", n.Tag, n.Type, n.Port, n.Name)
		}
		return nil
	case "links", "config":
		if len(args) == 0 && x.ui.IsTerminal() && !x.opts.NonInteractive {
			return x.showNodeLinks(ctx)
		}
		fs := x.flags("links")
		host, tag := fs.String("host", "", "public host"), fs.String("tag", "", "node tag")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() > 1 || fs.NArg() == 1 && *tag != "" {
			return fmt.Errorf("usage: adam xray links [--host HOST] [TAG]")
		}
		if fs.NArg() == 1 {
			*tag = fs.Arg(0)
		}
		links, err := xray.Links(*tag, *host)
		for _, link := range links {
			fmt.Fprintln(x.out, link)
		}
		return err
	case "fwd":
		return x.forward(ctx, args)
	case "logs":
		g := guide{x.out, x.ui, x.loc}
		return g.serviceLogs(x.ui.IsTerminal() && !x.opts.NonInteractive, "实时日志（Ctrl+C 返回）", xray.Logs, x.control)
	case "status":
		if x.ui.IsTerminal() && !x.opts.NonInteractive {
			return x.status(ctx)
		}
		return xray.Status(ctx, x.control)
	case "health":
		if !x.opts.NonInteractive && x.ui.IsTerminal() {
			return x.health(ctx)
		}
		return xray.Health(ctx, x.control)
	case "help", "--help", "-h":
		fmt.Fprintln(x.out, "adam xray install|update|add|edit|list|links|delete|health|repair|restart|status|logs|cnblock|fwd|uninstall")
		return nil
	}
	if os.Geteuid() != 0 || os.Getenv("ADAM_ROOT_PREFIX") != "" {
		return fmt.Errorf("Xray configuration changes require root on the live host")
	}
	switch action {
	case "install", "update":
		return x.install(ctx, action, args)
	case "add":
		return x.add(ctx, args)
	case "edit":
		return x.edit(ctx, args)
	case "delete", "del":
		tag, err := x.selectNode(ctx, args)
		if err != nil || tag == "" {
			return err
		}
		interactive := len(args) == 0 && x.ui.IsTerminal() && !x.opts.NonInteractive
		g := guide{x.out, x.ui, x.loc}
		if interactive && !x.opts.AssumeYes {
			ok, err := g.confirm(x.loc.T("确认删除节点")+" "+tag+x.loc.T("？"), false)
			if err != nil || !ok {
				g.print("已取消")
				return err
			}
		}
		err = xray.DeleteNode(ctx, x.control, tag)
		if err == nil && interactive {
			fmt.Fprintln(x.out, x.loc.T("节点"), tag, x.loc.T("已删除"))
		}
		return err
	case "restart":
		err := xray.Restart(ctx, x.control)
		if err == nil && x.ui.IsTerminal() && !x.opts.NonInteractive {
			guide{x.out, x.ui, x.loc}.print("Xray 已重启")
		}
		return err
	case "repair":
		g := guide{x.out, x.ui, x.loc}
		interactive := x.ui.IsTerminal() && !x.opts.NonInteractive
		if interactive {
			g.heading("Xray 一键修复")
		}
		err := xray.Repair(ctx, x.control)
		if interactive {
			if err == nil {
				g.print("已修复")
			}
			return g.serviceFailure(err, x.control, "adam-xray", "Xray 修复失败")
		}
		return err
	case "cnblock":
		if len(args) == 0 {
			values, err := xray.Settings()
			if err == nil {
				fmt.Fprintln(x.out, values["XRAY_CN_BLOCK"] != "0")
			}
			return err
		}
		if len(args) != 1 || args[0] != "on" && args[0] != "off" {
			return fmt.Errorf("usage: adam xray cnblock [on|off]")
		}
		return xray.ChinaBlock(ctx, x.control, args[0] == "on")
	case "set-host":
		if len(args) == 0 && x.ui.IsTerminal() && !x.opts.NonInteractive {
			return x.changePublicHost(ctx)
		}
		host, err := x.argument(args, "公网地址: ")
		if err != nil {
			return err
		}
		return xray.SetHost(ctx, host)
	case "auto":
		if handleMaintenanceSettings([]string{"setting", "xray", "toggle"}, x.out, x.control.Runner.Err, x.opts, x.loc) != 0 {
			return fmt.Errorf("could not change scheduled Xray updates")
		}
		return nil
	case "uninstall":
		fs := x.flags("uninstall")
		purge := fs.Bool("purge", false, "remove node and forwarding configuration")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("usage: adam xray uninstall [--purge]")
		}
		g := guide{x.out, x.ui, x.loc}
		if x.ui.IsTerminal() && !x.opts.NonInteractive && !xray.Installed() {
			g.print("未检测到 Adam 安装的 Xray 二进制。卸载仍会检查残留的服务单元。")
		}
		ok, err := x.opts.confirmUninstall(x.ui, x.loc, x.out, x.loc.T("确认卸载 Xray（本模块安装的 adam-xray）？")+" [y/N]: ")
		if err != nil || !ok {
			return err
		}
		before := ports.Collect(ports.Discover(ctx, ""))
		if err := xray.Uninstall(ctx, x.control, false); err != nil {
			return err
		}
		if err := g.removeFirewall(ctx, x.control, before, "xray", "同时删除防火墙里这些节点端口的放行规则（"); err != nil {
			return err
		}
		if !*purge {
			*purge, err = g.confirmRemoval(x.loc.T("同时删除全部节点配置")+" /etc/adam-xray"+x.loc.T("（含密钥）？"), false)
			if err != nil {
				return err
			}
		}
		if *purge {
			if err := xray.Uninstall(ctx, x.control, true); err != nil {
				return err
			}
		} else {
			fmt.Fprintln(x.out, x.loc.T("已保留"), "/etc/adam-xray"+x.loc.T("，重装后节点可直接恢复"))
		}
		g.print("Xray 已卸载")
		return nil
	}
	return fmt.Errorf("unknown Xray command %q", action)
}

func (x xrayCLI) flags(action string) *flag.FlagSet {
	fs := flag.NewFlagSet("xray "+action, flag.ContinueOnError)
	fs.SetOutput(x.control.Runner.Err)
	return fs
}

func (x xrayCLI) line(label string) (string, error) {
	if x.opts.NonInteractive {
		return "", fmt.Errorf("supply the required Xray arguments for non-interactive use")
	}
	return x.ui.Line(x.loc.T(label))
}

func (x xrayCLI) argument(args []string, label string) (string, error) {
	switch len(args) {
	case 0:
		return x.line(label)
	case 1:
		return args[0], nil
	default:
		return "", fmt.Errorf("expected one argument")
	}
}

func (x xrayCLI) install(ctx context.Context, action string, args []string) error {
	var options xray.InstallOptions
	fs := x.flags(action)
	fs.StringVar(&options.Host, "host", "", "public host for client links")
	fs.StringVar(&options.Channel, "channel", "", "stable or prerelease")
	fs.StringVar(&options.Tag, "tag", "", "pinned official release")
	fs.BoolVar(&options.Reinstall, "reinstall", action == "install", "reinstall selected release")
	auto := fs.String("auto", "", "on or off")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	interactive := len(args) == 0 && !x.opts.NonInteractive && x.ui.IsTerminal()
	if interactive && action == "install" {
		if err := x.guideInstall(ctx, &options); err != nil {
			if err == errWizardCanceled {
				fmt.Fprintln(x.out, x.loc.T("已取消"))
				return nil
			}
			return err
		}
	} else if interactive {
		g := guide{x.out, x.ui, x.loc}
		g.heading("检查 Xray 更新")
		values, err := xray.Settings()
		if err != nil {
			return err
		}
		current, err := xray.Version(ctx)
		if err != nil {
			return err
		}
		channel := firstValue(values["XRAY_CHANNEL"], "stable")
		fmt.Fprintln(x.out, x.loc.T("当前版本:"), current, "("+channel+")")
		if channel == "pin" {
			fmt.Fprintln(x.out, x.loc.T("已固定在"), values["XRAY_PIN_VERSION"])
			g.print("要换版本或恢复跟随最新，请在「安装 / 重装」重新选择通道。")
			return nil
		}
		g.print("正在查询官方发布 ...")
		options.ReviewUpdate = func(previous, latest string, prerelease bool) (bool, error) {
			label := latest
			if prerelease {
				label += " (" + x.loc.T("预发布") + ")"
			}
			fmt.Fprintln(x.out, x.loc.T("官方最新:"), label)
			have, haveErr := netdl.ParseVersion(previous)
			next, nextErr := netdl.ParseVersion(latest)
			if haveErr == nil && nextErr == nil {
				if next.Compare(have) <= 0 {
					g.print("已经是最新版本")
					return false, nil
				}
				if have.Major() != next.Major() {
					ok, err := g.confirm("检测到跨大版本升级，确认继续吗？", false)
					if err != nil || !ok {
						if err == nil {
							g.print("已取消")
						}
						return false, err
					}
				}
			}
			g.print("跟随最新版本前请了解：", "· 较新的 REALITY 服务端要求客户端握手支持 X25519MLKEM768。请更新 Xray 或 Mihomo 并重新导入链接，部分旧客户端（如旧版 sing-box）无法连接。")
			if x.opts.AssumeYes {
				return true, nil
			}
			ok, err := g.confirm(x.loc.T("升级到")+" "+latest+x.loc.T("？"), true)
			if err == nil && !ok {
				g.print("已取消")
			}
			return ok, err
		}
	}

	if *auto != "" {
		if *auto != "on" && *auto != "off" {
			return fmt.Errorf("--auto must be on or off")
		}
		enabled := *auto == "on"
		options.Auto = &enabled
	}
	install := func() (string, error) {
		return xray.Install(ctx, x.control, options)
	}
	var version string
	var installErr error
	if interactive {
		version, installErr = (guide{x.out, x.ui, x.loc}).retryDownloads(ctx, install)
	} else {
		version, installErr = install()
	}
	if installErr != nil {
		if interactive {
			g := guide{x.out, x.ui, x.loc}
			var lookupErr *xray.ReleaseLookupError
			if action == "install" && errors.As(installErr, &lookupErr) {
				g.print("未能获取 Xray 官方发布信息（GitHub 不可达或被限流），请稍后重试，或选「指定版本」")
			}
			if errors.Is(installErr, service.ErrRolledBack) {
				g.print("新版本失败，已回滚到旧二进制")
			}
			return g.serviceFailure(installErr, x.control, "adam-xray", "Xray 安装或更新失败")
		}
		return installErr
	}
	if version != "" {
		if executable, err := os.Executable(); err == nil && action == "install" {
			ensureMaintenanceSchedule(executable, x.control)
		}
		fmt.Fprintln(x.out, "Xray "+version)
	}
	if interactive && action == "install" && version != "" {
		g := guide{x.out, x.ui, x.loc}
		g.print("安装完成")
		maybeEnableScriptUpdates(ctx, g, x.control.Runner.Err, x.opts.AssumeYes)
		nodes, err := xray.Nodes()
		if err != nil || len(nodes) != 0 {
			return err
		}
		forwards, err := xray.ForwardRules()
		if err != nil {
			return err
		}
		for _, rule := range forwards {
			if rule.Enabled {
				return nil
			}
		}
		if ok, err := g.confirm("现在添加第一个节点？", true); err != nil || !ok {
			return err
		}
		return x.add(ctx, nil)
	}
	return nil
}

func (x xrayCLI) add(ctx context.Context, args []string) error {
	var n xray.NodeOptions
	fs := x.flags("add")
	fs.StringVar(&n.Tag, "tag", "", "node identifier")
	fs.StringVar(&n.Type, "type", "", "vision, xhttp-reality, xhttp-tls, xhttp-cdn, venc or ss2022")
	fs.StringVar(&n.Name, "name", "", "name displayed in client links")
	fs.StringVar(&n.SNI, "sni", "", "REALITY server name")
	fs.StringVar(&n.Domain, "domain", "", "TLS domain")
	fs.StringVar(&n.Listen, "listen", "", "listen address")
	fs.IntVar(&n.Port, "port", 0, "listen port")
	fs.IntVar(&n.ClientPort, "client-port", 0, "CDN client port")
	fs.StringVar(&n.Fingerprint, "fp", "", "client uTLS fingerprint")
	fs.StringVar(&n.Path, "path", "", "XHTTP path")
	fs.StringVar(&n.Padding, "padding", "", "XHTTP padding range")
	fs.StringVar(&n.Origin, "origin", "", "CDN origin tls or plain")
	fs.StringVar(&n.Method, "method", "", "Shadowsocks 2022 method")
	fs.StringVar(&n.Certificate, "cert", "", "external certificate path")
	fs.StringVar(&n.Key, "key", "", "external private key path")
	fs.StringVar(&n.Issuer, "issuer", "", "ACME issuer")
	fs.StringVar(&n.Email, "email", "", "ACME account email")
	fs.StringVar(&n.Encryption, "encryption", "", "VLESS Encryption none, pq or x25519")
	plugin := fs.String("dns-plugin", "", "acme.sh DNS plugin")
	var dns dnsFiles
	dns.flags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	if len(args) == 0 {
		if err := x.nodeWizard(ctx, &n); err != nil {
			return err
		}
		if n.Type == "" {
			return nil
		}
		if (n.Type == "vision" || n.Type == "xhttp-reality") && x.ui.IsTerminal() && !x.opts.NonInteractive &&
			xray.ClockSync(ctx, x.control) == "no" {
			guide{x.out, x.ui, x.loc}.print("检测到系统时钟未 NTP 同步！REALITY maxTimeDiff 仅容忍 ±60 秒偏差，建议运行 timedatectl set-ntp true 或 adam xray repair")
		}
	}
	if len(args) != 0 {
		var err error
		n.DNS, err = dns.options(*plugin)
		if err != nil {
			return err
		}
	}
	g := guide{x.out, x.ui, x.loc}
	guided := len(args) == 0 && x.ui.IsTerminal() && !x.opts.NonInteractive
	add := func() (string, error) {
		if guided && !xray.Installed() {
			g.print("Xray 尚未安装，请运行 adam xray install")
		}
		if guided && n.Type == "xhttp-tls" && n.Certificate == "" {
			switch n.Issuer {
			case "cloudflare-dns":
				g.print("证书申请中（Cloudflare DNS-01，约需 30-60 秒）...")
			case "letsencrypt-http":
				g.print("证书申请中（HTTP-01，需 80 端口，支持 IPv4/IPv6 双栈）...")
			}
		}
		return xray.AddNode(ctx, x.control, n)
	}
	tag, err := add()
	if guided {
		var certErr *xray.CertificateSetupError
		for ctx.Err() == nil && errors.As(err, &certErr) {
			fmt.Fprintln(x.control.Runner.Err, err)
			switch n.Issuer {
			case "letsencrypt-http":
				g.print("证书申请失败：检查域名解析与 80 端口")
			case "cloudflare-dns":
				g.print("证书申请失败：检查 CF 凭证与域名归属")
			case "letsencrypt-dns":
				g.print("证书申请失败：检查 DNS 服务商的凭证与域名归属")
			}
			retry, promptErr := g.confirm("证书获取失败，是否重试或更换证书方式？", true)
			if promptErr != nil || !retry {
				return promptErr
			}
			if promptErr := x.nodeCertificate(ctx, &n); promptErr != nil || n.Type == "" {
				return promptErr
			}
			tag, err = add()
		}
	}
	if err == nil {
		fmt.Fprintln(x.out, tag)
		if guided {
			if n.Type == "xhttp-tls" {
				g.print("证书文件已验证并部署")
			}
			g.print("节点已添加并生效")
			g.firewallProvisionHint(ctx, x.control.Runner.Err, !x.opts.AssumeYes)
			x.printNode(ctx, tag, n)
			if n.Type == "xhttp-cdn" {
				g.print("请在 CDN 将回源端口指向节点监听端口（Cloudflare 可用 Origin Rules），并开启 gRPC / HTTP/2 回源")
			}
		}
	} else if guided {
		return g.serviceFailure(err, x.control, "adam-xray", "未能添加 Xray 节点")
	}
	return err
}

func (x xrayCLI) selectNode(ctx context.Context, args []string) (string, error) {
	if len(args) == 0 && x.ui.IsTerminal() && !x.opts.NonInteractive {
		nodes, err := xray.Nodes()
		if err != nil {
			return "", err
		}
		g := guide{x.out, x.ui, x.loc}
		if len(nodes) == 0 {
			g.print("还没有节点")
			return "", nil
		}
		x.listNodes(ctx, nodes)
		answer, err := g.line("输入序号（回车取消）:")
		if err != nil || answer == "" {
			return "", err
		}
		index, err := strconv.Atoi(answer)
		if err == nil && index >= 1 && index <= len(nodes) {
			return nodes[index-1].Tag, nil
		}
		for _, node := range nodes {
			if answer == node.Tag {
				return answer, nil
			}
		}
		g.print("序号无效")
		return "", nil
	}
	if len(args) == 0 {
		if err := x.run("list", nil); err != nil {
			return "", err
		}
	}
	return x.argument(args, "节点 tag: ")
}

func (x xrayCLI) edit(ctx context.Context, args []string) error {
	var edit xray.NodeEdit
	fs := x.flags("edit")
	tag := fs.String("tag", "", "node tag")
	fs.StringVar(&edit.Name, "name", "", "new node name")
	fs.StringVar(&edit.SNI, "sni", "", "new REALITY server name")
	fs.StringVar(&edit.Fingerprint, "fp", "", "new client uTLS fingerprint")
	fs.StringVar(&edit.Path, "path", "", "new XHTTP path")
	fs.StringVar(&edit.Padding, "padding", "", "new XHTTP padding range")
	fs.IntVar(&edit.Port, "port", 0, "new listener port")
	fs.BoolVar(&edit.RotateShortIDs, "rotate-short-ids", false, "rotate REALITY short IDs")
	fs.BoolVar(&edit.RotateXHTTP, "rotate-xhttp", false, "rotate XHTTP path and padding")
	fs.BoolVar(&edit.RotatePQ, "rotate-pq", false, "rotate REALITY ML-DSA-65 key")
	var positional []string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		positional, args = args[:1], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	positional = append(positional, fs.Args()...)
	if len(positional) > 0 || *tag == "" {
		var err error
		*tag, err = x.selectNode(ctx, positional)
		if err != nil || *tag == "" {
			return err
		}
	}
	if edit == (xray.NodeEdit{}) {
		return x.editNodeWizard(ctx, *tag)
	}
	return xray.EditNode(ctx, x.control, *tag, edit)
}

func (x xrayCLI) menu() error {
	actions := []struct{ command, label string }{
		{"install", "安装 / 重装 Xray 内核（选择通道：最新预发布 / 正式版 / 指定版本）"},
		{"add", "添加节点（REALITY Vision / XHTTP REALITY / XHTTP CDN / XHTTP TLS / VLESS Encryption / SS2022）"},
		{"list", "节点列表"}, {"links", "查看节点配置 / 分享链接"},
		{"delete", "删除节点"}, {"update", "检查并更新内核"},
		{"auto", "自动更新 开 / 关"}, {"health", "健康检查（只检测）"},
		{"repair", "一键修复"}, {"status", "服务状态"}, {"logs", "实时日志"}, {"restart", "重启服务"},
		{"set-host", "修改分享链接用的公网地址"}, {"uninstall", "卸载 Xray"},
		{"cnblock", "大陆流量拦截（geoip:cn / geosite:cn → 拦截）开 / 关"},
		{"fwd", "端口转发（dokodemo-door）"}, {"edit", "编辑 / 热轮换节点（换 SNI / 轮换 shortId / 换指纹 / 换端口）"},
	}
	if x.opts.NonInteractive {
		return x.run("help", nil)
	}
	for {
		g := guide{x.out, x.ui, x.loc}
		g.menuHeading("Xray 管理（SS / VLESS）")
		display, state := xrayMenuStatus(x.loc)
		fmt.Fprintln(x.out, "  "+x.loc.T("当前状态:"), display)
		g.print(menuDivider)
		for i, action := range actions {
			label := x.loc.T(action.label)
			switch action.command {
			case "auto":
				label += preferenceStatus(x.loc, "xray")
			case "cnblock":
				label += " [" + x.loc.T(onOff(state["XRAY_CN_BLOCK"] != "0")) + "]"
			}
			fmt.Fprintf(x.out, "  %2d) %s\n", i+1, label)
		}
		fmt.Fprintln(x.out, "   0) "+x.loc.T("返回主菜单"))
		g.print(menuDivider)
		answer, err := x.line("请选择 [0-17]: ")
		if err == io.EOF || answer == "0" {
			return nil
		}
		if err != nil {
			return err
		}
		index, err := strconv.Atoi(answer)
		if err != nil || index < 1 || index > len(actions) {
			g.print("无效选择")
			continue
		}
		action := actions[index-1].command
		var args []string
		if action == "cnblock" {
			answer, err := x.line("中国大陆拦截 [on/off]: ")
			if err != nil {
				return err
			}
			args = []string{answer}
		}
		if err := x.run(action, args); err != nil {
			fmt.Fprintln(x.control.Runner.Err, err)
		}
		if err := g.pause(); err != nil {
			return nil
		}
	}
}

func xrayMenuStatus(loc i18n.Localizer) (string, map[string]string) {
	if !xray.Installed() {
		return loc.T("未安装"), nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	version, _ := xray.Version(ctx)
	nodes, _ := xray.Nodes()
	state, _ := xray.Settings()
	return fmt.Sprintf("%s · %d %s · %s", firstValue(version, loc.T("版本未知")), len(nodes), loc.T("个节点"),
		firstValue(state["XRAY_CHANNEL"], "stable")), state
}
