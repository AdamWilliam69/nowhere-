package main

import (
	"context"
	"encoding/json"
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
		return handleMaintenanceJob("xray-repair", stdout, stderr)
	}
	screen := xrayCLI{
		control: service.Controller{Init: service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE")), Runner: execx.Runner{Out: stdout, Err: stderr}},
		ui:      opts.prompter(stderr), opts: opts, loc: loc, out: stdout,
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
		for _, n := range nodes {
			fmt.Fprintf(x.out, "%s\t%s\t%d\t%s\n", n.Tag, n.Type, n.Port, n.Name)
		}
		return nil
	case "links", "config":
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
		return xray.Logs(context.Background(), x.control, x.ui.IsTerminal() && !x.opts.NonInteractive)
	case "status":
		return xray.Status(ctx, x.control)
	case "health":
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
		tag, err := x.selectNode(args)
		if err == nil && tag != "" {
			err = xray.DeleteNode(ctx, x.control, tag)
		}
		return err
	case "restart":
		return xray.Restart(ctx, x.control)
	case "repair":
		return xray.Repair(ctx, x.control)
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
		if ok, err := x.opts.confirmUninstall(x.ui, x.loc, x.out, x.loc.T("确认卸载 Xray? [y/N] ")); err != nil || !ok {
			return err
		}
		return xray.Uninstall(ctx, x.control, *purge)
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
	var err error
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	interactive := len(args) == 0 && !x.opts.NonInteractive && x.ui.IsTerminal()
	if interactive {
		values, err := xray.Settings()
		if err != nil {
			return err
		}
		options.Channel, err = x.line("发布通道 [stable/prerelease/pin]: ")
		if err != nil {
			return err
		}
		if options.Channel == "pin" {
			options.Tag, err = x.line("指定版本: ")
			if err != nil {
				return err
			}
		}
		options.Host, err = x.line("公网地址: ")
		if err != nil {
			return err
		}
		if options.Host == "" {
			options.Host = values["XRAY_PUBLIC_HOST"]
		}
		if options.Tag == "" {
			answer, err := x.line("开启自动更新？[Y/n] ")
			if err != nil {
				return err
			}
			*auto = "on"
			if strings.EqualFold(answer, "n") {
				*auto = "off"
			}
		}
	}
	if *auto != "" {
		if *auto != "on" && *auto != "off" {
			return fmt.Errorf("--auto must be on or off")
		}
		enabled := *auto == "on"
		options.Auto = &enabled
	}
	version, err := xray.Install(ctx, x.control, options)
	if err != nil {
		return err
	}
	if version != "" {
		if executable, err := os.Executable(); err == nil && action == "install" {
			ensureMaintenanceSchedule(executable, x.control)
		}
		fmt.Fprintln(x.out, "Xray "+version)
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
		if err := x.nodeWizard(&n); err != nil {
			return err
		}
		if n.Type == "" {
			return nil
		}
	}
	if n.DNS.Plugin != "" {
		*plugin = n.DNS.Plugin
	}
	var err error
	n.DNS, err = dns.options(*plugin)
	if err != nil {
		return err
	}
	if len(args) == 0 && n.Type == "xhttp-tls" && n.Certificate == "" {
		if err := promptDNS(x.ui, x.loc, n.Issuer, &n.DNS); err != nil {
			return err
		}
	}
	tag, err := xray.AddNode(ctx, x.control, n)
	if err == nil {
		fmt.Fprintln(x.out, tag)
	}
	return err
}

func (x xrayCLI) nodeWizard(n *xray.NodeOptions) error {
	options := []string{"vision", "xhttp-reality", "xhttp-tls", "xhttp-cdn", "venc", "ss2022"}
	answer, err := x.line("节点类型 [1 vision / 2 xhttp-reality / 3 xhttp-tls / 4 xhttp-cdn / 5 venc / 6 ss2022 / 0]: ")
	if err != nil || answer == "" || answer == "0" {
		return err
	}
	index, err := strconv.Atoi(answer)
	if err != nil || index < 1 || index > len(options) {
		return fmt.Errorf("invalid Xray node type")
	}
	n.Type = options[index-1]
	n.Port = []int{443, 8443, 443, 2053, 8880, 8388}[index-1]
	switch n.Type {
	case "vision", "xhttp-reality":
		n.SNI, err = x.realitySNI()
	case "xhttp-tls", "xhttp-cdn":
		n.Domain, err = x.line("域名: ")
	}
	if err != nil {
		return err
	}
	if n.Type == "xhttp-cdn" {
		n.Origin, err = x.line("CDN 回源 [tls/plain]: ")
		if err != nil {
			return err
		}
		if n.Origin == "plain" {
			n.Port = 8080
		}
		answer, err = x.line("客户端端口 [443]: ")
		if err != nil {
			return err
		}
		if answer != "" {
			n.ClientPort, err = strconv.Atoi(answer)
			if err != nil {
				return err
			}
		}
	}
	if n.Type == "xhttp-tls" || n.Type == "xhttp-cdn" && n.Origin != "plain" {
		n.Certificate, err = x.line("证书文件路径（可选）: ")
		if err != nil {
			return err
		}
		if n.Certificate != "" {
			n.Key, err = x.line("私钥文件路径: ")
		} else if n.Type == "xhttp-tls" {
			n.Issuer, err = x.line("证书方式 [letsencrypt-http/cloudflare-dns/letsencrypt-dns]: ")
			if err != nil {
				return err
			}
			n.Email, err = x.line("ACME 邮箱: ")
			if err == nil && n.Issuer == "letsencrypt-dns" {
				n.DNS.Plugin, err = x.line("acme.sh DNS plugin: ")
			}
		}
		if err != nil {
			return err
		}
	}
	answer, err = x.line(fmt.Sprintf(x.loc.T("监听端口 [%d]: "), n.Port))
	if err != nil {
		return err
	}
	if answer != "" {
		n.Port, err = strconv.Atoi(answer)
		if err != nil {
			return err
		}
	}
	if n.Type == "ss2022" {
		n.Method, err = x.line("Shadowsocks 2022 加密方式 [2022-blake3-aes-128-gcm]: ")
	} else if n.Type != "vision" {
		n.Encryption, err = x.line("VLESS Encryption [none/pq/x25519]: ")
	}
	if err != nil {
		return err
	}
	n.Name, err = x.line("节点名称（可选）: ")
	return err
}

func (x xrayCLI) realitySNI() (string, error) {
	answer, err := x.line("REALITY SNI [auto / list / domain]: ")
	if err != nil || answer != "list" {
		return answer, err
	}
	sites := xray.RealitySites()
	for i, host := range sites {
		fmt.Fprintf(x.out, "%2d) %s\n", i+1, host)
	}
	answer, err = x.line("选择站点: ")
	if err != nil {
		return "", err
	}
	i, err := strconv.Atoi(answer)
	if err != nil || i < 1 || i > len(sites) {
		return "", fmt.Errorf("invalid REALITY site selection")
	}
	return sites[i-1], nil
}

func (x xrayCLI) selectNode(args []string) (string, error) {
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
		*tag, err = x.selectNode(positional)
		if err != nil || *tag == "" {
			return err
		}
	}
	if edit == (xray.NodeEdit{}) {
		choice, err := x.line("编辑 [1 SNI / 2 shortIds / 3 uTLS fp / 4 port / 5 XHTTP / 6 ML-DSA-65 / 0]: ")
		if err != nil || choice == "0" || choice == "" {
			return err
		}
		switch choice {
		case "1":
			edit.SNI, err = x.realitySNI()
		case "2":
			edit.RotateShortIDs = true
		case "3":
			edit.Fingerprint, err = x.line("uTLS fp: ")
		case "4":
			port, readErr := x.line("监听端口: ")
			if readErr != nil {
				return readErr
			}
			edit.Port, err = strconv.Atoi(port)
		case "5":
			edit.RotateXHTTP = true
		case "6":
			edit.RotatePQ = true
		default:
			return fmt.Errorf("invalid Xray edit selection")
		}
		if err != nil {
			return err
		}
	}
	return xray.EditNode(ctx, x.control, *tag, edit)
}

func (x xrayCLI) menu() error {
	actions := []struct{ command, label string }{
		{"install", "安装 Xray（SS / VLESS）"}, {"add", "添加节点"},
		{"list", "查看节点列表"}, {"links", "查看节点配置 / 分享链接"},
		{"delete", "删除节点"}, {"update", "检查更新"},
		{"status", "服务状态"}, {"logs", "实时日志"},
		{"restart", "重启服务"}, {"health", "健康检查（只检测）"},
		{"repair", "修复服务"}, {"edit", "编辑节点"},
		{"set-host", "修改分享链接用的公网地址"}, {"auto", "自动更新"},
		{"cnblock", "中国大陆 IP 拦截"}, {"uninstall", "卸载"},
		{"fwd", "Xray 转发"},
	}
	if x.opts.NonInteractive {
		return x.run("help", nil)
	}
	for {
		for i, action := range actions {
			fmt.Fprintf(x.out, "%2d) %s\n", i+1, x.loc.T(action.label))
		}
		answer, err := x.line("Xray [0 返回]: ")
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
	}
}
