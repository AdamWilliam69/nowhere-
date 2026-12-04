package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/doctor"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/nowhere"
	"github.com/siyep/nowhere-/core/internal/nowhere/portal"
	"github.com/siyep/nowhere-/core/internal/nowhere/probe"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/prompt"
	"github.com/siyep/nowhere-/core/internal/selfupdate"
	"github.com/siyep/nowhere-/core/internal/service"
)

type nowhereCLI struct {
	control service.Controller
	ui      *prompt.Prompter
	opts    cliOpts
	loc     i18n.Localizer
	out     io.Writer
}

func handleNowhere(args []string, stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
	if len(args) > 0 {
		switch args[0] {
		case "repair":
			return handleModuleRepair("nowhere-repair", "Nowhere 一键修复", stdout, stderr, opts, loc)
		case "cert-status":
			if len(args) > 1 {
				return handleCerts("cert-status", args[1:], stdout, stderr, opts, loc)
			}
		}
	}
	screen := nowhereCLI{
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

func (n nowhereCLI) run(action string, args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	switch action {
	case "help", "--help", "-h":
		fmt.Fprintln(n.out, "adam nowhere install|install-egress|reconfig|config|status|logs|restart|update|select-version|rollback|probe|fingerprint|migrate-tls2|uninstall")
		return nil
	case "generate-key":
		fmt.Fprintln(n.out, portal.Key())
		if n.ui.IsTerminal() && !n.opts.NonInteractive {
			fmt.Fprintln(n.control.Runner.Err, n.loc.T("格式：32 位小写十六进制（16 随机字节）。Portal、Vector、Egress、Anywhere 四端必须填完全相同的这串字符"))
		}
		return nil
	case "version":
		if n.ui.IsTerminal() && !n.opts.NonInteractive {
			return n.showVersion(ctx)
		}
		v, err := nowhere.Version(ctx)
		if err == nil {
			fmt.Fprintln(n.out, v)
		}
		return err
	case "status":
		if n.ui.IsTerminal() && !n.opts.NonInteractive {
			return n.status(ctx)
		}
		return nowhere.Status(ctx, n.control)
	case "logs":
		g := guide{n.out, n.ui, n.loc}
		return g.serviceLogs(n.ui.IsTerminal() && !n.opts.NonInteractive, "实时日志（Ctrl+C 退出）", nowhere.Logs, n.control)
	case "config", "links":
		return n.showConfig(ctx, args)
	case "fingerprint":
		g := guide{n.out, n.ui, n.loc}
		interactive := n.ui.IsTerminal() && !n.opts.NonInteractive
		if n.ui.IsTerminal() && !n.opts.NonInteractive && nowhere.Role() == "egress" {
			guide{n.out, n.ui, n.loc}.print("本机是 Egress 角色，没有监听证书；Portal 的证书指纹请在 Portal 机上查看")
			return nil
		}
		if interactive {
			g.print("正在获取证书 SHA-256 指纹...")
		}
		fp, journal, err := nowhere.FingerprintSource(ctx, n.control.Init)
		if err == nil {
			if interactive && journal {
				g.print("已从当前服务启动日志读取到自签证书 SHA-256 指纹：")
			}
			fmt.Fprintln(n.out, fp)
		}
		if err != nil && interactive {
			if values, settingsErr := nowhere.Settings("portal"); settingsErr == nil && values["TLS_MODE_VALUE"] == "1" &&
				values["NET_VALUE"] == "udp" && values["PORT_MODE_VALUE"] != "split" && n.control.Init == "systemd" {
				g.print("当前为纯 QUIC/UDP Portal，没有 TLS 监听，且启动日志中未找到指纹")
			}
			return g.serviceFailure(err, n.control, "nowhere", "未能获取指纹，请检查 Portal 是否已启动")
		}
		return err
	case "probe":
		return n.probe(ctx, args)
	case "cert-status":
		if n.ui.IsTerminal() && !n.opts.NonInteractive && os.Getenv("ADAM_ROOT_PREFIX") == "" && os.Getenv("ADAM_NOWHERE_DIR") == "" {
			return n.certificateStatus(ctx)
		}
		if handleCerts(action, args, n.out, n.control.Runner.Err, n.opts, n.loc) != 0 {
			return fmt.Errorf("certificate status failed")
		}
		return nil
	}
	if os.Geteuid() != 0 || os.Getenv("ADAM_ROOT_PREFIX") != "" {
		return fmt.Errorf("Nowhere configuration changes require root on the live host")
	}
	adam, err := os.Executable()
	if err != nil {
		return err
	}
	switch action {
	case "reconfig":
		if len(args) == 0 && !n.opts.NonInteractive && n.ui.IsTerminal() && !n.opts.AssumeYes {
			g := guide{n.out, n.ui, n.loc}
			g.heading("重新配置")
			g.print("将重新走一遍安装向导并覆盖当前配置",
				"注意：v3 密钥与 URL 语法已变更，重新配置后务必把新的 Vector/Egress/Anywhere 连接信息同步到所有对端，旧链接无法继续使用")
			ok, err := g.confirm("确认继续", false)
			if err != nil || !ok {
				return err
			}
		}
		if nowhere.Role() == "egress" {
			return n.installEgress(ctx, adam, args)
		}
		return n.installPortal(ctx, action, adam, args)
	case "install", "migrate-tls2":
		return n.installPortal(ctx, action, adam, args)
	case "install-egress":
		return n.installEgress(ctx, adam, args)
	case "update", "select-version":
		return n.update(ctx, action, adam, args)
	case "rollback":
		g := guide{n.out, n.ui, n.loc}
		if !n.opts.NonInteractive && n.ui.IsTerminal() {
			g.heading("版本回退")
			if !exists("/usr/local/bin/nowhere.previous") {
				g.print("没有可用于回退的本地备份版本", "备份仅在执行过「更新」或「选择版本」之后才会生成")
				return nil
			}
			current, _ := nowhere.Version(ctx)
			target := firstValue(menuVersion("/etc/nowhere/version.previous.txt"), menuVersion("/etc/nowhere/prev-version.txt"))
			fmt.Fprintln(n.out, n.loc.T("当前版本:"), current)
			fmt.Fprintln(n.out, n.loc.T("回退目标 :"), firstValue(target, n.loc.T("未知版本（本地备份二进制）")))
		}
		if ok, err := n.confirm("确认回退 [y/N]: "); err != nil || !ok {
			if err == nil {
				g.print("已取消")
			}
			return err
		}
		version, err := nowhere.Rollback(ctx, n.control)
		if err == nil {
			if n.ui.IsTerminal() && !n.opts.NonInteractive {
				fmt.Fprintln(n.out, n.loc.T("已回退到:"), version)
			} else {
				fmt.Fprintln(n.out, version)
			}
		}
		return err
	case "restart":
		return n.restart(ctx)
	case "repair":
		g := guide{n.out, n.ui, n.loc}
		interactive := n.ui.IsTerminal() && !n.opts.NonInteractive
		if interactive {
			g.heading("Nowhere 一键修复")
		}
		err := nowhere.Repair(ctx, n.control, adam)
		if interactive && err == nil {
			g.print("已修复")
		}
		if interactive {
			return g.serviceFailure(err, n.control, "nowhere", "Nowhere 修复失败")
		}
		return err
	case "auto":
		if handleMaintenanceSettings([]string{"setting", "nowhere", "toggle"}, n.out, n.control.Runner.Err, n.opts, n.loc) != 0 {
			return fmt.Errorf("could not change scheduled Nowhere updates")
		}
		return nil
	case "uninstall":
		fs := n.flags(action)
		purge := fs.Bool("purge", false, "remove Nowhere configuration")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("unexpected arguments")
		}
		return n.uninstall(ctx, adam, *purge)
	}
	return fmt.Errorf("unknown Nowhere command %q", action)
}

func (n nowhereCLI) flags(action string) *flag.FlagSet {
	fs := flag.NewFlagSet("nowhere "+action, flag.ContinueOnError)
	fs.SetOutput(n.control.Runner.Err)
	return fs
}

func (n nowhereCLI) line(label string) (string, error) {
	if n.opts.NonInteractive {
		return "", fmt.Errorf("supply the required Nowhere arguments for non-interactive use")
	}
	return n.ui.Line(n.loc.T(label))
}

func (n nowhereCLI) confirm(label string) (bool, error) {
	if n.opts.AssumeYes {
		return true, nil
	}
	choice, err := n.line(label)
	return strings.EqualFold(choice, "y"), err
}

type portalField struct {
	flag, key, label string
}

var portalFields = []portalField{
	{"tls", "TLS_MODE_VALUE", "TLS 模式 [1/2]: "}, {"host", "PUBLIC_HOST_VALUE", "公网 IP/域名: "},
	{"domain", "DOMAIN_VALUE", "域名: "}, {"cert-method", "CERT_METHOD_VALUE", "证书方式 [manual/letsencrypt-http/cloudflare-dns/letsencrypt-dns]: "},
	{"email", "CERT_EMAIL_VALUE", "ACME 邮箱: "}, {"dns-plugin", "DNS_API_VALUE", "acme.sh DNS plugin: "},
	{"cert", "CRT_VALUE", "证书文件路径: "}, {"cert-key", "KEY_PEM_VALUE", "私钥文件路径: "},
	{"listen", "LISTEN_HOST_VALUE", "监听 IP [*]: "}, {"net", "NET_VALUE", "载体 [mix/tcp/udp]: "},
	{"port-mode", "PORT_MODE_VALUE", "端口模式 [same/split]: "}, {"port", "PORT_VALUE", "监听端口 [443]: "},
	{"tcp-port", "TCP_PORT_VALUE", "TCP 端口: "}, {"udp-port", "UDP_PORT_VALUE", "UDP 端口: "},
	{"tcp-family", "TCP_FAMILY_VALUE", "TCP 地址族 [4/6/auto]: "}, {"udp-family", "UDP_FAMILY_VALUE", "UDP 地址族 [4/6/auto]: "},
	{"morph", "MORPH_VALUE", "Morph [1/0]: "}, {"grade", "MORPH_GRADE_VALUE", "Morph 等级 [full/core]: "},
	{"cipher", "MORPH_CIPHER_VALUE", "Morph 加密方式 [chacha/aes]: "},
	{"tcp-prelude", "MORPH_TCP_PRELUDE_VALUE", "TCP 前导 [fade/full8/low7]: "},
	{"udp-prelude", "MORPH_UDP_PRELUDE_VALUE", "UDP 前导 [fade/full8/low7]: "},
	{"handshake-timeout", "HANDSHAKE_TIMEOUT_VALUE", "握手超时 [auto]: "},
	{"out", "OUT_TYPE_VALUE", "Portal 出口 [direct/socks/egress]: "},
	{"dial-mode", "DIAL_MODE_VALUE", "出站设置 [single/dual]: "}, {"dial", "DIAL_VALUE", "出站源 IP [auto]: "},
	{"dial4", "DIAL4_VALUE", "出站 IPv4 [auto]: "}, {"dial6", "DIAL6_VALUE", "出站 IPv6 [auto]: "},
	{"rate", "RATE_VALUE", "上行 Mbps [0]: "}, {"etar", "ETAR_VALUE", "下行 Mbps [0]: "},
	{"vector", "GENERATE_VECTOR_VALUE", "生成 Vector 链接 [1/0]: "},
	{"vector-carrier", "VECTOR_CARRIER_VALUE", "Vector 载体 [tcp/udp]: "},
	{"egress", "GENERATE_EGRESS_VALUE", "生成 Egress 链接 [1/0]: "},
	{"egress-carrier", "EGRESS_CARRIER_VALUE", "Egress 载体 [tcp/udp]: "},
	{"egress-dial-mode", "EGRESS_DIAL_MODE_VALUE", "Egress 出站设置 [single/dual]: "},
	{"egress-dial", "EGRESS_DIAL_VALUE", "Egress 源地址 [auto]: "},
	{"egress-dial4", "EGRESS_DIAL4_VALUE", "Egress IPv4 [auto]: "},
	{"egress-dial6", "EGRESS_DIAL6_VALUE", "Egress IPv6 [auto]: "},
}

func (n nowhereCLI) installPortal(ctx context.Context, action, adam string, args []string) error {
	options := nowhere.InstallOptions{Role: "portal", Adam: adam, Reconfigure: action != "install", SyncPorts: true, Values: make(map[string]string)}
	fs := n.flags(action)
	var dns dnsFiles
	dns.flags(fs)
	fs.StringVar(&options.Tag, "tag", "", "official Nowhere version")
	fs.BoolVar(&options.PeersUpgraded, "peers-upgraded", false, "confirm old Portal peers cross NW3.2 safely")
	resume := fs.Bool("resume", false, "resume a saved Portal installation draft")
	keyFile := fs.String("key-file", "", "private file containing the Nowhere shared key")
	socksFile := fs.String("socks-file", "", "private file containing the upstream SOCKS endpoint")
	vectorFile := fs.String("vector-socks-file", "", "private file containing the Vector SOCKS endpoint")
	for _, field := range portalFields {
		fs.String(field.flag, "", field.label)
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	interactive := len(args) == 0 && !n.opts.NonInteractive
	g := guide{n.out, n.ui, n.loc}
	resumed := false
	if *resume || interactive && action == "install" {
		draft, err := portal.ReadDraft()
		switch {
		case err == nil:
			resumed = *resume
			if interactive && !*resume {
				g.print("检测到上次未完成的安装草稿：")
				answer, err := g.choose("安装草稿", "resume",
					choice{"resume", "载入草稿，直接进入确认/局部修改并继续（推荐）"},
					choice{"restart", "丢弃草稿，重新从头填写"}, choice{"0", "返回主菜单"})
				if err != nil || answer == "0" {
					return err
				}
				resumed = answer == "resume"
				if !resumed {
					if err := portal.ClearDraft(); err != nil {
						return err
					}
				}
			}
			if resumed {
				maps.Copy(options.Values, draft)
			}
		case *resume || !os.IsNotExist(err):
			if !interactive || *resume {
				return err
			}
			g.print("安装草稿无法安全读取，已忽略")
			fmt.Fprintln(n.control.Runner.Err, err)
			if ok, promptErr := g.confirm("从头填写安装配置？", false); promptErr != nil || !ok {
				return promptErr
			}
		}
	}
	for _, field := range portalFields {
		value := fs.Lookup(field.flag).Value.String()
		if value != "" {
			options.Values[field.key] = value
		}
	}
	for key, path := range map[string]string{"SHARED_KEY_VALUE": *keyFile, "SOCKS_VALUE": *socksFile, "VECTOR_SOCKS_VALUE": *vectorFile} {
		if path != "" {
			value, err := prompt.SecretFile(path, 8192)
			if err != nil {
				return err
			}
			options.Values[key] = value
		}
	}
	if action == "migrate-tls2" {
		if interactive {
			g.heading(n.loc.T("tls=1 升级为真实证书") + " (tls=2)")
			if role := nowhere.Role(); role != "portal" {
				fmt.Fprintln(n.out, n.loc.T("本机不是 Portal 角色（当前：")+firstValue(role, n.loc.T("未安装"))+n.loc.T("），无需迁移证书"))
				return nil
			}
			values, err := nowhere.Settings("portal")
			if err != nil {
				return err
			}
			if values["TLS_MODE_VALUE"] == "2" {
				g.print("当前已是 tls=2 真实证书模式，无需迁移（证书状态见 Nowhere 菜单 11）")
				return nil
			}
		} else if nowhere.Role() != "portal" {
			return fmt.Errorf("TLS migration requires an installed Portal")
		}
		options.Values["TLS_MODE_VALUE"] = "2"
	}
	if interactive {
		if action == "install" && !resumed && !n.opts.menuLanguage && n.opts.Lang == "" && os.Getenv("ADAM_LANG") == "" && n.ui.IsTerminal() {
			g.heading("第 0 步：选择语言")
			lang, err := g.choose("选择语言 (Language)", n.loc.Lang,
				choice{"zh", "中文 (zh)"}, choice{"en", "English (en)"})
			if err != nil {
				return err
			}
			n.loc.Lang = lang
			g.loc = n.loc
			n.control.Progress = g.serviceProgress
			if _, err := i18n.SetLang(languageFile(), lang); err != nil {
				return err
			}
		}
		if action == "install" && nowhere.Role() == "egress" {
			g.print("本机当前是 Egress 角色：继续安装会把 nowhere.service 换成 Portal")
			if ok, err := g.confirm("确认继续", false); err != nil || !ok {
				return err
			}
		}
		var guideErr error
		if action == "migrate-tls2" {
			guideErr = n.guidedTLSMigration(&options)
		} else {
			guideErr = n.guidedPortal(ctx, action, options.Values, &options.DNS, resumed)
		}
		if err := guideErr; err != nil {
			if err == errWizardCanceled {
				g.print("已取消")
				return nil
			}
			return err
		}
		options.Progress = g.portalProgress
		options.CheckCertificateReuse = true
	} else {
		old, _ := nowhere.Settings("portal")
		plugin := firstValue(options.Values["DNS_API_VALUE"], old["DNS_API_VALUE"])
		var err error
		options.DNS, err = dns.options(plugin)
		if err != nil {
			return err
		}
	}

	if options.Values["CERT_METHOD_VALUE"] != "" && options.Values["CERT_METHOD_VALUE"] != "manual" && options.Values["CERT_METHOD_VALUE"] != "self-signed" && options.Values["CRT_VALUE"] == "" {
		options.Values["CRT_VALUE"], options.Values["KEY_PEM_VALUE"] = "", ""
	}
	install := func() (string, error) {
		if interactive && options.Values["CERT_METHOD_VALUE"] == "letsencrypt-http" {
			g.domainPrecheck(ctx, options.Values["DOMAIN_VALUE"])
		}
		return nowhere.Install(ctx, n.control, options)
	}
	var version string
	var err error
	if interactive {
		version, err = n.installGuidedPortal(ctx, action, &options, install)
		if errors.Is(err, errWizardCanceled) {
			return nil
		}
	} else {
		version, err = install()
	}
	if err != nil {
		if interactive && action == "install" {
			if saveErr := portal.SaveDraft(options.Values); saveErr != nil {
				return errors.Join(err, saveErr)
			}
			var field *nowhere.InstallFieldError
			if errors.As(err, &field) && field.Step == "activation" {
				g.print("常见原因：证书路径错误、端口被抢占、密钥格式不合 v3 规范（必须 32 位小写十六进制）")
				if n.control.Init == "systemd" {
					g.print("服务未能启动，查看日志排查：")
					_ = n.control.Runner.Run(ctx, "journalctl", "-u", "nowhere", "-n", "30", "--no-pager")
				}
				g.print("服务启动失败，已保留安装草稿；排查后重新运行安装可直接续装")
			}
		}
		return err
	}
	if interactive && action == "install" || *resume {
		if err := portal.ClearDraft(); err != nil {
			return err
		}
	}
	if action == "install" || action == "migrate-tls2" {
		ensureMaintenanceSchedule(adam, n.control)
	}
	if interactive && n.ui.IsTerminal() && !n.opts.AssumeYes {
		n.renewalDryRun(ctx)
	}
	fmt.Fprintf(n.out, "Nowhere %s (portal)\n", version)
	showReport := !n.opts.NonInteractive && (interactive || n.ui.IsTerminal())
	if showReport {
		g.firewallProvisionHint(ctx, n.control.Runner.Err, action == "install" && !n.opts.AssumeYes)
		if action == "migrate-tls2" && n.control.Init != "none" {
			g.print("迁移完成：已是 tls=2，服务运行中")
		}
		g.heading("第 12 步：生成连接信息")
		if err := n.portalReport(ctx, version, true); err != nil {
			fmt.Fprintln(n.control.Runner.Err, err)
		}
		if action == "install" {
			g.heading("第 13 步：快捷命令校验")
			if selfupdate.ShortcutsReady(adam) {
				g.print("快捷命令已就绪：输入 adam 打开菜单")
			} else {
				g.print("安装完成，但快捷命令校验未通过（服务本身不受影响），请稍后执行 adam shortcuts 重新安装")
			}
		}
		if action == "migrate-tls2" {
			g.print("请把上面新的连接串同步到全部 Vector / Egress / Anywhere 对端，旧 pin= 连接串已失效")
		}
	}
	return nil
}

func (n nowhereCLI) installEgress(ctx context.Context, adam string, args []string) error {
	options := nowhere.InstallOptions{Role: "egress", Adam: adam, Values: make(map[string]string), SyncPorts: true}
	fs := n.flags("install-egress")
	file := fs.String("url-file", "", "private file containing the Egress connection URL")
	prelude := fs.String("prelude", "", "fade, low7 or full8")
	timeout := fs.String("handshake-timeout", "", "handshake timeout")
	fs.StringVar(&options.Tag, "tag", "", "official Nowhere version")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("pass the Egress URL with --url-file or enter it at the hidden prompt")
	}
	var uri string
	var err error
	previous, _ := nowhere.Settings("egress")
	interactive := len(args) == 0 && !n.opts.NonInteractive
	if interactive {
		uri, *prelude, *timeout, err = n.guidedEgress(previous["NOWHERE_EGRESS"])
		if err == errWizardCanceled {
			fmt.Fprintln(n.out, n.loc.T("已取消"))
			return nil
		}
	} else if *file != "" {
		uri, err = prompt.SecretFile(*file, 8192)
	} else if !n.opts.NonInteractive {
		uri, err = n.ui.Secret(n.loc.T("Egress 连接链接（输入不回显）: "))
	} else if nowhere.Role() != "egress" {
		return fmt.Errorf("--url-file is required in non-interactive mode")
	}
	if err != nil {
		return err
	}
	if uri == "" {
		uri = previous["NOWHERE_EGRESS"]
	}

	options.Values["NOWHERE_EGRESS"] = uri
	if *prelude != "" {
		options.Values["EGRESS_PRELUDE"] = *prelude
	}
	if *timeout != "" {
		options.Values["EGRESS_HANDSHAKE_TIMEOUT"] = *timeout
	}
	g := guide{n.out, n.ui, n.loc}
	if interactive {
		g.heading("准备 Egress 运行环境")
		options.Progress = func(stage string) {
			switch stage {
			case "保存配置":
				g.heading("保存 Egress 配置并创建系统服务")
			case "创建系统服务":
				g.print(stage)
			case "启动系统服务并检查监听端口":
				g.heading("启动 Egress 服务")
			default:
				g.heading(stage)
			}
		}
		options.RefreshBinary, err = n.refreshEgressBinary(ctx, uri, g)
		if err != nil {
			return err
		}
	}
	wasPortal := nowhere.Role() == "portal"
	var portalPorts ports.Registry
	if wasPortal && interactive {
		portalPorts = ports.Collect(ports.Discover(ctx, ""))
	}
	install := func() (string, error) { return nowhere.Install(ctx, n.control, options) }
	var version string
	if interactive {
		version, err = g.retryDownloads(ctx, install)
	} else {
		version, err = install()
	}
	if err != nil && interactive {
		var field *nowhere.InstallFieldError
		var download *netdl.DownloadError
		if errors.As(err, &field) && field.Step == "activation" {
			if n.control.Init == "systemd" {
				g.print("Egress 服务未能启动，日志如下：")
				_ = n.control.Runner.Run(ctx, "journalctl", "-u", "nowhere", "-n", "30", "--no-pager")
			}
			g.print("安装中止：请按日志排查（常见：密钥 / pin / 端口 / Portal 未设 out=egress / 载体与 Portal 监听不对应）")
		} else if errors.As(err, &download) {
			g.print("二进制下载失败，安装中止")
		}
	}
	if err == nil {
		if wasPortal && interactive {
			if err := g.removeFirewall(ctx, n.control, portalPorts, "nowhere", "本机不再是 Portal：删除防火墙里原 Portal 端口的放行规则（"); err != nil {
				return err
			}
		}
		ensureMaintenanceSchedule(adam, n.control)
		fmt.Fprintf(n.out, "Nowhere %s (egress)\n", version)
		if interactive {
			g.banner("✅  " + n.loc.T("操作完成！"))
			if n.control.Init != "none" {
				g.print("Egress 服务已启动（注册结果请看日志：ACCEPTED 为成功；BUSY 表示 Portal 的待命注册容量已满（主要出现在 TLS 载体），本机会自动重试）")
			}
			if err := n.egressReport(version); err != nil {
				fmt.Fprintln(n.control.Runner.Err, err)
			}
			g.print("查看状态：adam nowhere status", "查看日志：adam nowhere logs")
		}
	}
	return err
}

func (n nowhereCLI) showVersion(ctx context.Context) error {
	g := guide{n.out, n.ui, n.loc}
	g.heading("查看当前版本 / 检查更新")
	current, _ := nowhere.Version(ctx)
	fmt.Fprintln(n.out, n.loc.T("当前版本:"), firstValue(current, n.loc.T("未安装")))
	if recorded := menuVersion("/etc/nowhere/version.txt"); recorded != "" {
		fmt.Fprintln(n.out, n.loc.T("记录的版本 tag    :"), recorded)
	}
	if role := nowhere.Role(); role != "" {
		fmt.Fprintln(n.out, n.loc.T("本机角色          :"), role)
	}
	fmt.Fprintln(n.out, n.loc.T("脚本版本:"), CoreVersion)
	previous := firstValue(menuVersion("/etc/nowhere/version.previous.txt"), menuVersion("/etc/nowhere/prev-version.txt"))
	if previous != "" {
		fmt.Fprintln(n.out, n.loc.T("上一个版本:"), previous)
	}
	g.print("正在查询 GitHub 最新版本...")
	query, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	latest, err := nowhere.LatestRelease(query)
	if err != nil || latest == "" {
		g.print("无法查询最新版本，请检查网络")
		return nil
	}
	target, err := netdl.ParseVersion(latest)
	have, haveErr := netdl.ParseVersion(current)
	switch {
	case err != nil || haveErr != nil:
		fmt.Fprintln(n.out, n.loc.T("最新版本:"), latest)
	case target.Compare(have) > 0:
		fmt.Fprintln(n.out, n.loc.T("有新版本可用:"), latest)
		g.print("可用 Nowhere 菜单 13 或 adam nowhere update 升级")
	default:
		fmt.Fprintln(n.out, n.loc.T("已是最新版本"), current)
	}
	return nil
}

func (n nowhereCLI) update(ctx context.Context, action, adam string, args []string) error {
	options := nowhere.InstallOptions{Adam: adam, SyncPorts: true}
	fs := n.flags(action)
	fs.StringVar(&options.Tag, "tag", "", "official Nowhere version")
	fs.BoolVar(&options.PeersUpgraded, "peers-upgraded", false, "confirm legacy peer upgrade")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	g := guide{n.out, n.ui, n.loc}
	interactive := n.ui.IsTerminal() && !n.opts.NonInteractive && len(args) == 0
	if action == "select-version" && options.Tag == "" {
		if n.opts.NonInteractive {
			return fmt.Errorf("--tag is required")
		}
		g.heading("选择要安装的版本（支持回退到历史版本）")
		current, _ := nowhere.Version(ctx)
		fmt.Fprintln(n.out, n.loc.T("当前版本:"), current)
		g.print("正在获取版本列表...")
		tags, err := nowhere.ReleaseTags(ctx)
		if err != nil || len(tags) == 0 {
			return fmt.Errorf("%s", n.loc.T("未能获取版本列表，请检查网络"))
		}
		choices := make([]choice, 0, len(tags)+1)
		for _, tag := range tags {
			label := tag
			if tag == current {
				label += " ← " + n.loc.T("当前版本")
			}
			choices = append(choices, choice{tag, label})
		}
		choices = append(choices, choice{"0", "取消"})
		options.Tag, err = g.choose("选择要切换到的版本序号:", "0", choices...)
		if err != nil {
			return err
		}
		switch options.Tag {
		case "0":
			g.print("已取消")
			return nil
		case current:
			g.print("已经是该版本，无需切换")
			return nil
		}
		if !n.opts.AssumeYes {
			ok, err := g.confirm(n.loc.T("确认切换到")+" "+options.Tag, false)
			if err != nil || !ok {
				if err == nil {
					g.print("已取消")
				}
				return err
			}
		}
	}
	var review func(*nowhere.InstallOptions, string, string) (bool, error)
	if interactive && action == "update" {
		g.heading("更新 Nowhere 二进制（更新到最新版）")
		g.print("正在获取最新版本号...")
		review = func(options *nowhere.InstallOptions, current, latest string) (bool, error) {
			fmt.Fprintln(n.out, n.loc.T("当前版本:"), current)
			fmt.Fprintln(n.out, n.loc.T("最新版本:"), latest)
			have, fromErr := netdl.ParseVersion(current)
			next, toErr := netdl.ParseVersion(latest)
			if fromErr == nil && toErr == nil {
				if next.Major() == have.Major() && next.Compare(have) <= 0 {
					g.print("已经是最新版本，无需更新")
					return false, nil
				}
				threshold, _ := netdl.ParseVersion("v3.2.0")
				if have.Major() == 3 && next.Major() == 3 && nowhere.Role() == "portal" &&
					have.Compare(threshold) < 0 && next.Compare(threshold) >= 0 {
					g.print("本次升级会跨过 v3.2.0：此后 Portal 只接受带认证的 Morph TCP Prelude，仍在 v3.0.x 的 Vector/Egress/Anywhere（morph=1 + TLS/TCP）会连不上")
					ok, err := g.confirm("对端已就绪，继续升级", false)
					if err != nil || !ok {
						if err == nil {
							g.print("已取消")
						}
						return false, err
					}
					options.PeersUpgraded = true
				}
			}
			return true, nil
		}
	}
	previous, version, err := nowhere.Update(ctx, n.control, options, review)
	if err != nil && interactive {
		if errors.Is(err, service.ErrRolledBack) {
			g.print("新版本启动失败并已回滚到上一版本")
		}
		return g.serviceFailure(err, n.control, "nowhere", "Nowhere 版本切换失败")
	}
	if err == nil && version != "" {
		fmt.Fprintln(n.out, version)
		printNowhereUpgradeNotes(n.control.Runner.Err, n.loc, previous, version)
	}
	return err
}

func printNowhereUpgradeNotes(out io.Writer, loc i18n.Localizer, previous, version string) {
	from, fromErr := netdl.ParseVersion(previous)
	to, toErr := netdl.ParseVersion(version)
	if fromErr != nil || toErr != nil || from.Compare(to) >= 0 {
		return
	}
	crossed := func(tag string) bool {
		threshold, _ := netdl.ParseVersion(tag)
		return from.Compare(threshold) < 0 && to.Compare(threshold) >= 0
	}
	if crossed("v3.2.0") {
		fmt.Fprintln(out, loc.T("v3.2.0 起 Portal 强制 Authenticated Prelude、不再有回退：仍停留在 v3.0.x 的 Vector/Egress/Anywhere 在 morph=1 的 TLS/TCP 载体上会被静默拒绝"))
		fmt.Fprintln(out, loc.T("请把所有对端升级到"), "≥", loc.T("v3.1.0（建议与本机同版本）；QUIC 载体与 morph=0 不受这条影响"))
	}
	if crossed("v3.3.0") {
		fmt.Fprintln(out, loc.T("v3.3.0 新增：Egress 可走 TLS/TCP（egress://KEY")+"@"+loc.T("HOST/tcp:PORT）、多台 Egress 可同时注册、NOW_MORPH_UDP_PRELUDE、握手超时默认按共享密钥派生（3–30s）"))
		fmt.Fprintln(out, loc.T("现有 URL / 密钥 / 证书无需迁移；要用 TLS 载体的 Egress，出口机也需"), "≥ v3.3.0")
	}
	if crossed("v3.4.0") {
		fmt.Fprintln(out, loc.T("v3.4.0 新增：Morph 掩码算法 cipher=aes（AES-128-CTR，默认仍为 cipher=chacha）；默认配置下现有 URL / 密钥 / 证书无需改动、对端可独立升级"))
		fmt.Fprintln(out, loc.T("v3.4.0 互通提醒：若启用 cipher=aes，两端（含分享链接与 nowhere fingerprint）必须均"), "≥", loc.T("v3.4.0 且使用相同 cipher，没有协商也没有回退"))
		fmt.Fprintln(out, loc.T("v3.4.0 QUIC 流控变更：单流接收窗口调至 4 MiB，连接接收窗口 16/16/32 MiB（memory/balanced/throughput），发送窗口 8/16/32 MiB；高 RTT 链路下单流吞吐可能下降"))
		fmt.Fprintln(out, loc.T("v3.4.0 修复 Linux GNU（x86_64-unknown-linux-gnu）在无 AVX 处理器上的 SIGILL 崩溃；仍运行 v3.3.0 GNU 构建的机器建议升级到 v3.4.0+"))
	}
	if crossed("v3.5.0") {
		fmt.Fprintln(out, loc.T("v3.5.0 新增：Morph 档位 grade=core（Core Morph 核心乱形，默认仍为 grade=full；两档均支持 chacha 与 aes）；默认 full + chacha 与 v3.4.0 / v3.3.0 互通，现有 URL / 密钥 / 证书不变"))
		fmt.Fprintln(out, loc.T("v3.5.0 互通提醒：若启用 grade=core，两端（Portal / Vector / Egress / 分享链接 / nowhere fingerprint）必须均"), "≥", loc.T("v3.5.0 且使用完全相同的 grade 与 cipher，没有协商也没有回退"))
	}
}

func (n nowhereCLI) showConfig(ctx context.Context, args []string) error {
	if len(args) > 1 || len(args) == 1 && args[0] != "--json" {
		return fmt.Errorf("usage: adam nowhere config [--json]")
	}
	role := nowhere.Role()
	if role == "egress" {
		if len(args) == 0 && n.ui.IsTerminal() && !n.opts.NonInteractive {
			version, _ := nowhere.Version(ctx)
			return n.egressReport(firstValue(version, TargetNWVersion))
		}
		values, err := nowhere.Settings(role)
		if err != nil {
			return err
		}
		if len(args) > 0 {
			return json.NewEncoder(n.out).Encode(map[string]string{"role": role, "url": values["NOWHERE_EGRESS"]})
		}
		fmt.Fprintln(n.out, values["NOWHERE_EGRESS"])
		return nil
	}
	if len(args) == 0 && n.ui.IsTerminal() && !n.opts.NonInteractive {
		version, _ := nowhere.Version(ctx)
		return n.portalReport(ctx, firstValue(version, TargetNWVersion), false)
	}
	links, err := nowhere.Links(ctx, n.control.Init)
	if err != nil {
		return err
	}
	if len(args) > 0 {
		return json.NewEncoder(n.out).Encode(links)
	}
	for _, link := range []string{links.TCP, links.UDP, links.ImportTCP, links.ImportUDP, links.Vector, links.Egress} {
		if link != "" {
			fmt.Fprintln(n.out, link)
		}
	}
	return nil
}

func (n nowhereCLI) probe(ctx context.Context, args []string) error {
	interactive := n.ui.IsTerminal() && !n.opts.NonInteractive
	g := guide{n.out, n.ui, n.loc}
	var translate func(string) string
	if interactive {
		translate = n.loc.T
		g.heading("连通性探测 probe（真实 TCP Flow，不发送业务数据）")
		if !nowhere.Installed() {
			return fmt.Errorf("%s", n.loc.T("未找到 Nowhere 二进制，请先安装"))
		}
		if nowhere.Role() == "egress" {
			g.print("本机是 Egress 角色：probe 需要以 Vector 身份连接 Portal，请在 Portal 机或客户端机上执行")
			return nil
		}
	}
	if nowhere.Role() != "portal" {
		return fmt.Errorf("probe requires an installed Nowhere Portal")
	}
	local, target := false, ""
	for _, arg := range args {
		switch arg {
		case "--local", "-l":
			local = true
		default:
			if target != "" {
				return fmt.Errorf("usage: adam nowhere probe [--local] [host:port]")
			}
			target = arg
		}
	}
	values, err := nowhere.Settings("portal")
	if err != nil {
		return err
	}
	if interactive && !config.IsValidKey(values["SHARED_KEY_VALUE"]) {
		return fmt.Errorf("%s", n.loc.T("当前密钥不符合 v3 规范，无法探测，请先用 Nowhere 菜单 3 重新配置"))
	}
	if target == "" && interactive {
		target, err = g.line("目标地址 host:port（回车默认 example.com:443）:")
		if err != nil {
			return err
		}
	}
	if target == "" {
		target = "example.com:443"
	}
	host := ""
	if !local {
		host = nowhere.PublicHost(ctx, values)
	}
	return probe.Run(ctx, n.out, n.control.Init, values, host, target, local, translate)
}

func (n nowhereCLI) menu() error {
	actions := []struct{ command, label, group string }{
		{"install", "安装 Nowhere Portal（向导）", "安装与配置"},
		{"install-egress", "本机安装为 Egress 服务（出口机用，QUIC 或 TLS 载体）", ""},
		{"reconfig", "重新配置（修改参数）", ""},
		{"config", "查看连接信息 / 导入链接", ""},
		{"generate-key", "生成 v3 共享密钥（32 位十六进制）", ""},
		{"status", "查看服务状态（含 nowhere status）", "运行与排查"},
		{"logs", "查看实时日志", ""},
		{"restart", "重启服务", ""},
		{"probe", "连通性探测 probe（真实 TCP Flow 测试）", ""},
		{"fingerprint", "查看证书指纹（tls=1 自签 / tls=2 文件证书）", "证书"},
		{"cert-status", "检查证书状态 / 手动续期", ""},
		{"version", "查看当前版本 / 检查更新", "版本"},
		{"update", "更新 Nowhere 二进制（更新到最新版）", ""},
		{"select-version", "选择指定版本（版本切换 / 回退到历史版本）", ""},
		{"rollback", "快速回退到上一个版本", ""},
		{"uninstall", "卸载 Nowhere", ""},
		{"migrate-tls2", "tls=1 升级为真实证书 (tls=2)", ""},
		{"auto", "Nowhere 自动更新（仅 NW3 同代安全更新）", ""},
		{"repair", "一键修复（单元 / 权限 / 证书同步 / 保留端口 / 防火墙）", ""},
	}
	if n.opts.NonInteractive {
		return n.run("help", nil)
	}
	for {
		g := guide{n.out, n.ui, n.loc}
		g.menuHeading("Nowhere 管理")
		fmt.Fprintln(n.out, "  "+n.loc.T("当前状态:"), nowhereState(n.loc))
		g.print(menuDivider)
		for i, action := range actions {
			if action.group != "" {
				fmt.Fprintf(n.out, "  ── %s ──\n", n.loc.T(action.group))
			}
			label := n.loc.T(action.label)
			switch action.command {
			case "migrate-tls2":
				if values, err := nowhere.Settings("portal"); err == nil && values["TLS_MODE_VALUE"] == "2" {
					label += n.loc.T("（当前已是 tls=2）")
				}
			case "auto":
				label += preferenceStatus(n.loc, "nowhere")
			}
			fmt.Fprintf(n.out, "  %2d) %s\n", i+1, label)
		}
		fmt.Fprintln(n.out, "   0) "+n.loc.T("返回主菜单"))
		g.print(menuDivider)
		answer, err := n.line("请选择 [0-19]: ")
		if err == io.EOF || answer == "0" {
			return nil
		}
		if err != nil {
			return err
		}
		i, err := strconv.Atoi(answer)
		if err != nil || i < 1 || i > len(actions) {
			g.print("无效选择")
			continue
		}
		action := actions[i-1].command
		if err := n.run(action, nil); err != nil {
			if action == "uninstall" {
				return err
			}
			fmt.Fprintln(n.control.Runner.Err, err)
		}
		if action == "install" && n.opts.Lang == "" && os.Getenv("ADAM_LANG") == "" {
			n.loc.Lang = i18n.ResolveLang("", "", languageFile())
			g.loc = n.loc
		}
		if err := g.pause(); err != nil {
			return nil
		}
	}
}

func nowhereState(loc i18n.Localizer) string {
	root := os.Getenv("ADAM_ROOT_PREFIX")
	report := doctor.Collect(doctor.Options{RootPrefix: root}).Services.Nowhere
	if !report.Installed {
		return loc.T("未安装")
	}
	version := firstValue(menuVersion(filepath.Join(root, "/etc/nowhere/version.txt")), loc.T("版本未知"))
	return strings.Join([]string{version, firstValue(map[string]string{"portal": "Portal", "egress": "Egress"}[report.Role], loc.T("未知")), menuState(loc, report.State)}, " · ")
}
