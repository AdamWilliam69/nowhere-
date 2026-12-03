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
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/nowhere"
	"github.com/siyep/nowhere-/core/internal/nowhere/portal"
	"github.com/siyep/nowhere-/core/internal/nowhere/probe"
	"github.com/siyep/nowhere-/core/internal/prompt"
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
			return handleMaintenanceJob("nowhere-repair", stdout, stderr)
		case "cert-status":
			return handleCerts("cert-status", args[1:], stdout, stderr, loc)
		}
	}
	screen := nowhereCLI{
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

func (n nowhereCLI) run(action string, args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	switch action {
	case "help", "--help", "-h":
		fmt.Fprintln(n.out, "adam nowhere install|install-egress|reconfig|config|status|logs|restart|update|select-version|rollback|probe|fingerprint|migrate-tls2|uninstall")
		return nil
	case "generate-key":
		fmt.Fprintln(n.out, portal.Key())
		return nil
	case "version":
		v, err := nowhere.Version(ctx)
		if err == nil {
			fmt.Fprintln(n.out, v)
		}
		return err
	case "status":
		return nowhere.Status(ctx, n.control)
	case "logs":
		return nowhere.Logs(context.Background(), n.control, n.ui.IsTerminal() && !n.opts.NonInteractive)
	case "config", "links":
		return n.showConfig(ctx, args)
	case "fingerprint":
		fp, err := nowhere.Fingerprint(ctx, n.control.Init)
		if err == nil {
			fmt.Fprintln(n.out, fp)
		}
		return err
	case "probe":
		return n.probe(ctx, args)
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
		if ok, err := n.confirm("回滚 Nowhere? [y/N] "); err != nil || !ok {
			return err
		}
		version, err := nowhere.Rollback(ctx, n.control)
		if err == nil {
			fmt.Fprintln(n.out, version)
		}
		return err
	case "restart":
		return nowhere.Restart(ctx, n.control)
	case "repair":
		return nowhere.Repair(ctx, n.control, adam)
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
		if ok, err := n.opts.confirmUninstall(n.ui, n.loc, n.out, n.loc.T("卸载 Nowhere? [y/N] ")); err != nil || !ok {
			return err
		}
		return nowhere.Uninstall(ctx, n.control, *purge)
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
	if *resume || interactive && action == "install" {
		draft, err := portal.ReadDraft()
		switch {
		case err == nil:
			if *resume {
				maps.Copy(options.Values, draft)
			} else if ok, err := n.confirm("继续安装草稿? [y/N] "); err != nil {
				return err
			} else if ok {
				maps.Copy(options.Values, draft)
			}
		case *resume || !os.IsNotExist(err):
			return err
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
		if nowhere.Role() != "portal" {
			return fmt.Errorf("TLS migration requires an installed Portal")
		}
		options.Values["TLS_MODE_VALUE"] = "2"
	}
	if interactive {
		if err := n.portalWizard(options.Values, action); err != nil {
			return err
		}
	}
	old, _ := nowhere.Settings("portal")
	method := options.Values["CERT_METHOD_VALUE"]
	if method == "" {
		method = old["CERT_METHOD_VALUE"]
	}
	plugin := options.Values["DNS_API_VALUE"]
	if plugin == "" {
		plugin = old["DNS_API_VALUE"]
	}
	var err error
	options.DNS, err = dns.options(plugin)
	if err != nil {
		return err
	}
	if interactive {
		if err := promptDNS(n.ui, n.loc, method, &options.DNS); err != nil {
			return err
		}
		if ok, err := n.confirm("应用 Nowhere Portal 配置? [y/N] "); err != nil || !ok {
			return err
		}
	}

	if options.Values["CERT_METHOD_VALUE"] != "" && options.Values["CERT_METHOD_VALUE"] != "manual" && options.Values["CERT_METHOD_VALUE"] != "self-signed" && options.Values["CRT_VALUE"] == "" {
		options.Values["CRT_VALUE"], options.Values["KEY_PEM_VALUE"] = "", ""
	}
	version, err := nowhere.Install(ctx, n.control, options)
	if err != nil {
		if interactive && action == "install" {
			return errors.Join(err, portal.SaveDraft(options.Values))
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
	fmt.Fprintf(n.out, "Nowhere %s (portal)\n", version)
	return nil
}

func (n nowhereCLI) portalWizard(values map[string]string, action string) error {
	old, _ := nowhere.Settings("portal")
	current := func(key string) string {
		if values[key] != "" {
			return values[key]
		}
		return old[key]
	}
	for _, field := range portalFields {
		tls := current("TLS_MODE_VALUE") == "2"
		if action == "migrate-tls2" && field.flag != "domain" && field.flag != "host" && field.flag != "cert-method" &&
			field.flag != "email" && field.flag != "dns-plugin" && field.flag != "cert" && field.flag != "cert-key" {
			continue
		}
		switch field.flag {
		case "domain", "cert-method", "email", "cert", "cert-key", "dns-plugin":
			if !tls {
				continue
			}
			method := current("CERT_METHOD_VALUE")
			if (field.flag == "cert" || field.flag == "cert-key") && method != "" && method != "manual" ||
				field.flag == "email" && (method == "" || method == "manual") ||
				field.flag == "dns-plugin" && method != "letsencrypt-dns" {
				continue
			}
		case "tcp-port", "udp-port":
			if current("PORT_MODE_VALUE") != "split" {
				continue
			}
		case "grade", "cipher", "tcp-prelude", "udp-prelude":
			if current("MORPH_VALUE") == "0" {
				continue
			}
		case "dial-mode", "dial", "dial4", "dial6":
			if current("OUT_TYPE_VALUE") == "egress" || !wizardDial(field.flag, current("DIAL_MODE_VALUE")) {
				continue
			}
		case "vector-carrier":
			if current("GENERATE_VECTOR_VALUE") == "0" {
				continue
			}
		case "egress", "egress-carrier", "egress-dial-mode", "egress-dial", "egress-dial4", "egress-dial6":
			if current("OUT_TYPE_VALUE") != "egress" || field.flag != "egress" && current("GENERATE_EGRESS_VALUE") == "0" ||
				!wizardDial(strings.TrimPrefix(field.flag, "egress-"), current("EGRESS_DIAL_MODE_VALUE")) {
				continue
			}
		}
		answer, err := n.line(field.label)
		if err != nil {
			return err
		}
		if answer == "auto" && (field.flag == "tcp-family" || field.flag == "udp-family") {
			values[field.key] = ""
		} else if answer != "" {
			values[field.key] = answer
		}
	}
	if action == "migrate-tls2" {
		return nil
	}
	secrets := []portalField{{key: "SHARED_KEY_VALUE", label: "共享密钥 [留空保留或生成]: "}}
	if current("OUT_TYPE_VALUE") == "socks" {
		secrets = append(secrets, portalField{key: "SOCKS_VALUE", label: "SOCKS5 上游地址: "})
	}
	if current("GENERATE_VECTOR_VALUE") != "0" {
		secrets = append(secrets, portalField{key: "VECTOR_SOCKS_VALUE", label: "Vector SOCKS5 地址 [127.0.0.1:1080]: "})
	}
	for _, field := range secrets {
		value, err := n.ui.Secret(n.loc.T(field.label))
		if err != nil {
			return err
		}
		if value != "" {
			values[field.key] = value
		}
	}
	return nil
}

func wizardDial(field, mode string) bool {
	switch field {
	case "dial":
		return mode != "dual"
	case "dial4", "dial6":
		return mode == "dual"
	default:
		return true
	}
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
	if *file != "" {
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
	if len(args) == 0 && !n.opts.NonInteractive {
		*prelude, err = n.line("Morph prelude [fade/full8/low7]: ")
		if err != nil {
			return err
		}
		*timeout, err = n.line("握手超时 [auto]: ")
		if err != nil {
			return err
		}
		if ok, err := n.confirm("应用 Nowhere Egress 配置? [y/N] "); err != nil || !ok {
			return err
		}
	}
	options.Values["NOWHERE_EGRESS"] = uri
	if *prelude != "" {
		options.Values["EGRESS_PRELUDE"] = *prelude
	}
	if *timeout != "" {
		options.Values["EGRESS_HANDSHAKE_TIMEOUT"] = *timeout
	}
	version, err := nowhere.Install(ctx, n.control, options)
	if err == nil {
		ensureMaintenanceSchedule(adam, n.control)
		fmt.Fprintf(n.out, "Nowhere %s (egress)\n", version)
	}
	return err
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
	if action == "select-version" && options.Tag == "" {
		if n.opts.NonInteractive {
			return fmt.Errorf("--tag is required")
		}
		tags, err := nowhere.ReleaseTags(ctx)
		if err != nil {
			return err
		}
		for i, tag := range tags {
			fmt.Fprintf(n.out, "%d) %s\n", i+1, tag)
		}
		answer, err := n.line("选择版本 [0 返回]: ")
		if err != nil || answer == "0" || answer == "" {
			return err
		}
		i, err := strconv.Atoi(answer)
		if err != nil || i < 1 || i > len(tags) {
			return fmt.Errorf("invalid version selection")
		}
		options.Tag = tags[i-1]
	}
	previous, version, err := nowhere.Update(ctx, n.control, options)
	if err == nil {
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
	if target == "" && !n.opts.NonInteractive && n.ui.IsTerminal() {
		var err error
		target, err = n.line("目标地址 [example.com:443]: ")
		if err != nil {
			return err
		}
	}
	if target == "" {
		target = "example.com:443"
	}
	values, err := nowhere.Settings("portal")
	if err != nil {
		return err
	}
	host := ""
	if !local {
		host = nowhere.PublicHost(ctx, values)
	}
	return probe.Run(ctx, n.out, n.control.Init, values, host, target, local)
}

func (n nowhereCLI) menu() error {
	actions := []struct{ command, label string }{
		{"install", "安装 Portal"}, {"install-egress", "安装 Egress"},
		{"reconfig", "重新配置"}, {"config", "查看配置与分享链接"},
		{"status", "服务状态"}, {"restart", "重启服务"},
		{"update", "检查更新"}, {"select-version", "选择指定版本"},
		{"rollback", "回滚版本"}, {"fingerprint", "查看证书指纹"},
		{"cert-status", "证书状态"}, {"migrate-tls2", "迁移至 TLS 2"},
		{"probe", "连接探测"}, {"repair", "修复服务"},
		{"auto", "自动更新"}, {"uninstall", "卸载"},
	}
	if n.opts.NonInteractive {
		return n.run("help", nil)
	}
	for {
		for i, action := range actions {
			fmt.Fprintf(n.out, "%2d) %s\n", i+1, n.loc.T(action.label))
		}
		answer, err := n.line("Nowhere [0 返回]: ")
		if err == io.EOF || answer == "0" {
			return nil
		}
		if err != nil {
			return err
		}
		i, err := strconv.Atoi(answer)
		if err != nil || i < 1 || i > len(actions) {
			continue
		}
		action := actions[i-1].command
		if action == "cert-status" {
			handleCerts(action, nil, n.out, n.control.Runner.Err, n.loc)
		} else if err := n.run(action, nil); err != nil {
			fmt.Fprintln(n.control.Runner.Err, err)
		}
	}
}
