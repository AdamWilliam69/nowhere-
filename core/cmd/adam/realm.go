package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/prompt"
	"github.com/siyep/nowhere-/core/internal/realm"
	"github.com/siyep/nowhere-/core/internal/service"
)

type realmCLI struct {
	control service.Controller
	ui      *prompt.Prompter
	opts    cliOpts
	loc     i18n.Localizer
	output  io.Writer
}

func handleRealm(args []string, stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
	screen := realmCLI{
		control: service.Controller{
			Init:   service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE")),
			Runner: execx.Runner{Out: stdout, Err: stderr},
		},
		ui: opts.prompter(stderr), opts: opts, loc: loc, output: stdout,
	}
	if screen.ui.IsTerminal() && !opts.NonInteractive {
		screen.control.Progress = (guide{stdout, screen.ui, loc}).serviceProgress
	}
	if len(args) > 0 && args[0] == "auto" {
		return handleMaintenanceSettings([]string{"setting", "realm", "toggle"}, stdout, stderr, opts, loc)
	}
	if len(args) > 0 && args[0] == "repair" {
		return handleModuleRepair("realm-repair", "Realm 一键修复", stdout, stderr, opts, loc)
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

func (r realmCLI) run(action string, args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	g := guide{r.output, r.ui, r.loc}
	interactive := r.ui.IsTerminal() && !r.opts.NonInteractive
	switch action {
	case "list":
		return r.list(len(args) == 1 && args[0] == "--json")
	case "config":
		cfg, err := realm.Config()
		if interactive {
			g.heading("查看完整有效配置（TOML）")
			if os.IsNotExist(err) {
				cfg, err = os.ReadFile("/etc/adam-realm/conf.d/00-base.toml")
				if os.IsNotExist(err) {
					err = nil
				}
			}
		}
		if err == nil {
			_, err = r.output.Write(cfg)
		}
		if interactive && err == nil {
			rules, err := realm.Rules()
			if err != nil {
				return err
			}
			if !slices.ContainsFunc(rules, func(rule realm.SavedRule) bool { return rule.Values["RULE_ENABLED"] == "1" }) {
				g.print("暂无转发规则")
			}
		}
		return err
	case "status":
		return realm.ServiceStatus(ctx, r.control)
	case "logs":
		g := guide{r.output, r.ui, r.loc}
		return g.serviceLogs(r.ui.IsTerminal() && !r.opts.NonInteractive, "实时日志（Ctrl+C 返回）", realm.ServiceLogs, r.control)
	case "test":
		if interactive {
			rules, err := realm.Rules()
			if err != nil {
				return err
			}
			var targets []forwardTarget
			for _, rule := range rules {
				v := rule.Values
				target := forwardTarget{rule.ID, v["RULE_REMARK"], v["RULE_PROTO"],
					net.JoinHostPort(strings.Trim(v["RULE_RHOST"], "[]"), v["RULE_RPORT"]), nil}
				for extra := range strings.SplitSeq(v["RULE_EXTRA_REMOTES"], ",") {
					extra = strings.TrimSpace(extra)
					if host, port, err := net.SplitHostPort(extra); err == nil && config.IsSafeHost(host) && validPort(port) {
						target.extra = append(target.extra, extra)
					}
				}
				targets = append(targets, target)
			}
			g.forwardTargets(ctx, targets)
			return ctx.Err()
		}
		return realm.TestConnections(ctx, r.output)
	}
	if os.Geteuid() != 0 || os.Getenv("ADAM_ROOT_PREFIX") != "" {
		return fmt.Errorf("Realm configuration changes require root on the live host")
	}
	switch action {
	case "install", "update":
		fs := flag.NewFlagSet("realm "+action, flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		tag := fs.String("tag", "", "official release tag")
		reinstall := fs.Bool("reinstall", false, "reinstall the selected version")
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return fmt.Errorf("usage: adam realm %s [--tag VERSION] [--reinstall]", action)
		}
		g := guide{r.output, r.ui, r.loc}
		var confirm func(string, string, bool) (bool, error)
		if action == "install" && len(args) == 0 && !r.opts.NonInteractive && r.ui.IsTerminal() {
			g.heading("安装 / 更新 Realm")
			if err := g.preflight("Realm", "/usr/local/bin/realm", "/etc/adam-realm", r.opts.AssumeYes); err != nil {
				if err == errWizardCanceled {
					g.print("已取消")
					return nil
				}
				return err
			}
			g.print("正在查询 Realm 官方最新版本...")
			confirm = func(current, latest string, same bool) (bool, error) {
				fmt.Fprintf(r.output, "%s %s\n", r.loc.T("最新版本:"), latest)
				if current != "" {
					fmt.Fprintf(r.output, "%s %s\n", r.loc.T("当前版本:"), current)
				}
				if !same {
					fmt.Fprintln(r.output, r.loc.T("下载 Realm"), latest)
				}
				if same && !r.opts.AssumeYes {
					return g.confirm("已是最新版本，仍要重新安装？", false)
				}
				return same && r.opts.AssumeYes, nil
			}
		}
		install := func() (string, error) {
			return realm.Install(ctx, r.control, *tag, *reinstall, confirm)
		}
		var version string
		var installErr error
		if confirm != nil {
			version, installErr = g.retryDownloads(ctx, install)
		} else {
			version, installErr = install()
		}
		if installErr != nil {
			if confirm != nil {
				if errors.Is(installErr, service.ErrRolledBack) {
					g.print("新版本失败，已回滚到旧二进制")
				}
				if errors.Is(installErr, service.ErrRemovedFailedInstall) {
					g.print("首次安装失败，已删除新二进制")
				}
				return g.serviceFailure(installErr, r.control, "adam-realm", "Realm 安装或更新失败")
			}
			return installErr
		}
		if version != "" {
			fmt.Fprintln(r.output, "Realm "+version)
			if confirm != nil {
				g.print("安装完成")
			}
		}
		return nil
	case "add", "batch", "edit":
		return r.changeRules(ctx, action, args)
	case "toggle", "delete":
		return r.toggleOrDelete(ctx, action, args)
	case "restart", "repair":
		if interactive && action == "repair" {
			g.heading("Realm 一键修复")
		}
		err := realm.Repair(ctx, r.control)
		if interactive {
			if err == nil {
				if action == "restart" {
					g.print("Realm 已重启")
				} else {
					g.print("已修复")
				}
			}
			return g.serviceFailure(err, r.control, "adam-realm", "Realm 服务操作失败")
		}
		return err
	case "auto":
		if handleMaintenanceSettings([]string{"setting", "realm", "toggle"}, r.output, r.control.Runner.Err, r.opts, r.loc) != 0 {
			return fmt.Errorf("could not change scheduled Realm updates")
		}
		return nil
	case "export", "import":
		if len(args) > 1 {
			return fmt.Errorf("usage: adam realm %s [archive.tgz]", action)
		}
		var file string
		if len(args) == 1 {
			file = args[0]
		} else if action == "import" {
			var err error
			file, err = r.line("输入导出的 .tgz 备份文件路径: ")
			if err != nil {
				return err
			}
		}
		if action == "import" {
			var confirm func() (bool, error)
			if interactive {
				if file == "" {
					g.print("已取消")
					return nil
				}
				confirm = func() (bool, error) {
					// Replacing a live forwarding table always needs an explicit answer.
					ok, err := g.confirm("导入将覆盖 /etc/adam-realm 现有规则并重启服务，确认？", false)
					if err == nil && !ok {
						g.print("已取消")
					}
					return ok, err
				}
			}
			imported, err := realm.Import(ctx, r.control, file, confirm)
			if interactive && err != nil {
				return r.ruleChangeError(err, "规则已导入，但服务重载失败，请检查日志")
			}
			if interactive && imported {
				g.print("规则导入完成")
			}
			return err
		}
		out, err := realm.Export(ctx, file)
		if err == nil && interactive {
			fmt.Fprint(r.output, r.loc.T("规则已导出至: "), out, "\n")
		} else if err == nil {
			fmt.Fprintln(r.output, out)
		}
		return err
	case "tune":
		return r.tune(ctx, args)
	case "uninstall":
		g := guide{r.output, r.ui, r.loc}
		g.heading("卸载 Realm")
		ok, err := r.opts.confirmUninstall(r.ui, r.loc, r.output, r.loc.T("确认卸载 Realm（含服务与二进制）？")+" [y/N]: ")
		if err != nil || !ok {
			return err
		}
		return r.uninstall(ctx)
	default:
		return fmt.Errorf("unknown Realm command %q", action)
	}
}

func yes(answer string) bool {
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
		return true
	default:
		return false
	}
}

func (r realmCLI) line(label string) (string, error) {
	if !r.ui.IsTerminal() || r.opts.NonInteractive {
		return "", fmt.Errorf("missing required arguments for non-interactive Realm operation")
	}
	return r.ui.Line(r.loc.T(label) + " ")
}

func (r realmCLI) list(asJSON bool) error {
	rules, err := realm.Rules()
	if err != nil {
		return err
	}
	if asJSON {
		if rules == nil {
			rules = []realm.SavedRule{}
		}
		return json.NewEncoder(r.output).Encode(rules)
	}
	if r.ui.IsTerminal() && !r.opts.NonInteractive {
		r.printRules(rules)
		return nil
	}
	fmt.Fprintln(r.output, "ID     LISTEN                     REMOTE                     PROTO  STATE")
	for _, rule := range rules {
		v := rule.Values
		listen := net.JoinHostPort(strings.Trim(v["RULE_LIP"], "[]"), v["RULE_LPORT"])
		remote := net.JoinHostPort(strings.Trim(v["RULE_RHOST"], "[]"), v["RULE_RPORT"])
		fmt.Fprintf(r.output, "%-6s %-26s %-26s %-6s %s %s\n", rule.ID, listen, remote,
			v["RULE_PROTO"], onOff(v["RULE_ENABLED"] == "1"), v["RULE_REMARK"])
	}
	return nil
}

func (r realmCLI) printRules(rules []realm.SavedRule) {
	g := guide{r.output, r.ui, r.loc}
	g.heading("Realm 转发规则列表")
	for i, rule := range rules {
		v := rule.Values
		state := "停用"
		if v["RULE_ENABLED"] == "1" {
			state = "启用"
		}
		fmt.Fprintf(r.output, "  %d) [%s] %s %s -> %s", i+1, rule.ID, r.loc.T(state),
			net.JoinHostPort(strings.Trim(v["RULE_LIP"], "[]"), v["RULE_LPORT"]),
			net.JoinHostPort(strings.Trim(v["RULE_RHOST"], "[]"), v["RULE_RPORT"]))
		switch v["RULE_PROTO"] {
		case "tcp":
			fmt.Fprint(r.output, " [", r.loc.T("纯TCP"), "]")
		case "udp":
			fmt.Fprint(r.output, " [", r.loc.T("纯UDP"), "]")
		}
		if v["RULE_EXTRA_REMOTES"] != "" {
			fmt.Fprint(r.output, " [LB]")
		}
		for _, part := range []struct{ key, label string }{
			{"RULE_LTRANS", "入站:"}, {"RULE_RTRANS", "出站:"}, {"RULE_THROUGH", "源IP:"}, {"RULE_OUT_IF", "出网卡:"},
		} {
			if value := v[part.key]; value != "" {
				fmt.Fprint(r.output, " [", r.loc.T(part.label), value, "]")
			}
		}
		if remark := v["RULE_REMARK"]; remark != "" {
			fmt.Fprint(r.output, " # ", remark)
		}
		fmt.Fprintln(r.output)
	}
	if len(rules) == 0 {
		g.print("暂无转发规则")
	}
}

func (r realmCLI) ruleID(args []string) (string, error) {
	switch len(args) {
	case 0:
		rules, err := realm.Rules()
		if err != nil {
			return "", err
		}
		if !r.ui.IsTerminal() || r.opts.NonInteractive {
			if err := r.list(false); err != nil {
				return "", err
			}
			return r.line("请选择")
		}
		g := guide{r.output, r.ui, r.loc}
		if len(rules) == 0 {
			g.print("暂无规则")
			return "", nil
		}
		r.printRules(rules)
		answer, err := g.line("输入规则序号（回车取消）:")
		if err != nil || answer == "" {
			return "", err
		}
		for _, rule := range rules {
			if answer == rule.ID {
				return answer, nil
			}
		}
		n, err := strconv.Atoi(answer)
		if err != nil || n < 1 || n > len(rules) {
			g.print("序号无效")
			return "", nil
		}
		return rules[n-1].ID, nil
	case 1:
		return args[0], nil
	default:
		return "", fmt.Errorf("a single Realm rule ID is required")
	}
}

func (r realmCLI) tune(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("realm tune", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dns := fs.String("dns-mode", "ipv4_and_ipv6", "DNS address selection")
	tcp := fs.Int("tcp-timeout", 5, "TCP timeout in seconds")
	udp := fs.Int("udp-timeout", 30, "UDP timeout in seconds")
	keepalive := fs.Int("tcp-keepalive", 15, "TCP keepalive in seconds")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected Realm tuning arguments")
	}
	guided := len(args) == 0 && r.ui.IsTerminal() && !r.opts.NonInteractive
	g := guide{r.output, r.ui, r.loc}
	if guided {
		g.heading("全局网络 / DNS 参数调优")
		g.print("DNS 解析策略: 1) ipv4_and_ipv6  2) ipv4_only  3) ipv6_only  4) ipv4_then_ipv6  5) ipv6_then_ipv4")
		answer, err := r.line("选择 DNS 策略 [1-5，默认 1]: ")
		if err != nil {
			return err
		}
		names := []string{"ipv4_and_ipv6", "ipv4_only", "ipv6_only", "ipv4_then_ipv6", "ipv6_then_ipv4"}
		if index, err := strconv.Atoi(answer); err == nil && index >= 1 && index <= len(names) {
			*dns = names[index-1]
		}
		for _, entry := range []struct {
			label string
			dest  *int
		}{
			{"TCP 连接超时 tcp_timeout（秒，默认 5）: ", tcp},
			{"UDP 会话超时 udp_timeout（秒，默认 30）: ", udp},
			{"TCP 保活间隔 tcp_keepalive（秒，默认 15）: ", keepalive},
		} {
			answer, err := r.line(entry.label)
			if err != nil {
				return err
			}
			if next, err := strconv.Atoi(answer); err == nil && next > 0 {
				*entry.dest = next
			}
		}
	}
	err := realm.Configure(ctx, r.control, *dns, *tcp, *udp, *keepalive)
	if guided {
		if err != nil {
			return r.ruleChangeError(err, "配置更新失败，已恢复原配置")
		}
		g.print("配置已更新并重启")
	}
	return err
}

var realmRuleFlags = []struct {
	name, key string
	boolean   bool
}{
	{"protocol", "RULE_PROTO", false},
	{"remark", "RULE_REMARK", false},
	{"remote-transport", "RULE_RTRANS", false},
	{"listen-transport", "RULE_LTRANS", false},
	{"extra-remotes", "RULE_EXTRA_REMOTES", false},
	{"balance", "RULE_BALANCE", false},
	{"through", "RULE_THROUGH", false},
	{"interface", "RULE_OUT_IF", false},
	{"listen-interface", "RULE_IN_IF", false},
	{"send-proxy", "RULE_SEND_PROXY", true},
	{"accept-proxy", "RULE_ACCEPT_PROXY", true},
	{"send-mptcp", "RULE_SEND_MPTCP", true},
	{"accept-mptcp", "RULE_ACCEPT_MPTCP", true},
}

func (r realmCLI) changeRules(ctx context.Context, action string, args []string) error {
	id := ""
	guided := len(args) == 0 && r.ui.IsTerminal() && !r.opts.NonInteractive
	if action == "edit" {
		if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
			id, args = args[0], args[1:]
		} else {
			var err error
			id, err = r.ruleID(nil)
			if err != nil || id == "" {
				return err
			}
		}
	}
	if len(args) == 0 && r.ui.IsTerminal() && !r.opts.NonInteractive {
		switch action {
		case "batch":
			return r.batchWizard(ctx)
		case "edit":
			return r.editRuleWizard(ctx, id)
		}
	}
	fs := flag.NewFlagSet("realm "+action, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	listen := fs.String("listen", "", "local host:port")
	remote := fs.String("remote", "", "remote host:port")
	localPorts := fs.String("ports", "", "local ports or ranges")
	for _, f := range realmRuleFlags {
		if f.boolean {
			fs.Bool(f.name, false, f.key)
		} else {
			fs.String(f.name, "", f.key)
		}
	}
	if len(args) == 0 {
		var err error
		if action == "add" && r.ui.IsTerminal() && !r.opts.NonInteractive {
			args, err = r.addRuleWizard()
		} else {
			args, err = r.promptRule(action)
		}
		if err != nil {
			return err
		}
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected Realm rule arguments")
	}
	fields := make(map[string]string)
	fs.Visit(func(f *flag.Flag) {
		for _, field := range realmRuleFlags {
			if f.Name == field.name {
				value := f.Value.String()
				if field.boolean {
					value = "0"
					if f.Value.String() == "true" {
						value = "1"
					}
				}
				fields[field.key] = value
				break
			}
		}
	})
	if value := fields["RULE_PROTO"]; value != "" && value != "tcp" && value != "udp" && value != "both" {
		return fmt.Errorf("Realm protocol must be tcp, udp or both")
	}
	if *remote != "" {
		host, port, err := net.SplitHostPort(*remote)
		if err != nil {
			if action != "batch" {
				return err
			}
			host, port = *remote, ""
		}
		fields["RULE_RHOST"], fields["RULE_RPORT"] = strings.Trim(host, "[]"), port
	}
	if action == "batch" {
		return r.batch(ctx, *listen, *localPorts, fields)
	}
	if *listen != "" {
		host, port, err := net.SplitHostPort(*listen)
		if err != nil {
			return err
		}
		if host == "" {
			host = defaultRealmListen()
		}
		fields["RULE_LIP"], fields["RULE_LPORT"] = host, port
	}
	var confirm ports.ConfirmOccupied
	if guided {
		confirm = guide{r.output, r.ui, r.loc}.confirmOccupied
	}
	ids, err := realm.Mutate(ctx, r.control, []realm.Change{{Action: action, ID: id, Fields: fields}}, confirm)
	if err == errWizardCanceled {
		return nil
	}
	if err == nil {
		fmt.Fprintln(r.output, strings.Join(ids, " "))
	}
	return err
}

func (r realmCLI) batch(ctx context.Context, host, selection string, fields map[string]string) error {
	ranges, err := ports.ParseFirewallPorts(selection)
	if err != nil {
		return err
	}
	if host == "" {
		host = defaultRealmListen()
	}
	seen := make(map[int]bool)
	var ops []realm.Change
	for _, span := range ranges {
		for port := span.First; port <= span.Last; port++ {
			if seen[port] {
				continue
			}
			if len(ops) == 100 {
				return fmt.Errorf("Realm batches are limited to 100 listeners")
			}
			seen[port] = true
			values := make(map[string]string, len(fields)+2)
			for k, v := range fields {
				values[k] = v
			}
			values["RULE_LIP"], values["RULE_LPORT"] = host, strconv.Itoa(port)
			if values["RULE_RPORT"] == "" {
				values["RULE_RPORT"] = strconv.Itoa(port)
			}
			ops = append(ops, realm.Change{Action: "add", Fields: values})
		}
	}
	ids, err := realm.Mutate(ctx, r.control, ops, nil)
	if err == nil {
		fmt.Fprintln(r.output, strings.Join(ids, " "))
	}
	return err
}

func defaultRealmListen() string {
	for _, file := range []string{
		"/proc/sys/net/ipv6/conf/all/disable_ipv6",
		"/proc/sys/net/ipv6/conf/default/disable_ipv6",
		"/proc/sys/net/ipv6/bindv6only",
	} {
		value, err := os.ReadFile(file)
		if err != nil || strings.TrimSpace(string(value)) != "0" {
			return "0.0.0.0"
		}
	}
	return "::"
}

func (r realmCLI) promptRule(action string) ([]string, error) {
	fields := []struct{ name, label string }{
		{"listen", "本机监听端口 (1-65535): "},
		{"remote", "目标地址和端口（例如 example.com:443 或 [2001:db8::1]:443）: "},
	}
	if action == "batch" {
		fields[0] = struct{ name, label string }{"ports", "端口段或逗号列表（如 10000-10010 或 8080,8443,9000）: "}
		fields[1].label = "目标地址（省略端口时沿用本机端口）: "
		fields = append(fields, struct{ name, label string }{"listen", "本机监听 IP"})
	}
	fields = append(fields, []struct{ name, label string }{
		{"protocol", "转发协议 [tcp/udp/both]:"},
		{"remark", "备注（可选）:"},
		{"remote-transport", "目标传输设置（可选）:"},
		{"listen-transport", "监听传输设置（可选）:"},
		{"extra-remotes", "额外目标（可选）:"},
		{"balance", "负载均衡策略（可选）:"},
		{"through", "出站源 IP（可选）:"},
		{"interface", "出站网卡（可选）:"},
	}...)
	var args []string
	for _, field := range fields {
		value, err := r.line(field.label)
		if err != nil {
			return nil, err
		}
		if value == "" {
			continue
		}
		if action != "batch" && field.name == "listen" && !strings.Contains(value, ":") {
			value = net.JoinHostPort(defaultRealmListen(), value)
		}
		args = append(args, "--"+field.name, value)
	}
	return args, nil
}

func (r realmCLI) menu() error {
	if !r.ui.IsTerminal() || r.opts.NonInteractive {
		return fmt.Errorf("usage: adam realm [install|add|batch|edit|list|toggle|delete|test|config|tune|auto|repair|restart|status|logs|export|import|uninstall]")
	}
	items := []struct{ command, label string }{
		{"install", "安装 / 更新 Realm"},
		{"add", "添加转发规则（TCP/UDP/LB/隧道/多网卡）"},
		{"batch", "批量添加转发规则（端口段 / 多端口）"},
		{"list", "查看转发规则列表"},
		{"edit", "编辑已有转发规则"},
		{"toggle", "启用 / 停用单条规则"},
		{"delete", "删除转发规则"},
		{"test", "测试目标连通性与延迟"},
		{"config", "查看完整有效配置（TOML）"},
		{"tune", "全局网络 / DNS 参数调优"},
		{"auto", "Realm 自动更新 开 / 关"},
		{"restart", "重启服务 / 查看状态与日志"},
		{"export", "导出规则（迁移备份）"},
		{"import", "导入规则（从备份恢复）"},
		{"repair", "修复 Realm（重建配置 / 权限收敛 / 同步防火墙并重启）"},
		{"uninstall", "卸载 Realm"},
	}
	for {
		g := guide{r.output, r.ui, r.loc}
		g.menuHeading("Realm 端口转发管理")
		rules, _ := realm.Rules()
		active := 0
		for _, rule := range rules {
			if rule.Values["RULE_ENABLED"] == "1" {
				active++
			}
		}
		fmt.Fprintf(r.output, "  %s %s · %d/%d %s\n", r.loc.T("当前状态:"),
			firstValue(menuVersion("/etc/adam-realm/version.txt"), r.loc.T("未安装")), active, len(rules), r.loc.T("条规则"))
		g.print(menuDivider)
		for i, item := range items {
			label := r.loc.T(item.label)
			if item.command == "auto" {
				label += preferenceStatus(r.loc, "realm")
			}
			fmt.Fprintf(r.output, "  %2d) %s\n", i+1, label)
		}
		fmt.Fprintln(r.output, "  0) "+r.loc.T("返回主菜单"))
		answer, err := r.line("请选择 [0-16]: ")
		if err == io.EOF || answer == "0" {
			return nil
		}
		if err != nil {
			return err
		}
		n, err := strconv.Atoi(answer)
		if err != nil || n < 1 || n > len(items) {
			g.print("无效选择")
			continue
		}
		action := items[n-1].command
		if err := r.run(action, nil); err != nil {
			fmt.Fprintln(r.control.Runner.Err, err)
		}
		if action == "restart" {
			_ = r.run("status", nil)
			_ = realm.ServiceLogs(context.Background(), r.control, false)
		}
		if err := g.pause(); err != nil {
			return nil
		}
	}
}
