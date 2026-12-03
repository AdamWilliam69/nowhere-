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
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/prompt"
	"github.com/siyep/nowhere-/core/internal/service"
	"github.com/siyep/nowhere-/core/internal/snell"
)

type snellCLI struct {
	control service.Controller
	ui      *prompt.Prompter
	opts    cliOpts
	loc     i18n.Localizer
	out     io.Writer
}

func handleSnell(args []string, stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
	screen := snellCLI{
		control: service.Controller{Init: service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE")),
			Runner: execx.Runner{Out: stdout, Err: stderr}},
		ui: opts.prompter(stderr), opts: opts, loc: loc, out: stdout,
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

func (s snellCLI) run(action string, args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	switch action {
	case "ports":
		return s.showPorts()
	case "config", "info":
		lines, err := snell.ClientLines(ctx)
		for _, line := range lines {
			fmt.Fprintln(s.out, line)
		}
		return err
	case "status":
		return snell.Status(ctx, s.control)
	case "logs":
		return snell.Logs(context.Background(), s.control, s.interactive())
	case "health":
		return snell.Healthy(ctx, s.control)
	}
	if os.Geteuid() != 0 || os.Getenv("ADAM_ROOT_PREFIX") != "" {
		return fmt.Errorf("Snell configuration changes require root on the live host")
	}
	switch action {
	case "install", "reconfig", "add-port":
		return s.configure(ctx, action, args)
	case "update", "check":
		version, err := snell.Update(ctx, s.control, s.updateUI())
		if err == nil && version != "" {
			fmt.Fprintln(s.out, "Snell "+version)
		}
		return err
	case "del-port":
		return s.deletePort(ctx, args)
	case "auto":
		return s.auto(ctx, args)
	case "repair":
		if handleMaintenanceJob("snell-repair", s.out, s.control.Runner.Err) != 0 {
			return fmt.Errorf("Snell repair failed")
		}
		return nil
	case "restart":
		return snell.Repair(ctx, s.control)
	case "uninstall":
		return s.uninstall(ctx)
	default:
		return fmt.Errorf("unknown Snell command %q", action)
	}
}

func (s snellCLI) newMajor(tag string) {
	fmt.Fprintf(s.out, "%s %s%s\n", s.loc.T("官方已发布更高大版本"), tag,
		s.loc.T("：跨大版本需要客户端同步升级、配置格式也可能变化，本脚本不自动处理"))
}

func (s snellCLI) updateUI() snell.UpdateUI {
	if !s.interactive() {
		return snell.UpdateUI{}
	}
	g := guide{s.out, s.ui, s.loc}
	return snell.UpdateUI{
		Current: func(tag, channel string) {
			g.heading("检查 Snell 更新")
			fmt.Fprintln(s.out, s.loc.T("当前版本:"), tag, "("+channel+")")
			g.print("正在查询 Surge 官方发布页 ...")
		},
		Review: func(tag, preview, major string, newer bool) (bool, error) {
			if major != "" {
				s.newMajor(major)
			}
			if tag == "" {
				if preview != "" {
					fmt.Fprintf(s.out, "%s %s%s\n", s.loc.T("正式版通道暂无 v6，测试版最新为"), preview, s.loc.T("（可在「自动更新」里切到 beta 通道）"))
				}
				return false, nil
			}
			fmt.Fprintln(s.out, s.loc.T("官方最新:"), tag)
			if !newer {
				g.print("已经是最新版本")
				return false, nil
			}
			if s.opts.AssumeYes {
				return true, nil
			}
			ok, err := g.confirm(s.loc.T("升级到")+" "+tag+s.loc.T("？（服务会重启，约 2 秒中断；启动失败自动回滚）"), true)
			if err == nil && !ok {
				g.print("已取消")
			}
			return ok, err
		},
	}
}

func (s snellCLI) configure(ctx context.Context, action string, args []string) error {
	fs := flag.NewFlagSet("snell "+action, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	port := fs.Int("port", 0, "listen port")
	mode := fs.String("mode", "", "Snell traffic mode")
	dns := fs.String("dns", "", "DNS address preference")
	fs.String("public-host", "", "client-facing host")
	fs.String("name", "", "client node name")
	fs.String("channel", "", "release channel")
	tag := fs.String("tag", "", "official release tag")
	auto := fs.Bool("auto", false, "enable scheduled updates")
	pskFile := fs.String("psk-file", "", "file containing the PSK")
	rotate := fs.Bool("generate-psk", false, "generate a new PSK")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *port < 0 || *port > 65535 {
		return fmt.Errorf("invalid Snell configuration arguments")
	}
	changes := snell.Config{Port: *port, Mode: *mode, DNS: *dns, GeneratePSK: *rotate}
	values := make(map[string]string)
	fs.Visit(func(f *flag.Flag) {
		if key := map[string]string{"public-host": "SNELL_PUBLIC_HOST", "name": "SNELL_NODE_NAME", "channel": "SNELL_CHANNEL"}[f.Name]; key != "" {
			values[key] = f.Value.String()
		}
	})
	if *pskFile != "" {
		psk, err := prompt.SecretFile(*pskFile, 256)
		if err != nil {
			return err
		}
		changes.PSK = psk
	}
	guided := action == "install" && len(args) == 0 && s.interactive()
	if guided {
		if err := s.guidedSnell(ctx, &changes, values); err != nil {
			if err == errWizardCanceled {
				return nil
			}
			return err
		}
	} else if len(args) == 0 && s.interactive() {
		if err := s.readConfiguration(action, &changes, values); err != nil {
			return err
		}
	}
	if changes.Mode == "unsafe-raw" && s.interactive() {
		ok, err := s.ask("unsafe-raw 为明文传输，确认？")
		if err != nil || !ok {
			return err
		}
	}
	if action == "install" {
		var installUI snell.InstallUI
		g := guide{s.out, s.ui, s.loc}
		if guided {
			g.print("正在查询官方最新版本（发布页 + 下载站探测，约几秒）...")
			installUI.ConfirmPreview = func(tag string) (bool, error) {
				fmt.Fprintf(s.out, s.loc.T("当前没有正式版，官方测试版为 %s。")+"\n", tag)
				return g.confirm("安装测试版并跟随测试通道？", true)
			}
			installUI.ManualTag = func() (string, error) {
				g.print("未能从官方发布页取得版本信息")
				return g.field("可手动输入版本号继续（如 v6.0.0，回车取消）", "", func(tag string) bool {
					if tag == "" {
						return true
					}
					v, err := netdl.ParseVersion(tag)
					return err == nil && v.Major() == 6
				}, "版本号格式不合法")
			}
			installUI.NewMajor = s.newMajor
			installUI.Resolved = func(tag string) {
				fmt.Fprintf(s.out, "%s %s\n", s.loc.T("将安装:"), tag)
			}
		}
		install := func() (string, error) {
			return snell.Install(ctx, s.control, *tag, changes, values, installUI)
		}
		var version string
		var installErr error
		if guided {
			version, installErr = g.retryDownloads(ctx, install)
		} else {
			version, installErr = install()
		}
		if installErr != nil {
			return installErr
		}
		if version != "" {
			fmt.Fprintln(s.out, "Snell "+version)
		}
		if guided && version != "" {
			settings, err := snell.Settings()
			if err != nil {
				return err
			}
			if settings["SNELL_AUTO_UPDATE"] != "1" {
				*auto, err = g.confirm("开启自动更新？（每日检查本通道的 Snell v6 发布，启动失败自动回滚）", true)
				if err != nil {
					return err
				}
			}
		}
		if *auto {
			if err := s.auto(ctx, []string{"on"}); err != nil {
				return err
			}
		}
		if guided && version != "" {
			maybeEnableScriptUpdates(ctx, g, s.control.Runner.Err, s.opts.AssumeYes)
			return s.printInstall(ctx, version)
		}
		return nil
	}
	if *tag != "" || *auto {
		return fmt.Errorf("release settings require snell install or snell auto")
	}
	switch action {
	case "reconfig":
		return snell.Configure(ctx, s.control, "edit", changes, values)
	case "add-port":
		if len(values) != 0 {
			return fmt.Errorf("client settings belong to snell reconfig")
		}
		return snell.Configure(ctx, s.control, "add", changes, nil)
	}
	return nil
}

func (s snellCLI) readConfiguration(action string, cfg *snell.Config, state map[string]string) error {
	get := func(label string) (string, error) { return s.ui.Line(s.loc.T(label) + " ") }
	port, err := get("本机监听端口 (1-65535): ")
	if err != nil {
		return err
	}
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("invalid Snell port")
		}
		cfg.Port = p
	}
	psk, err := s.ui.Secret(s.loc.T("PSK（回车自动生成 32-48 位随机串；自定义需 12-255 位，仅限字母、数字、- 和 _）:") + " ")
	if err != nil {
		return err
	}
	if action == "reconfig" && psk == "generate" {
		cfg.GeneratePSK = true
	} else {
		cfg.PSK = psk
	}
	cfg.Mode, err = get("传输模式 [default/unshaped/unsafe-raw]")
	if err != nil {
		return err
	}
	cfg.DNS, err = get("DNS 偏好 [default/prefer-ipv4/prefer-ipv6/ipv4-only/ipv6-only]")
	if err != nil {
		return err
	}
	if action == "add-port" {
		return nil
	}
	for _, field := range []struct{ key, label string }{
		{"SNELL_PUBLIC_HOST", "公网地址"},
		{"SNELL_NODE_NAME", "节点名称"},
		{"SNELL_CHANNEL", "通道 [beta/stable]"},
	} {
		value, err := get(field.label)
		if err != nil {
			return err
		}
		if field.key == "SNELL_NODE_NAME" && !snell.ValidNodeName(value) {
			fmt.Fprintln(s.control.Runner.Err, s.loc.T("名称只能包含字母、数字和 . _ -，已使用默认值"))
			continue
		}
		if value != "" {
			state[field.key] = value
		}
	}
	return nil
}

func (s snellCLI) auto(ctx context.Context, args []string) error {
	if len(args) > 1 {
		return fmt.Errorf("usage: adam snell auto [on|off|stable|beta]")
	}
	action := "toggle"
	if len(args) == 1 {
		action = args[0]
	} else if s.interactive() {
		ans, err := s.ui.Line("Snell auto [on/off/beta/stable]: ")
		if err != nil {
			return err
		}
		if ans != "" {
			action = ans
		}
	}
	switch action {
	case "stable", "beta":
		return snell.ChangeSettings(ctx, map[string]string{"SNELL_CHANNEL": action})
	case "on", "off", "toggle":
		if handleMaintenanceSettings([]string{"setting", "snell", action}, s.out, s.control.Runner.Err, s.opts, s.loc) != 0 {
			return fmt.Errorf("could not change scheduled Snell updates")
		}
		return nil
	default:
		return fmt.Errorf("usage: adam snell auto [on|off|stable|beta]")
	}
}

func (s snellCLI) showPorts() error {
	rows, err := snell.Listeners()
	if err != nil {
		return err
	}
	for i, row := range rows {
		label := s.loc.T("附加端口")
		if row.Primary {
			label = s.loc.T("主端口")
		}
		fmt.Fprintf(s.out, "%d) %s %d  mode %s  dns %s\n", i+1, label, row.Port, row.Mode, row.DNS)
	}
	return nil
}

func (s snellCLI) deletePort(ctx context.Context, args []string) error {
	rows, err := snell.Listeners()
	if err != nil {
		return err
	}
	if len(args) > 1 {
		return fmt.Errorf("usage: adam snell del-port [port]")
	}
	var target int
	if len(args) == 1 {
		target, err = strconv.Atoi(args[0])
		if err != nil {
			return err
		}
	} else {
		if !s.interactive() {
			return fmt.Errorf("snell del-port requires a port")
		}
		if err := s.showPorts(); err != nil {
			return err
		}
		ans, err := s.ui.Line(s.loc.T("输入要删除的序号（回车取消）:") + " ")
		if err != nil || ans == "" {
			return err
		}
		index, err := strconv.Atoi(ans)
		if err != nil || index < 1 || index > len(rows) {
			return fmt.Errorf("invalid Snell listener number")
		}
		target = rows[index-1].Port
	}
	if !s.opts.AssumeYes {
		if !s.interactive() {
			return fmt.Errorf("snell del-port requires confirmation")
		}
		ok, err := s.ask(fmt.Sprintf("Remove Snell port %d?", target))
		if err != nil || !ok {
			return err
		}
	}
	if len(rows) == 1 && rows[0].Port == target {
		return s.uninstall(ctx)
	}
	return snell.Configure(ctx, s.control, "delete", snell.Config{Port: target}, nil)
}

func (s snellCLI) uninstall(ctx context.Context) error {
	g := guide{s.out, s.ui, s.loc}
	if !componentPresent(s.control.Init, "snell", snell.Binary, "/etc/systemd/system/snell.service") {
		g.print("未检测到 Snell 安装")
		return nil
	}
	before := ports.Collect(ports.Discover(ctx, ""))
	var specs []string
	for _, item := range before.Entries {
		if item.Service == "snell" {
			specs = append(specs, strconv.Itoa(item.Port))
		}
	}
	label := s.loc.T("确认卸载 Snell（全部端口配置:") + " " + firstValue(strings.Join(specs, " "), s.loc.T("无")) + s.loc.T("）？")
	ok, err := s.opts.confirmUninstall(s.ui, s.loc, s.out, label+" [y/N]: ")
	if err != nil || !ok {
		return err
	}
	if err := snell.Uninstall(ctx, s.control, false); err != nil {
		return err
	}
	if err := g.removeFirewall(ctx, s.control, before, "snell", "同时删除防火墙里 Snell 端口的放行规则（"); err != nil {
		return err
	}
	purge, err := g.confirmRemoval(s.loc.T("同时删除配置目录")+" /etc/snell"+s.loc.T("（含 PSK）？"), false)
	if err != nil {
		return err
	}
	if purge {
		if err := snell.Uninstall(ctx, s.control, true); err != nil {
			return err
		}
	} else {
		fmt.Fprintln(s.out, s.loc.T("已保留"), "/etc/snell"+s.loc.T("，重装时可直接沿用端口和 PSK（附加端口也会一并恢复）"))
	}
	g.print("Snell 已卸载")
	return nil
}

func (s snellCLI) ask(label string) (bool, error) {
	response, err := s.ui.Line(s.loc.T(label) + " [y/N]: ")
	return yes(response), err
}

func (s snellCLI) interactive() bool {
	return s.ui.IsTerminal() && !s.opts.NonInteractive
}

func (s snellCLI) menu() error {
	if !s.interactive() {
		return fmt.Errorf("usage: adam snell [install|update|config|reconfig|ports|add-port|del-port|status|health|repair|logs|restart|auto|uninstall]")
	}
	items := []struct{ command, label string }{
		{"install", "安装 Snell"},
		{"update", "检查并更新到官方最新版"},
		{"config", "查看配置 / Surge 节点配置行（全部端口）"},
		{"reconfig", "修改主端口配置（端口 / PSK / mode / DNS 偏好 / 节点名）"},
		{"add-port", "新增 Snell 端口配置"},
		{"del-port", "删除 Snell 端口配置"},
		{"auto", "自动更新"},
		{"health", "健康检查（只检测）"},
		{"repair", "一键修复（单元 / 保留端口 / 防火墙 / 保活定时器）"},
		{"status", "服务状态"},
		{"logs", "实时日志"},
		{"restart", "重启服务"},
		{"uninstall", "卸载"},
	}
	for {
		g := guide{s.out, s.ui, s.loc}
		g.menuHeading("Snell v6 管理")
		rows, _ := snell.Listeners()
		status := "not-installed"
		if exists(snell.Binary) {
			status = "inactive"
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			if s.control.Control(ctx, "is-active", "snell") == nil {
				status = "active"
			}
			cancel()
		}
		fmt.Fprintf(s.out, "  %s %s · %s · %d %s\n", s.loc.T("当前状态:"), menuState(s.loc, status),
			firstValue(menuVersion("/etc/snell/version.txt"), s.loc.T("版本未知")), len(rows), s.loc.T("个端口"))
		g.print(menuDivider)
		for i, item := range items {
			label := s.loc.T(item.label)
			if item.command == "auto" {
				label += preferenceStatus(s.loc, "snell")
			}
			fmt.Fprintf(s.out, "  %2d) %s\n", i+1, label)
		}
		fmt.Fprintln(s.out, "  0) "+s.loc.T("返回主菜单"))
		ans, err := s.ui.Line(s.loc.T("请选择") + " [0-13]: ")
		if err == io.EOF || ans == "0" {
			return nil
		}
		if err != nil {
			return err
		}
		i, err := strconv.Atoi(ans)
		if err == nil && i >= 1 && i <= len(items) {
			if err := s.run(items[i-1].command, nil); err != nil {
				fmt.Fprintln(s.control.Runner.Err, err)
			}
			if err := g.pause(); err != nil {
				return nil
			}
		} else {
			g.print("无效选择")
		}
	}
}
