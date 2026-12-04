package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/doctor"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/maintenance"
	"github.com/siyep/nowhere-/core/internal/nowhere"
	"github.com/siyep/nowhere-/core/internal/nowhere/probe"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
	"github.com/siyep/nowhere-/core/internal/snell"
	"github.com/siyep/nowhere-/core/internal/xray"
)

func (g guide) serviceLogs(follow bool, message string, logs func(context.Context, service.Controller, bool) error, control service.Controller) error {
	if !follow {
		return logs(context.Background(), control, false)
	}
	g.heading(message)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	err := logs(ctx, control, true)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

func (g guide) serviceFailure(err error, control service.Controller, unit, message string) error {
	if err == nil {
		return nil
	}
	switch control.Init {
	case "systemd":
		fmt.Fprintln(g.out, g.loc.T("查看服务日志："), "journalctl -u", unit, "-n 30 --no-pager")
	case "openrc":
		fmt.Fprintln(g.out, g.loc.T("查看服务状态："), "rc-service", unit, "status")
	}
	return fmt.Errorf("%s: %w", g.loc.T(message), err)
}

func (g guide) serviceProgress(message string, details ...any) {
	fmt.Fprintln(g.out, append([]any{g.loc.T(message)}, details...)...)
}

func (g guide) firewallProvisionHint(ctx context.Context, stderr io.Writer, offerEnable bool) {
	check, cancel := context.WithTimeout(ctx, 8*time.Second)
	ufw, firewalld := ports.ActiveFirewallBackends(check)
	cancel()
	if ufw || firewalld {
		g.print("如使用云安全组，请确认已根据连接信息放行服务端口。")
		return
	}
	g.print("未检测到已启用的防火墙。请检查云安全组是否放行服务端口。")
	if !ports.UFWInstalled() {
		g.print("尚未安装 ufw，请在防火墙菜单选择「1) 安装防火墙」或运行 adam fw install")
		return
	}
	if !offerEnable || !g.ui.IsTerminal() {
		return
	}
	prepare, err := g.confirm("是否运行 adam fw on，先放行 SSH 和服务端口，再确认启用 ufw？", false)
	if err != nil || !prepare {
		return
	}
	// Enter the existing enable flow only after the operator agrees to stage rules.
	f := firewallCLI{
		manager: ports.Firewall{Output: g.out, Runner: execx.Runner{Out: g.out, Err: stderr, Env: []string{"LC_ALL=C"}}},
		ui:      g.ui, loc: g.loc,
	}
	if err := f.run("on", ""); err != nil {
		fmt.Fprintln(stderr, err)
	}
}

func (n nowhereCLI) status(ctx context.Context) error {
	g := guide{n.out, n.ui, n.loc}
	g.heading("服务状态")
	// An inactive unit still has a telemetry error and recent logs to show.
	_ = nowhere.Status(ctx, n.control)
	if nowhere.Installed() {
		g.print(menuDivider, "Nowhere 本地实例快照（nowhere status，v3 内置遥测）：")
		if err := n.control.Runner.Run(ctx, "/usr/local/bin/nowhere", "status"); err != nil {
			g.print("nowhere status 未能读取到实例（服务未运行，或二进制版本低于 v2.1.2 无此命令）")
		}
	}
	if n.control.Init == "systemd" {
		g.print(menuDivider, "最近日志（20行）：")
		_ = n.control.Runner.Run(ctx, "journalctl", "-u", "nowhere", "-n", "20", "--no-pager")
	}
	return ctx.Err()
}

func (n nowhereCLI) restart(ctx context.Context) error {
	interactive := n.ui.IsTerminal() && !n.opts.NonInteractive
	var oldPin string
	if interactive {
		oldPin = probe.ReadPin()
	}
	err := nowhere.Restart(ctx, n.control)
	if !interactive {
		return err
	}
	g := guide{n.out, n.ui, n.loc}
	if err != nil {
		if n.control.Init == "systemd" {
			_ = n.control.Runner.Run(ctx, "journalctl", "-u", "nowhere", "-n", "20", "--no-pager")
		}
		return fmt.Errorf("%s: %w", n.loc.T("重启失败，请按上方日志排查"), err)
	}
	g.print("已重启")
	if nowhere.Role() != "portal" {
		return nil
	}
	values, _ := nowhere.Settings("portal")
	label := "当前 tls=2 证书 SHA-256 指纹（续期后会变化）："
	if values["TLS_MODE_VALUE"] == "1" {
		label = "自签证书 SHA-256 指纹："
	}
	if pin, err := nowhere.Fingerprint(ctx, n.control.Init); err == nil && pin != "" {
		fmt.Fprintln(n.out, n.loc.T(label), pin)
	}
	if newPin := probe.ReadPin(); oldPin != "" && newPin != "" && oldPin != newPin {
		fmt.Fprintln(n.out, n.loc.T("注意：Nowhere 重启后 tls=1 证书指纹已更新（已写入"), probe.PinPath+n.loc.T("），请同步更新客户端配置！"))
	}
	return nil
}

func (s snellCLI) status(ctx context.Context) error {
	version, err := snell.Version(ctx)
	if err != nil {
		return err
	}
	_ = snell.Status(ctx, s.control)
	g := guide{s.out, s.ui, s.loc}
	g.print(menuDivider)
	state, err := snell.Settings()
	if err != nil {
		return err
	}
	listener, _ := config.ReadINI("/etc/snell/snell-server.conf")
	auto := s.loc.T("关闭")
	if state["SNELL_AUTO_UPDATE"] == "1" {
		auto = s.loc.T("开启") + " (" + firstValue(state["SNELL_CHANNEL"], "beta") + " " + s.loc.T("通道") + ")"
	}
	fmt.Fprintln(s.out, s.loc.T("版本     :"), version)
	fmt.Fprintln(s.out, s.loc.T("监听     :"), firstValue(listener["listen"], "?"))
	fmt.Fprintln(s.out, s.loc.T("自动更新 :"), auto)
	g.print("最近的维护记录：")
	lines, err := maintenance.Tail(maintenance.LogPath, 500)
	if err != nil {
		return err
	}
	var recent []string
	for _, line := range lines {
		if strings.Contains(strings.ToLower(line), "snell") {
			recent = append(recent, line)
		}
	}
	if len(recent) == 0 {
		g.print("（暂无）")
	}
	for _, line := range recent[max(len(recent)-5, 0):] {
		fmt.Fprintln(s.out, line)
	}
	return ctx.Err()
}

func (x xrayCLI) status(ctx context.Context) error {
	version, err := xray.Version(ctx)
	if err != nil {
		return err
	}
	if x.control.Init == "systemd" {
		output, _ := x.control.Runner.Output(ctx, "systemctl", "status", "--no-pager", "--", "adam-xray")
		lines := strings.SplitN(strings.TrimSpace(string(output)), "\n", 13)
		fmt.Fprintln(x.out, strings.Join(lines[:min(len(lines), 12)], "\n"))
	} else {
		_ = xray.Status(ctx, x.control)
	}
	g := guide{x.out, x.ui, x.loc}
	g.print(menuDivider)
	state, err := xray.Settings()
	if err != nil {
		return err
	}
	nodes, err := xray.Nodes()
	if err != nil {
		return err
	}
	channel := firstValue(state["XRAY_CHANNEL"], "stable")
	if channel == "pin" && state["XRAY_PIN_VERSION"] != "" {
		channel += " (" + state["XRAY_PIN_VERSION"] + ")"
	}
	auto := x.loc.T("关")
	if state["XRAY_AUTO_UPDATE"] == "1" {
		auto = x.loc.T("开")
	}
	fmt.Fprintln(x.out, x.loc.T("内核版本 :"), version)
	fmt.Fprintln(x.out, x.loc.T("版本通道 :"), channel, x.loc.T("自动更新:"), auto)
	fmt.Fprintln(x.out, x.loc.T("节点数量 :"), len(nodes))
	return ctx.Err()
}

func (g guide) doctor(rep doctor.Report) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	g.heading("一键诊断（只读，不改任何配置）")
	fmt.Fprintln(g.out, g.loc.T("管理脚本 :"), rep.ScriptVersion, g.loc.T("（适配 Nowhere"), rep.TargetNWVersion+g.loc.T("） 语言：")+rep.Lang)
	for _, item := range []struct {
		name, state string
		version     func(context.Context) (string, error)
	}{
		{"Nowhere", rep.Services.Nowhere.State, nowhere.Version},
		{"Snell", rep.Services.Snell.State, snell.Version},
		{"Xray", rep.Services.Xray.State, xray.Version},
	} {
		version := g.loc.T("未安装")
		if item.state != "not-installed" {
			value, _ := item.version(ctx)
			version = firstValue(value, g.loc.T("未知版本"))
		}
		fmt.Fprint(g.out, "  ", item.name, " : ", version, " · ", menuState(g.loc, item.state))
		if item.name == "Nowhere" {
			fmt.Fprint(g.out, " ", g.loc.T("· 角色"), " ", rep.Services.Nowhere.Role)
		}
		fmt.Fprintln(g.out)
	}
	fmt.Fprintln(g.out, "  Realm :", menuState(g.loc, rep.Services.Realm.State))
	fmt.Fprintln(g.out, " ", g.loc.T("域名反代"), ": Caddy", caddyState(g.loc, "", rep.Services.Caddy),
		"/ Cloudflare Tunnel", menuState(g.loc, rep.Services.Cloudflared.State))
	if adam, err := os.Executable(); err == nil {
		if _, err := exec.LookPath("/usr/local/bin/adam"); err == nil {
			fmt.Fprintln(g.out, g.loc.T("快捷命令 adam：正常（指向"), adam+g.loc.T("）"))
		} else {
			fmt.Fprintln(g.out, g.loc.T("快捷命令 adam 不可用：请执行"), adam, "shortcuts", g.loc.T("或重新运行安装脚本"))
		}
	}
	fmt.Fprintln(g.out, g.loc.T("保活巡检 :"), menuState(g.loc, rep.Timers.Watchdog),
		g.loc.T("每日维护 :"), menuState(g.loc, rep.Timers.Maintain))
	switch rep.NTPSync {
	case "synced":
		fmt.Fprintln(g.out, g.loc.T("时钟同步 :"), "NTP", g.loc.T("已同步"))
	case "unsynced":
		g.print("系统时钟未 NTP 同步！Xray REALITY maxTimeDiff 仅容忍 ±60s，建议开启 timedatectl set-ntp true")
	default:
		fmt.Fprintln(g.out, g.loc.T("时钟同步 :"), g.loc.T("未知（容器/精简环境）"))
	}
	g.print("", "监听端口（ss）：")
	if _, err := exec.LookPath("ss"); err != nil {
		g.print("ss 工具缺失，无法列出监听端口（请安装 iproute2）")
	} else {
		for _, entry := range rep.Listeners {
			fmt.Fprintln(g.out, " ", entry.Service, entry.Spec())
		}
		for _, pair := range []choice{
			{"tcp", "（无 Nowhere/Snell/Xray/Realm/Caddy 的 TCP 监听）"},
			{"udp", "（无 Nowhere/Snell/Xray/Realm/Caddy 的 UDP 监听）"},
		} {
			if !slices.ContainsFunc(rep.Listeners, func(p ports.Reservation) bool { return p.Proto == pair.value }) {
				g.print(pair.label)
			}
		}
	}
	g.doctorCertificates()
	if rep.PermIssueCount == 0 {
		g.print("敏感文件权限巡检：正常")
	} else {
		g.print("权限告警项:")
		for _, issue := range rep.PermIssues {
			fmt.Fprintln(g.out, "  -", issue)
		}
	}
	if jail, err := config.ReadINI("/etc/fail2ban/jail.d/adam-sshd.local"); err == nil && jail["port"] != "" {
		raw := jail["port"]
		configured := make(map[int]bool)
		for _, field := range strings.Fields(strings.ReplaceAll(raw, ",", " ")) {
			port, _ := strconv.Atoi(field)
			if strings.EqualFold(field, "ssh") {
				port = 22
			}
			configured[port] = true
		}
		detected := ports.SSHPorts(ctx, "")
		if len(detected) > 0 && (len(configured) != len(detected) ||
			slices.ContainsFunc(detected, func(p int) bool { return !configured[p] })) {
			fmt.Fprint(g.out, g.loc.T("Fail2ban 监控的 SSH 端口（"), raw,
				g.loc.T("）与当前 SSH 端口（"), detected, g.loc.T("）不一致，建议在 Fail2ban 菜单重新应用"), "\n")
		}
	}
	fmt.Fprintln(g.out, g.loc.T("防火墙")+":", menuState(g.loc, rep.Firewall))
	fmt.Fprintln(g.out, g.loc.T("磁盘："), rep.DiskAvailMB, "MiB")
	g.print("最近错误日志（nowhere，5 行）：")
	output, err := (execx.Runner{}).Output(ctx, "journalctl", "-u", "nowhere", "-p", "err", "-n", "5", "--no-pager", "-o", "cat")
	if err != nil || len(output) == 0 {
		g.print("（无）")
	} else {
		fmt.Fprint(g.out, string(output))
	}
}

func (g guide) doctorCertificates() {
	root := firstValue(os.Getenv("ADAM_NOWHERE_DIR"), "/etc/nowhere")
	now := time.Now()
	for _, st := range cert.ManagedStatus("", root, now) {
		if st.TLSMode == "1" {
			if st.Fingerprint == "" {
				g.print("tls=1 且无指纹记录文件，请用 Nowhere 菜单 10 生成")
			} else {
				fmt.Fprintln(g.out, g.loc.T("tls=1 当前指纹见"), probe.PinPath)
			}
			continue
		}
		if _, err := cert.ParseLeafCert(st.SourceCert); err != nil {
			fmt.Fprintln(g.out, g.loc.T("证书文件无法读取："), st.SourceCert)
		} else {
			fmt.Fprintln(g.out, st.Service, st.Domain, g.loc.T("证书剩余"), st.SourceDaysLeft, g.loc.T("天"))
		}
		if st.RuntimeCert == "" || st.RuntimeCert == st.SourceCert {
			continue
		}
		if _, err := cert.ParseLeafCert(st.RuntimeCert); err != nil {
			fmt.Fprintln(g.out, g.loc.T("运行证书副本无法读取："), st.RuntimeCert)
		} else if st.RuntimeDays < 0 {
			fmt.Fprintln(g.out, g.loc.T("运行证书副本已过期"), -st.RuntimeDays, g.loc.T("天"), st.RuntimeCert)
		} else {
			fmt.Fprintln(g.out, g.loc.T("运行证书副本剩余约"), st.RuntimeDays, g.loc.T("天"), st.RuntimeCert)
		}
		if st.SyncState == "drift" {
			fmt.Fprintln(g.out, g.loc.T("运行证书副本与源证书不一致，建议执行 adam repair 同步："), st.RuntimeCert)
		}
	}
}

type forwardTarget struct {
	id, remark, protocol, remote string
	extra                        []string
}

func (g guide) forwardTargets(ctx context.Context, targets []forwardTarget) {
	g.heading("转发目标连通性测试（TCP 握手延迟）")
	if len(targets) == 0 {
		g.print("暂无可测试的规则")
	}
	dialer := net.Dialer{Timeout: 3 * time.Second}
	probe := func(address string) string {
		start := time.Now()
		conn, err := dialer.DialContext(ctx, "tcp", address)
		if err != nil {
			return err.Error()
		}
		elapsed := time.Since(start).Round(time.Millisecond)
		conn.Close()
		return "OK " + elapsed.String()
	}
	for _, target := range targets {
		if ctx.Err() != nil {
			return
		}
		if target.protocol == "udp" {
			fmt.Fprintln(g.out, "  ["+target.id+"]", target.remote, g.loc.T("跳过（纯 UDP 无法做 TCP 握手探测）"), target.remark)
			continue
		}
		fmt.Fprintln(g.out, "  ["+target.id+"]", target.remote, probe(target.remote), target.remark)
		for _, extra := range target.extra {
			fmt.Fprintln(g.out, "    └─ [LB]", extra, probe(extra))
		}
	}
}
