package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/maintenance"
	"github.com/siyep/nowhere-/core/internal/nowhere"
	"github.com/siyep/nowhere-/core/internal/nowhere/probe"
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
