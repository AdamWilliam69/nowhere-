package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/maintenance"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/xray"
)

func (x xrayCLI) health(ctx context.Context) error {
	if !xray.Installed() {
		return fmt.Errorf("%s", x.loc.T("Xray 未安装"))
	}
	g := guide{x.out, x.ui, x.loc}
	g.heading("Xray 健康检查")
	current, _ := xray.Version(ctx)
	fmt.Fprintln(x.out, x.loc.T("内核版本"), firstValue(current, x.loc.T("未知")))
	nodes, err := xray.Nodes()
	if err != nil {
		return err
	}
	forwards, err := xray.ForwardRules()
	if err != nil {
		return err
	}
	enabled := 0
	for _, rule := range forwards {
		if rule.Enabled {
			enabled++
		}
	}
	if len(nodes) == 0 && enabled == 0 {
		g.print("还没有节点，服务不会启动")
		return nil
	}
	problems := 0
	problem := func(label string) {
		problems++
		g.print("⚠ " + label)
	}
	if x.control.Init != "none" {
		if x.control.Control(ctx, "is-active", "adam-xray") == nil {
			g.print("服务运行中")
		} else {
			problem(x.loc.T("服务未运行"))
		}
		if x.control.Control(ctx, "is-enabled", "adam-xray") != nil {
			problem(x.loc.T("未设为开机自启"))
		}
	}
	if err := xray.Validate(ctx, x.control); err != nil {
		problem(x.loc.T("配置校验失败:") + " " + err.Error())
	} else {
		g.print("配置校验通过")
	}

	fw := ports.Firewall{Runner: x.control.Runner, Output: x.out}
	var allowed func(int, string) bool
	if active, _ := fw.Active(ctx); active {
		allowed, _ = fw.Allowed(ctx)
	}
	reserved, err := ports.KernelReservations()
	if err != nil {
		g.print("内核保留端口在当前容器/受限内核中只读，已跳过检查")
	}
	checkListener := func(tag string, port int, proto string) {
		label := fmt.Sprintf("[%s] %s %d ", tag, strings.ToUpper(proto), port)
		if port == 0 {
			problem(label + x.loc.T("端口不合法"))
			return
		}
		if ok, _ := ports.Listening(ctx, "", port, proto); ok {
			g.print(label + x.loc.T("正在监听"))
		} else {
			problem(label + x.loc.T("没有在监听"))
		}
		if allowed != nil && !allowed(port, proto) {
			problem(fmt.Sprintf("[%s] %s %d/%s", tag, x.loc.T("防火墙未放行"), port, proto))
		}
	}
	reality := false
	for _, node := range nodes {
		checkListener(node.Tag, node.Port, "tcp")
		if node.Type == "ss2022" {
			checkListener(node.Tag, node.Port, "udp")
		}
		if reserved != nil && node.Port >= 1024 && !reserved(node.Port) {
			problem(fmt.Sprintf("[%s] %s %d %s", node.Tag, x.loc.T("端口"), node.Port, x.loc.T("未加入内核保留端口")))
		}
		reality = reality || node.Type == "vision" || node.Type == "xhttp-reality"
	}
	if reality {
		switch xray.ClockSync(ctx, x.control) {
		case "yes":
			g.print("系统时钟 NTP 同步正常（保障 REALITY maxTimeDiff: 60s）")
		case "no":
			problem(x.loc.T("系统时钟未 NTP 同步！REALITY 握手容差仅 ±60s，请开启 NTP"))
		}
	}
	for _, rule := range forwards {
		if !rule.Enabled {
			continue
		}
		if rule.Network != "udp" {
			checkListener("fwd-"+rule.ID, rule.Port, "tcp")
		}
		if rule.Network != "tcp" {
			checkListener("fwd-"+rule.ID, rule.Port, "udp")
		}
	}
	for _, item := range cert.ManagedStatus("", "/etc/nowhere", time.Now()) {
		if tag, ok := strings.CutPrefix(item.Service, "xray:"); ok {
			label := fmt.Sprintf("[%s] %s %d %s", tag, x.loc.T("证书剩余"), item.RuntimeDays, x.loc.T("天"))
			if item.RuntimeDays < 15 || item.Fingerprint == "" {
				problem(label)
			} else {
				g.print(label)
			}
		}
	}
	watchdog, _ := maintenance.Preferences[0].Enabled()
	if !watchdog {
		g.print("保活巡检未开启")
	} else if x.control.Init == "systemd" && x.control.Control(ctx, "is-active", "adam-watchdog.timer") == nil {
		g.print("保活巡检定时器运行中（每 5 分钟）")
	} else {
		problem(x.loc.T("保活巡检定时器未运行"))
	}
	settings, _ := xray.Settings()
	channel := firstValue(settings["XRAY_CHANNEL"], "stable")
	switch {
	case channel == "pin":
		fmt.Fprintf(x.out, "%s %s%s\n", x.loc.T("版本已固定在"), settings["XRAY_PIN_VERSION"], x.loc.T("，不自动更新"))
	case settings["XRAY_AUTO_UPDATE"] != "1":
		g.print("自动更新未开启")
	case x.control.Init == "systemd" && x.control.Control(ctx, "is-active", "adam-maintain.timer") == nil:
		fmt.Fprintf(x.out, "%s%s %s\n", x.loc.T("自动更新已开启（"), channel, x.loc.T("通道）"))
	default:
		problem(x.loc.T("自动更新已开启，但每日维护定时器未运行"))
	}
	if channel != "pin" {
		query, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		latest, err := xray.LatestVersion(query, channel)
		old, oldErr := netdl.ParseVersion(current)
		next, nextErr := netdl.ParseVersion(latest)
		switch {
		case err != nil || nextErr != nil:
			g.print("暂时取不到官方发布信息，无法判断是否有新版本")
		case oldErr == nil && next.Compare(old) > 0:
			fmt.Fprintf(x.out, "%s %s%s %s%s\n", x.loc.T("官方有新版本"), latest, x.loc.T("（当前"), current, x.loc.T("）"))
		default:
			fmt.Fprintln(x.out, x.loc.T("已是"), channel, x.loc.T("通道最新版本"))
		}
	}
	g.print(menuDivider)
	if problems > 0 {
		return fmt.Errorf("%s %d %s", x.loc.T("发现"), problems, x.loc.T("项问题，可用「一键修复」处理"))
	}
	g.print("健康检查通过")
	return nil
}
