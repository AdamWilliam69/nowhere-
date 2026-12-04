package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/xray"
)

func (x xrayCLI) forward(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "menu" {
		return x.forwardMenu(ctx)
	}
	action, args := args[0], args[1:]
	switch action {
	case "help", "-h", "--help":
		fmt.Fprintln(x.out, "adam xray fwd add|list|toggle|delete|test|restart|status|logs")
		return nil
	case "list":
		rules, err := xray.ForwardRules()
		if err != nil {
			return err
		}
		if len(args) == 1 && args[0] == "--json" {
			return json.NewEncoder(x.out).Encode(rules)
		}
		if len(args) != 0 {
			return fmt.Errorf("usage: adam xray fwd list [--json]")
		}
		if x.ui.IsTerminal() && !x.opts.NonInteractive {
			x.printForwardRules(rules)
			return nil
		}
		for _, rule := range rules {
			fmt.Fprintf(x.out, "%s\t%t\t%s\t%s\t%s\t%s\n", rule.ID, rule.Enabled, rule.Network,
				net.JoinHostPort(rule.Listen, strconv.Itoa(rule.Port)), net.JoinHostPort(rule.Target, strconv.Itoa(rule.Remote)), rule.Remark)
		}
		return nil
	case "test":
		if len(args) > 1 {
			return fmt.Errorf("usage: adam xray fwd test [ID]")
		}
		id := ""
		if len(args) == 1 {
			id = args[0]
		}
		if x.ui.IsTerminal() && !x.opts.NonInteractive {
			rules, err := xray.ForwardRules()
			if err != nil {
				return err
			}
			var targets []forwardTarget
			for _, rule := range rules {
				if id == "" || id == rule.ID {
					targets = append(targets, forwardTarget{rule.ID, rule.Remark, rule.Network,
						net.JoinHostPort(rule.Target, strconv.Itoa(rule.Remote)), nil})
				}
			}
			if id != "" && len(targets) == 0 {
				return fmt.Errorf("%s %s", x.loc.T("找不到规则"), id)
			}
			guide{x.out, x.ui, x.loc}.forwardTargets(ctx, targets)
			return ctx.Err()
		}
		return xray.TestForward(ctx, x.out, id)
	case "status", "logs":
		return x.run(action, args)
	}
	if os.Geteuid() != 0 || os.Getenv("ADAM_ROOT_PREFIX") != "" {
		return fmt.Errorf("Xray forwarding changes require root on the live host")
	}
	switch action {
	case "add":
		return x.addForward(ctx, args)
	case "toggle", "delete":
		if len(args) == 0 && x.ui.IsTerminal() && !x.opts.NonInteractive {
			return x.changeForward(ctx, action)
		}
		if len(args) == 0 {
			if err := x.forward(ctx, []string{"list"}); err != nil {
				return err
			}
		}
		id, err := x.argument(args, "规则 ID: ")
		if err != nil || id == "" {
			return err
		}
		_, err = xray.ManageForward(ctx, x.control, action, xray.ForwardRule{ID: id}, nil)
		return err
	case "restart":
		err := xray.Restart(ctx, x.control)
		if err == nil && x.ui.IsTerminal() && !x.opts.NonInteractive {
			guide{x.out, x.ui, x.loc}.print("Xray 转发已重启")
		}
		return err
	default:
		return fmt.Errorf("unknown Xray forwarding command %q", action)
	}
}

func (x xrayCLI) addForward(ctx context.Context, args []string) error {
	var rule xray.ForwardRule
	fs := x.flags("fwd add")
	fs.StringVar(&rule.ID, "id", "", "optional rule identifier")
	fs.StringVar(&rule.Remark, "remark", "", "description")
	fs.StringVar(&rule.Network, "proto", "", "both, tcp or udp")
	fs.StringVar(&rule.Listen, "listen", "", "listener IP")
	fs.IntVar(&rule.Port, "port", 0, "listener port")
	fs.StringVar(&rule.Target, "target", "", "destination address")
	fs.IntVar(&rule.Remote, "target-port", 0, "destination port")
	fs.BoolVar(&rule.Follow, "follow-redirect", false, "use system redirection")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected forwarding arguments")
	}
	if len(args) == 0 {
		if err := x.forwardWizard(&rule); err != nil {
			return err
		}
	}
	var confirm ports.ConfirmOccupied
	if len(args) == 0 && x.ui.IsTerminal() && !x.opts.NonInteractive {
		confirm = guide{x.out, x.ui, x.loc}.confirmOccupied
	}
	id, err := xray.ManageForward(ctx, x.control, "add", rule, confirm)
	if err == errWizardCanceled {
		return nil
	}
	if err == nil {
		fmt.Fprintln(x.out, id)
		if len(args) == 0 {
			fmt.Fprintf(x.out, "%s%s%s%s → %s\n", x.loc.T("转发规则 "), id, x.loc.T(" 已生效："),
				net.JoinHostPort(rule.Listen, strconv.Itoa(rule.Port)), net.JoinHostPort(rule.Target, strconv.Itoa(rule.Remote)))
		}
	} else if confirm != nil {
		return (guide{x.out, x.ui, x.loc}).serviceFailure(err, x.control, "adam-xray", "转发规则未能应用，请检查 Xray 配置")
	}
	return err
}

func (x xrayCLI) forwardWizard(rule *xray.ForwardRule) error {
	g := guide{x.out, x.ui, x.loc}
	g.heading("添加 Xray 端口转发")
	w := portalWizard{guide: g, v: make(map[string]string)}
	w.field("remark", "规则备注（可选）", "", nil, "")
	w.choose("network", "转发协议：", "both",
		choice{"both", "TCP + UDP 双栈（默认）"}, choice{"tcp", "纯 TCP"}, choice{"udp", "纯 UDP"})
	w.field("listen", "本机监听 IP", defaultRealmListen(), func(s string) bool {
		return net.ParseIP(strings.Trim(s, "[]")) != nil
	}, "监听 IP 格式不合法")
	w.field("port", "本机监听端口 (1-65535)", "", validPort, "端口不合法")
	w.field("host", "目标地址（域名或 IP）", "", config.IsSafeHost, "目标地址格式不合法")
	w.field("remote", "目标端口 (1-65535)", "", validPort, "端口不合法")
	rule.Follow = w.confirm("跟随系统重定向（followRedirect，仅配合 iptables 转发规则使用）？", false)
	rule.Remark, rule.Network, rule.Listen, rule.Target = w.v["remark"], w.v["network"], strings.Trim(w.v["listen"], "[]"), strings.Trim(w.v["host"], "[]")
	rule.Port, _ = strconv.Atoi(w.v["port"])
	rule.Remote, _ = strconv.Atoi(w.v["remote"])
	return w.err
}

func (x xrayCLI) printForwardRules(rules []xray.ForwardRule) {
	g := guide{x.out, x.ui, x.loc}
	g.heading("Xray 转发规则列表")
	if len(rules) == 0 {
		g.print("暂无转发规则")
	}
	for i, rule := range rules {
		label := "停用"
		if rule.Enabled {
			label = "启用"
		}
		tags := "[" + rule.Network + "]"
		if rule.Follow {
			tags += "[followRedirect]"
		}
		fmt.Fprintf(x.out, "  %d) [%s] %s  %s -> %s %s %s\n", i+1, rule.ID, x.loc.T(label),
			net.JoinHostPort(rule.Listen, strconv.Itoa(rule.Port)), net.JoinHostPort(rule.Target, strconv.Itoa(rule.Remote)),
			tags, rule.Remark)
	}
}

func (x xrayCLI) changeForward(ctx context.Context, action string) error {
	g := guide{x.out, x.ui, x.loc}
	rules, err := xray.ForwardRules()
	if err != nil {
		return err
	}
	x.printForwardRules(rules)
	if len(rules) == 0 {
		return nil
	}
	answer, err := g.line("输入规则序号（回车取消）:")
	if err != nil || answer == "" {
		return err
	}
	var selected xray.ForwardRule
	index, _ := strconv.Atoi(answer)
	if index > 0 && index <= len(rules) {
		selected = rules[index-1]
	} else {
		for _, rule := range rules {
			if rule.ID == answer {
				selected = rule
				break
			}
		}
	}
	if selected.ID == "" {
		g.print("序号无效")
		return nil
	}
	if action == "delete" && !x.opts.AssumeYes {
		ok, err := g.confirm(ruleDeletionLabel(g, selected.ID,
			net.JoinHostPort(selected.Listen, strconv.Itoa(selected.Port)), net.JoinHostPort(selected.Target, strconv.Itoa(selected.Remote))), false)
		if err != nil || !ok {
			g.print("已取消")
			return err
		}
	}
	if _, err := xray.ManageForward(ctx, x.control, action, xray.ForwardRule{ID: selected.ID}, nil); err != nil {
		if action == "toggle" {
			return fmt.Errorf("%s: %w", x.loc.T("规则状态切换失败"), err)
		}
		return err
	}
	if action == "delete" {
		fmt.Fprint(x.out, x.loc.T("已删除规则 "), selected.ID, "\n")
	} else {
		state := "启用"
		if selected.Enabled {
			state = "停用"
		}
		fmt.Fprintln(x.out, x.loc.T("规则状态已切换为："), x.loc.T(state))
	}
	return nil
}

func (x xrayCLI) forwardMenu(ctx context.Context) error {
	if x.opts.NonInteractive {
		return x.forward(ctx, []string{"help"})
	}
	actions := []struct{ command, label string }{
		{"add", "添加转发规则"}, {"list", "查看转发规则列表"},
		{"toggle", "启用 / 停用单条规则"}, {"delete", "删除转发规则"},
		{"test", "测试目标连通性与延迟"}, {"restart", "重启服务 / 查看状态与日志"},
	}
	g := guide{x.out, x.ui, x.loc}
	for {
		g.menuHeading("Xray 端口转发（dokodemo-door）")
		rules, _ := xray.ForwardRules()
		active := 0
		for _, rule := range rules {
			if rule.Enabled {
				active++
			}
		}
		fmt.Fprintf(x.out, "  %s %d/%d %s\n", x.loc.T("当前状态:"), active, len(rules), x.loc.T("条规则"))
		g.print(menuDivider)
		for i, action := range actions {
			fmt.Fprintf(x.out, "  %2d) %s\n", i+1, x.loc.T(action.label))
		}
		fmt.Fprintln(x.out, "   0) "+x.loc.T("返回 Xray 菜单"))
		g.print(menuDivider)
		index, err := g.menuNumber(len(actions))
		if err == io.EOF || index == 0 && err == nil {
			return nil
		}
		if err != nil {
			return err
		}
		if index < 0 {
			continue
		}
		action := actions[index-1].command
		if err := x.forward(ctx, []string{action}); err != nil {
			fmt.Fprintln(x.control.Runner.Err, err)
		}
		if action == "restart" {
			_ = xray.Status(ctx, x.control)
			_ = xray.Logs(ctx, x.control, false)
		}
		if err := g.pause(); err != nil {
			return nil
		}
	}
}
