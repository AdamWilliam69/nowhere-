package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"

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
		if len(args) == 0 {
			if err := x.forward(ctx, []string{"list"}); err != nil {
				return err
			}
		}
		id, err := x.argument(args, "规则 ID: ")
		if err != nil || id == "" {
			return err
		}
		_, err = xray.ManageForward(ctx, x.control, action, xray.ForwardRule{ID: id})
		return err
	case "restart":
		return xray.Restart(ctx, x.control)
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
	id, err := xray.ManageForward(ctx, x.control, "add", rule)
	if err == nil {
		fmt.Fprintln(x.out, id)
	}
	return err
}

func (x xrayCLI) forwardWizard(rule *xray.ForwardRule) error {
	for _, item := range []struct {
		label string
		value *string
	}{
		{"规则备注（可选）: ", &rule.Remark},
		{"转发协议 [both/tcp/udp]: ", &rule.Network},
		{"本机监听 IP（可选）: ", &rule.Listen},
		{"目标地址（域名或 IP）: ", &rule.Target},
	} {
		value, err := x.line(item.label)
		if err != nil {
			return err
		}
		*item.value = value
	}
	for _, item := range []struct {
		label string
		value *int
	}{
		{"本机监听端口 (1-65535): ", &rule.Port},
		{"目标端口 (1-65535): ", &rule.Remote},
	} {
		value, err := x.line(item.label)
		if err != nil {
			return err
		}
		*item.value, err = strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("invalid forwarding port %q", value)
		}
	}
	answer, err := x.line("followRedirect [y/N]: ")
	rule.Follow = answer == "y" || answer == "Y"
	return err
}

func (x xrayCLI) forwardMenu(ctx context.Context) error {
	if x.opts.NonInteractive {
		return x.forward(ctx, []string{"help"})
	}
	actions := []string{"add", "list", "toggle", "delete", "test", "restart", "status", "logs"}
	for {
		for i, action := range actions {
			fmt.Fprintf(x.out, "%2d) %s\n", i+1, action)
		}
		answer, err := x.line("Xray 转发 [0 返回]: ")
		if err == io.EOF || answer == "0" {
			return nil
		}
		if err != nil {
			return err
		}
		choice, err := strconv.Atoi(answer)
		if err != nil || choice < 1 || choice > len(actions) {
			continue
		}
		if err := x.forward(ctx, []string{actions[choice-1]}); err != nil {
			fmt.Fprintln(x.control.Runner.Err, err)
		}
	}
}
