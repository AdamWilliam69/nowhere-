package xray

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

type ForwardRule struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
	Remark  string `json:"remark"`
	Network string `json:"network"`
	Listen  string `json:"listen"`
	Port    int    `json:"port"`
	Target  string `json:"target"`
	Remote  int    `json:"remote_port"`
	Follow  bool   `json:"follow_redirect"`
}

func parseForward(id string, v map[string]string) ForwardRule {
	network := v["FWD_PROTO"]
	if network == "" {
		network = "both"
	}
	return ForwardRule{
		ID: id, Enabled: v["FWD_ENABLED"] == "1", Remark: v["FWD_REMARK"],
		Network: network, Listen: v["FWD_LIP"], Port: parsePort(v["FWD_LPORT"]),
		Target: v["FWD_RHOST"], Remote: parsePort(v["FWD_RPORT"]), Follow: v["FWD_FOLLOW"] == "1",
	}
}

func ForwardRules() ([]ForwardRule, error) {
	rules := make([]ForwardRule, 0)
	err := readStates(forwardDir, func(id string, values map[string]string) {
		rules = append(rules, parseForward(id, values))
	})
	return rules, err
}

func (rule ForwardRule) inbound() (inbound, error) {
	listen, err := netip.ParseAddr(strings.Trim(rule.Listen, "[]"))
	if err != nil || listen.Zone() != "" {
		return inbound{}, fmt.Errorf("invalid forwarding listen address")
	}
	if !validPort(rule.Port) || !validPort(rule.Remote) || !config.IsSafeHost(rule.Target) {
		return inbound{}, fmt.Errorf("forwarding requires a valid destination and listener ports from 1 to 65535")
	}
	network := rule.Network
	switch network {
	case "both":
		network = "tcp,udp"
	case "tcp", "udp":
	default:
		return inbound{}, fmt.Errorf("forwarding network must be both, tcp or udp")
	}
	return inbound{
		Tag: "fwd-" + rule.ID, Listen: listen.String(), Port: rule.Port, Protocol: "dokodemo-door",
		Settings: forwardSettings{strings.Trim(rule.Target, "[]"), rule.Remote, network, rule.Follow},
	}, nil
}

func (rule ForwardRule) settings() map[string]string {
	asBit := func(value bool) string {
		if value {
			return "1"
		}
		return "0"
	}
	return map[string]string{
		"FWD_ID": rule.ID, "FWD_ENABLED": asBit(rule.Enabled), "FWD_REMARK": rule.Remark,
		"FWD_PROTO": rule.Network, "FWD_LIP": rule.Listen, "FWD_LPORT": strconv.Itoa(rule.Port),
		"FWD_RHOST": rule.Target, "FWD_RPORT": strconv.Itoa(rule.Remote), "FWD_FOLLOW": asBit(rule.Follow),
	}
}

func ManageForward(ctx context.Context, ctl service.Controller, action string, rule ForwardRule, confirm ports.ConfirmOccupied) (string, error) {
	err := withConfig(ctx, func(gid int) error {
		var previous []inbound
		switch action {
		case "add":
			if rule.ID == "" {
				for i := 1; i <= 9999; i++ {
					id := fmt.Sprintf("f%02d", i)
					_, err := os.Lstat(filepath.Join(forwardDir, id+".env"))
					if os.IsNotExist(err) {
						rule.ID = id
						break
					}
					if err != nil {
						return err
					}
				}
			}
			if !validTag(rule.ID) || strings.ContainsAny(rule.Remark, "\r\n\x00") {
				return fmt.Errorf("invalid forwarding rule identifier or remark")
			}
			path := filepath.Join(forwardDir, rule.ID+".env")
			if _, err := os.Lstat(path); err == nil {
				return fmt.Errorf("forwarding rule %s already exists", rule.ID)
			} else if !os.IsNotExist(err) {
				return err
			}
			rule.Enabled = true
			if rule.Listen == "" {
				rule.Listen = DefaultListen()
			}
			if rule.Network == "" {
				rule.Network = "both"
			}
		case "toggle", "delete":
			if !validTag(rule.ID) {
				return fmt.Errorf("invalid forwarding rule identifier")
			}
			values, err := config.ParseSafeEnvFile(filepath.Join(forwardDir, rule.ID+".env"), nil)
			if err != nil {
				return err
			}
			rule = parseForward(rule.ID, values)
			if rule.Enabled {
				if in, err := rule.inbound(); err == nil {
					previous = append(previous, in)
				}
			}
			rule.Enabled = !rule.Enabled
		default:
			return fmt.Errorf("unknown forwarding action %q", action)
		}
		var values map[string]string
		if action != "delete" {
			if rule.Enabled {
				in, err := rule.inbound()
				if err != nil {
					return err
				}
				if err := checkListeners(ctx, listeners(nil, []inbound{in}), listeners(nil, previous), confirm); err != nil {
					return err
				}
				rule.Listen, rule.Target = in.Listen, in.Settings.Address
			}
			values = rule.settings()
		}
		change, err := stageEnv(filepath.Join(forwardDir, rule.ID+".env"), values)
		if err != nil {
			return err
		}
		if err := applyConfiguration(ctx, ctl, gid, []fileChange{change}); err != nil {
			return err
		}
		syncPorts(ctx, ctl)
		return nil
	})
	return rule.ID, err
}

func TestForward(ctx context.Context, output io.Writer, id string) error {
	rules, err := ForwardRules()
	if err != nil {
		return err
	}
	found := false
	for _, rule := range rules {
		if id != "" && rule.ID != id {
			continue
		}
		found = true
		in, err := rule.inbound()
		if err != nil {
			fmt.Fprintf(output, "%s\t%s\n", rule.ID, err)
			continue
		}
		addr := net.JoinHostPort(in.Settings.Address, strconv.Itoa(rule.Remote))
		if rule.Network == "udp" {
			fmt.Fprintf(output, "%s\t%s\tUDP only\n", rule.ID, addr)
			continue
		}
		begin := time.Now()
		dialer := net.Dialer{Timeout: 3 * time.Second}
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			fmt.Fprintf(output, "%s\t%s\t%s\n", rule.ID, addr, err)
			continue
		}
		conn.Close()
		fmt.Fprintf(output, "%s\t%s\tOK %s\n", rule.ID, addr, time.Since(begin).Round(time.Millisecond))
	}
	if id != "" && !found {
		return fmt.Errorf("forwarding rule %s was not found", id)
	}
	return nil
}
