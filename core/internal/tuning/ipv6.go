package tuning

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
)

var ipv6Keys = []string{
	"net.ipv6.conf.all.disable_ipv6",
	"net.ipv6.conf.default.disable_ipv6",
	"net.ipv6.conf.lo.disable_ipv6",
}

type IPv6Risk int

const (
	NoIPv6Risk IPv6Risk = iota
	IPv6SSH
	NoIPv4Route
)

func (m Manager) IPv6Risk(ctx context.Context) IPv6Risk {
	peer, _, _ := strings.Cut(os.Getenv("SSH_CONNECTION"), " ")
	if peer == "" {
		if data, err := (execx.Runner{}).Output(ctx, "who", "-m"); err == nil {
			_, tail, ok := strings.Cut(string(data), "(")
			if ok {
				peer, _, _ = strings.Cut(tail, ")")
			}
		}
	}
	if addr, err := netip.ParseAddr(strings.Trim(peer, "[]")); err == nil && addr.Unmap().Is6() {
		return IPv6SSH
	}
	if len(m.routeInterfaces(ctx, "-4")) == 0 {
		return NoIPv4Route
	}
	return NoIPv6Risk
}

type AdaptIPv6 func(context.Context, bool) error

func (m Manager) SetIPv6(ctx context.Context, mode string, adapters []AdaptIPv6) error {
	if mode != "on" && mode != "off" && mode != "off-temp" {
		return fmt.Errorf("IPv6 state must be on, off or off-temp")
	}
	lease, err := acquire(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	var values []string
	for _, key := range ipv6Keys {
		data, err := m.Runner.Output(ctx, "sysctl", "-n", key)
		value := strings.TrimSpace(string(data))
		if err != nil || (value != "0" && value != "1") {
			return fmt.Errorf("kernel setting %s is unavailable", key)
		}
		values = append(values, value)
	}
	var previous []byte
	if mode != "off-temp" {
		previous, err = readOptional(ipv6Config)
		if err != nil {
			return err
		}
	}
	var applied []AdaptIPv6
	rollback := func(cause error) error {
		recover, cancel := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
		defer cancel()
		for i, key := range ipv6Keys {
			cause = errors.Join(cause, m.Runner.Run(recover, "sysctl", "-w", key+"="+values[i]))
		}
		if mode != "off-temp" {
			cause = errors.Join(cause, replaceFile(ipv6Config, previous))
		}
		for i := len(applied) - 1; i >= 0; i-- {
			cause = errors.Join(cause, applied[i](recover, values[0] == "0"))
		}
		return cause
	}
	enabled := mode == "on"
	value := "1"
	if enabled {
		value = "0"
	}
	for _, key := range ipv6Keys {
		if err := m.Runner.Run(ctx, "sysctl", "-w", key+"="+value); err != nil {
			return rollback(err)
		}
		data, err := m.Runner.Output(ctx, "sysctl", "-n", key)
		if err != nil || strings.TrimSpace(string(data)) != value {
			return rollback(fmt.Errorf("kernel did not apply %s", key))
		}
	}
	if mode == "off" {
		if err := os.MkdirAll(filepath.Dir(ipv6Config), 0o755); err != nil {
			return rollback(err)
		}
		content := "# Managed by Adam\n" + strings.Join(ipv6Keys, " = 1\n") + " = 1\n"
		if err := config.WriteAtomic(ipv6Config, []byte(content), 0o644); err != nil {
			return rollback(err)
		}
	} else if enabled {
		if err := replaceFile(ipv6Config, nil); err != nil {
			return rollback(err)
		}
	}
	for _, adapt := range adapters {
		if err := adapt(ctx, enabled); err != nil {
			return rollback(err)
		}
		applied = append(applied, adapt)
	}
	if !enabled {
		values, _ := config.ParseSafeEnvFile("/etc/nowhere/nowhere.env", nil)
		for _, key := range []string{"LISTEN_HOST_VALUE", "DIAL6_VALUE", "PUBLIC_HOST_VALUE"} {
			if strings.Contains(values[key], ":") && m.Runner.Err != nil {
				fmt.Fprintln(m.Runner.Err, "Nowhere has an explicit IPv6 setting. Review its listener and outbound addresses.")
				break
			}
		}
	}
	return nil
}

func (m Manager) Status(ctx context.Context, out io.Writer) error {
	kernel, _ := m.Runner.Output(ctx, "uname", "-r")
	fmt.Fprintln(out, "Kernel "+strings.TrimSpace(string(kernel)))
	for _, key := range []string{
		"net.ipv4.tcp_congestion_control", "net.ipv4.tcp_available_congestion_control",
		"net.core.default_qdisc", "net.ipv6.conf.all.disable_ipv6", "net.ipv4.ip_local_reserved_ports",
	} {
		if value, err := m.Runner.Output(ctx, "sysctl", "-n", key); err == nil {
			fmt.Fprintln(out, key+" = "+strings.TrimSpace(string(value)))
		}
	}
	fmt.Fprintln(out, "Address preference "+m.IPPreference())
	if version := TCPFitVersion(); version != "" {
		fmt.Fprintln(out, "tcpfit "+version)
	}
	return m.DNSStatus(ctx, out)
}
