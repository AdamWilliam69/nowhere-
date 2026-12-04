// Package tuning manages host networking and calls distribution tools with fixed arguments.
package tuning

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/service"
)

const (
	maintenanceDir = "/etc/adam"
	gai            = "/etc/gai.conf"
	gaiBackup      = maintenanceDir + "/gai.conf.orig"
	resolver       = "/etc/resolv.conf"
	resolverBackup = maintenanceDir + "/resolv.conf.orig"
	resolverDropIn = "/etc/systemd/resolved.conf.d/90-adam-dns.conf"
	ipv6Config     = "/etc/sysctl.d/99-adam-disable-ipv6.conf"
)

type Manager struct {
	Control service.Controller
	Runner  execx.Runner
}

var ErrResolverImmutable = errors.New("/etc/resolv.conf is immutable")

func acquire(ctx context.Context) (*os.File, error) {
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return lock.Acquire(wait, "/run/adam-tuning.lock")
}

func (m Manager) SetPreference(ctx context.Context, family string, report func(string)) error {
	lease, err := acquire(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	if family == "restore" {
		_, saved := os.Lstat(gaiBackup)
		_, absent := os.Lstat(gaiBackup + ".absent")
		err := restoreOriginal(gai, gaiBackup, false)
		if err == nil && report != nil {
			switch {
			case saved == nil:
				report("已恢复原来的 /etc/gai.conf")
			case absent == nil:
				report("已恢复（原系统没有 /etc/gai.conf，已删除）")
			default:
				report("没有本脚本做过的优先级改动可恢复")
			}
		}
		return err
	}
	if family != "ipv4" && family != "ipv6" {
		return fmt.Errorf("IP preference must be ipv4, ipv6 or restore")
	}
	prior, err := readOriginal(gai)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := backupOriginal(gai, gaiBackup); err != nil {
		return err
	}
	preference := map[string]int{"::ffff:0:0/96": 100, "::/0": 10}
	if family == "ipv6" {
		preference["::ffff:0:0/96"], preference["::/0"] = 10, 100
	}
	seen := make(map[string]bool)
	var lines []string
	for line := range strings.SplitSeq(strings.TrimSuffix(string(prior), "\n"), "\n") {
		if len(prior) == 0 {
			break
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "precedence" && preference[fields[1]] != 0 {
			line = fmt.Sprintf("precedence %s %d", fields[1], preference[fields[1]])
			seen[fields[1]] = true
		}
		lines = append(lines, line)
	}
	for _, prefix := range []string{"::ffff:0:0/96", "::/0"} {
		if !seen[prefix] {
			lines = append(lines, fmt.Sprintf("precedence %s %d", prefix, preference[prefix]))
		}
	}
	if err := writeHostFile(gai, []byte(strings.Join(lines, "\n")+"\n"), prior, false); err != nil {
		return err
	}
	_ = (execx.Runner{}).Run(ctx, "resolvectl", "flush-caches")
	return nil
}

func (m Manager) DNSStatus(ctx context.Context, out io.Writer) error {
	if m.UsesResolved(ctx) {
		if data, err := m.Runner.Output(ctx, "resolvectl", "status"); err == nil {
			for line := range strings.SplitSeq(string(data), "\n") {
				for _, field := range []string{"Link ", "Global", "DNS Servers", "Current DNS Server", "DNSOverTLS", "DNS Domain", "resolv.conf mode"} {
					if strings.Contains(line, field) {
						fmt.Fprintln(out, line)
						break
					}
				}
			}
		}
	}
	data, err := readOriginal(resolver)
	if err != nil {
		return err
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if strings.HasPrefix(line, "nameserver ") || strings.HasPrefix(line, "options ") {
			fmt.Fprintln(out, line)
		}
	}
	return nil
}

type DNSChange struct {
	Resolved bool
	Servers  []string
}

func (m Manager) SetDNS(ctx context.Context, servers []string, dot bool) (DNSChange, error) {
	lease, err := acquire(ctx)
	if err != nil {
		return DNSChange{}, err
	}
	defer lease.Close()
	if err := resolverWritable(ctx); err != nil {
		return DNSChange{}, err
	}
	var v4, v6 []string
	for _, value := range servers {
		address, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil || address.Zone() != "" || address.IsUnspecified() || address.IsMulticast() {
			return DNSChange{}, fmt.Errorf("invalid DNS server %q", value)
		}
		if address.Is4() {
			v4 = append(v4, address.String())
		} else {
			v6 = append(v6, address.String())
		}
	}
	selected := append([]string{}, v4...)
	if len(v4) == 0 || (m.ipv6Enabled(ctx) && len(m.routeInterfaces(ctx, "-6")) > 0) {
		selected = append(selected, v6...)
	}
	selected = slices.Compact(selected)
	if len(selected) == 0 {
		return DNSChange{}, fmt.Errorf("at least one DNS server is required")
	}
	if m.UsesResolved(ctx) {
		dir := filepath.Dir(resolverDropIn)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return DNSChange{}, err
		}
		previous, err := os.ReadFile(resolverDropIn)
		if err != nil && !os.IsNotExist(err) {
			return DNSChange{}, err
		}
		tls := "no"
		if dot {
			tls = "opportunistic"
		}
		data := fmt.Sprintf("# Managed by Adam\n[Resolve]\nDNS=%s\nFallbackDNS=1.1.1.1 8.8.8.8\nDomains=~.\nDNSOverTLS=%s\n", strings.Join(selected, " "), tls)
		if err := config.WriteAtomic(resolverDropIn, []byte(data), 0o644); err != nil {
			return DNSChange{}, err
		}
		if err := m.Control.Control(ctx, "restart", "systemd-resolved"); err != nil {
			return DNSChange{}, errors.Join(err, replaceFile(resolverDropIn, previous), m.Control.Control(context.WithoutCancel(ctx), "restart", "systemd-resolved"))
		}
		for _, iface := range m.defaultInterfaces(ctx) {
			_ = m.Runner.Run(ctx, "resolvectl", append([]string{"dns", iface}, selected...)...)
			_ = m.Runner.Run(ctx, "resolvectl", "domain", iface, "~.")
		}
		_ = m.Runner.Run(ctx, "resolvectl", "flush-caches")
		return DNSChange{Resolved: true, Servers: selected}, nil
	}
	prior, err := readOriginal(resolver)
	if err != nil && !os.IsNotExist(err) {
		return DNSChange{}, err
	}
	if err := backupOriginal(resolver, resolverBackup); err != nil {
		return DNSChange{}, err
	}
	selected = selected[:min(len(selected), 3)]
	var buf strings.Builder
	buf.WriteString("# Managed by Adam\n")
	for _, address := range selected {
		fmt.Fprintln(&buf, "nameserver "+address)
	}
	buf.WriteString("options timeout:2 attempts:2\n")
	return DNSChange{Servers: selected}, writeHostFile(resolver, []byte(buf.String()), prior, true)
}

type DNSRestore struct {
	DropInRemoved bool
	FileRestored  bool
}

func (m Manager) RestoreDNS(ctx context.Context) (DNSRestore, error) {
	lease, err := acquire(ctx)
	if err != nil {
		return DNSRestore{}, err
	}
	defer lease.Close()
	if err := resolverWritable(ctx); err != nil {
		return DNSRestore{}, err
	}
	var restored DNSRestore
	var result error
	if _, err := os.Lstat(resolverDropIn); err == nil {
		if previous, err := os.ReadFile(resolverDropIn); err == nil {
			result = os.Remove(resolverDropIn)
			if result == nil && m.Control.Init == "systemd" {
				for _, iface := range m.defaultInterfaces(ctx) {
					_ = m.Runner.Run(ctx, "resolvectl", "revert", iface)
				}
				if err := m.Control.Control(ctx, "restart", "systemd-resolved"); err != nil {
					result = errors.Join(err, replaceFile(resolverDropIn, previous))
				}
			}
			restored.DropInRemoved = result == nil
		} else {
			result = err
		}
	} else if !os.IsNotExist(err) {
		result = err
	}
	_, backupErr := os.Lstat(resolverBackup)
	_, absentErr := os.Lstat(resolverBackup + ".absent")
	restoreErr := restoreOriginal(resolver, resolverBackup, true)
	restored.FileRestored = (backupErr == nil || absentErr == nil) && restoreErr == nil
	return restored, errors.Join(result, restoreErr)
}

// UsesResolved reports whether the host resolver is managed by systemd-resolved.
func (m Manager) UsesResolved(ctx context.Context) bool {
	if m.Control.Init != "systemd" || m.Control.Control(ctx, "is-active", "systemd-resolved") != nil {
		return false
	}
	target, _ := os.Readlink(resolver)
	if strings.Contains(target, "systemd/resolve/") {
		return true
	}
	data, _ := readOriginal(resolver)
	return strings.Contains(string(data), "nameserver 127.0.0.53")
}

func (m Manager) routeInterfaces(ctx context.Context, family string) []string {
	data, err := m.Runner.Output(ctx, "ip", family, "route", "show", "default")
	if err != nil {
		return nil
	}
	var result []string
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "default" {
			continue
		}
		for n, field := range fields[:len(fields)-1] {
			device := fields[n+1]
			if field == "dev" && strings.Trim(device, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:@-") == "" &&
				!strings.HasPrefix(device, "-") && !slices.Contains(result, device) {
				result = append(result, device)
			}
		}
	}
	return result
}

func (m Manager) defaultInterfaces(ctx context.Context) []string {
	result := append(m.routeInterfaces(ctx, "-4"), m.routeInterfaces(ctx, "-6")...)
	slices.Sort(result)
	return slices.Compact(result)
}

func resolverWritable(ctx context.Context) error {
	output, err := (execx.Runner{}).Output(ctx, "lsattr", resolver)
	if fields := strings.Fields(string(output)); err == nil && len(fields) > 0 && strings.Contains(fields[0], "i") {
		return ErrResolverImmutable
	}
	return nil
}

func readOriginal(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 1<<20 {
		return nil, fmt.Errorf("invalid system configuration %s", path)
	}
	return os.ReadFile(path)
}

func backupOriginal(path, backup string) error {
	for _, item := range []string{backup, backup + ".absent"} {
		if _, err := os.Lstat(item); err == nil {
			return nil
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(backup), 0o755); err != nil {
		return err
	}
	target, err := os.Readlink(path)
	if err == nil {
		return os.Symlink(target, backup)
	}
	data, err := readOriginal(path)
	if os.IsNotExist(err) {
		return config.WriteAtomic(backup+".absent", nil, 0o600)
	}
	if err != nil {
		return err
	}
	return config.WriteAtomic(backup, data, 0o600)
}

func restoreOriginal(path, backup string, mount bool) error {
	if info, err := os.Lstat(backup); err == nil {
		var result error
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(backup)
			if err != nil {
				return err
			}
			result = replaceLink(path, target)
			if mount && errors.Is(result, syscall.EBUSY) {
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(path), target)
				}
				data, err := readOriginal(target)
				if err != nil {
					return err
				}
				prior, _ := readOriginal(path)
				result = writeHostFile(path, data, prior, true)
			}
		} else {
			data, err := readOriginal(backup)
			if err != nil {
				return err
			}
			prior, _ := readOriginal(path)
			result = writeHostFile(path, data, prior, mount)
		}
		if result != nil {
			return result
		}
		return os.Remove(backup)
	} else if !os.IsNotExist(err) {
		return err
	}
	if _, err := os.Lstat(backup + ".absent"); err == nil {
		if err := replaceFile(path, nil); err != nil {
			return err
		}
		return os.Remove(backup + ".absent")
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

func replaceLink(path, target string) error {
	temp, err := os.MkdirTemp(filepath.Dir(path), ".adam-link-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	link := filepath.Join(temp, "value")
	if err := os.Symlink(target, link); err != nil {
		return err
	}
	return os.Rename(link, path)
}

func replaceFile(path string, data []byte) error {
	if data != nil {
		return config.WriteAtomic(path, data, 0o644)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func writeHostFile(path string, data, prior []byte, mount bool) error {
	err := config.WriteAtomic(path, data, 0o644)
	if !mount || !errors.Is(err, syscall.EBUSY) {
		return err
	}
	write := func(data []byte) error {
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return err
		}
		_, err = file.Write(data)
		return errors.Join(err, file.Close())
	}
	if err := write(data); err != nil {
		return errors.Join(err, write(prior))
	}
	return nil
}

func (m Manager) ipv6Enabled(ctx context.Context) bool {
	raw, err := m.Runner.Output(ctx, "sysctl", "-n", "net.ipv6.conf.all.disable_ipv6")
	return err == nil && strings.TrimSpace(string(raw)) == "0"
}

func (m Manager) IPPreference() string {
	data, _ := readOriginal(gai)
	v4, v6 := 0, 40
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "precedence" {
			continue
		}
		if weight, err := strconv.Atoi(fields[2]); err == nil {
			switch fields[1] {
			case "::ffff:0:0/96":
				v4 = weight
			case "::/0":
				v6 = weight
			}
		}
	}
	if v4 > v6 {
		return "ipv4"
	}
	return "ipv6"
}
