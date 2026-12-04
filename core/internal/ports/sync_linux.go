package ports

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
)

const (
	ReservedPortsFile = "/etc/sysctl.d/99-adam-reserved-ports.conf"
	reservedPortsProc = "/proc/sys/net/ipv4/ip_local_reserved_ports"
)

// Sync applies the SSH-first firewall plan and updates managed kernel reservations.
// The caller holds the maintenance lock while collecting and applying the registry.
func (r Registry) Sync(ctx context.Context, backend string) error {
	if err := r.SyncFirewall(ctx, backend); err != nil {
		return err
	}
	return r.Reserve()
}

// SyncFirewall applies the SSH-first plan without touching kernel reservations.
func (r Registry) SyncFirewall(ctx context.Context, backend string) error {
	commands, err := r.BuildSyncCommands(backend)
	if err != nil {
		return err
	}
	var allowed []ufwRule
	if backend == "ufw" {
		showCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		out, err := (execx.Runner{}).Output(showCtx, "ufw", "show", "added")
		cancel()
		if err == nil {
			allowed = parseUFWAdded(string(out))
		}
	}
	runner := execx.Runner{Err: os.Stderr}
	for _, argv := range commands {
		if backend == "ufw" {
			port, proto, _ := ParseSpec(argv[2])
			if slices.ContainsFunc(allowed, func(rule ufwRule) bool { return rule.allows(port, proto) }) {
				continue
			}
		}
		commandCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := runner.Run(commandCtx, argv[0], argv[1:]...)
		cancel()
		if err != nil {
			return fmt.Errorf("%s: %w", strings.Join(argv, " "), err)
		}
	}
	return nil
}

// SyncActiveFirewall syncs the registry's firewall rules to every firewall
// backend that is actually active on this host: ufw when `ufw status`
// reports active, and firewalld when `firewall-cmd --state` reports
// running. A backend that is installed but inactive is left alone, so a
// host that migrated from ufw to firewalld (or vice versa) does not get
// rules written to the wrong backend.
func (r Registry) SyncActiveFirewall(ctx context.Context) error {
	var err error
	ufw, firewalld := ActiveFirewallBackends(ctx)
	if ufw {
		err = errors.Join(err, r.SyncFirewall(ctx, "ufw"))
	}
	if firewalld {
		err = errors.Join(err, r.SyncFirewall(ctx, "firewalld"))
	}
	return err
}

// ActiveFirewallBackends checks for running supported backends without writing rules.
func ActiveFirewallBackends(ctx context.Context) (ufw, firewalld bool) {
	runner := execx.Runner{Env: []string{"LC_ALL=C"}}
	status, ufwErr := runner.Output(ctx, "ufw", "status")
	state, firewalldErr := runner.Output(ctx, "firewall-cmd", "--state")
	return ufwErr == nil && strings.Contains(string(status), "Status: active"),
		firewalldErr == nil && strings.TrimSpace(string(state)) == "running"
}

// Reserve writes the persisted set and safely adds it to the live kernel set.
func (r Registry) Reserve() error {
	csv, err := r.WriteReservedPorts(ReservedPortsFile)
	if err != nil || csv == "" {
		return err
	}
	return reserveKernel(reservedPortsProc, csv)
}

// KernelReservations reports active reservations when the kernel allows managing them.
func KernelReservations() (func(int) bool, error) {
	data, err := os.ReadFile(reservedPortsProc)
	if err != nil {
		return nil, err
	}
	if err := syscall.Access(reservedPortsProc, 2); err != nil {
		return nil, err
	}
	active, err := mergeRanges(strings.TrimSpace(string(data)), "")
	if err != nil {
		return nil, err
	}
	return func(port int) bool {
		merged, err := mergeRanges(active, strconv.Itoa(port))
		return err == nil && active == merged
	}, nil
}

// WriteReservedPorts persists only the manager's non-SSH port reservations.
func (r Registry) WriteReservedPorts(path string) (string, error) {
	seen := make(map[int]bool)
	var ports []int
	for _, entry := range r.Entries {
		if entry.Service != "ssh" && entry.Port >= 1 && entry.Port <= 65535 && !seen[entry.Port] {
			ports = append(ports, entry.Port)
			seen[entry.Port] = true
		}
	}
	if len(ports) == 0 {
		err := os.Remove(path)
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		return "", err
	}
	slices.Sort(ports)
	parts := make([]string, len(ports))
	for i, port := range ports {
		parts[i] = strconv.Itoa(port)
	}
	csv := strings.Join(parts, ",")

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".reserved-ports-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, err := fmt.Fprintf(tmp, "# Managed by Adam Unified Port Registry\nnet.ipv4.ip_local_reserved_ports = %s\n", csv); err != nil {
		return "", err
	}
	if err := tmp.Chmod(0o644); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	return csv, os.Rename(tmp.Name(), path)
}

func reserveKernel(path, managed string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, os.ErrPermission) {
			return nil
		}
		return err
	}
	merged, err := mergeRanges(strings.TrimSpace(string(raw)), managed)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EROFS) {
			// Containers can persist configuration even when the sysctl is read-only.
			return nil
		}
		return err
	}
	_, err = fmt.Fprintln(file, merged)
	return errors.Join(err, file.Close())
}

func mergeRanges(current, managed string) (string, error) {
	type interval struct{ lo, hi int }
	var ranges []interval
	for _, list := range []string{current, managed} {
		if list == "" {
			continue
		}
		for item := range strings.SplitSeq(list, ",") {
			low, high, span := strings.Cut(item, "-")
			lo, hi := portNumber(low), portNumber(low)
			if span {
				hi = portNumber(high)
			}
			if lo == 0 || hi < lo {
				return "", fmt.Errorf("invalid reserved port range %q", item)
			}
			ranges = append(ranges, interval{lo, hi})
		}
	}
	slices.SortFunc(ranges, func(a, b interval) int { return a.lo - b.lo })
	var merged []interval
	for _, next := range ranges {
		if size := len(merged); size != 0 && next.lo <= merged[size-1].hi+1 {
			merged[size-1].hi = max(merged[size-1].hi, next.hi)
		} else {
			merged = append(merged, next)
		}
	}
	fields := make([]string, 0, len(merged))
	for _, span := range merged {
		field := strconv.Itoa(span.lo)
		if span.hi > span.lo {
			field += "-" + strconv.Itoa(span.hi)
		}
		fields = append(fields, field)
	}
	return strings.Join(fields, ","), nil
}

// ParseSpec parses a numeric TCP or UDP port without interpreting partial input.
func ParseSpec(spec string) (int, string, error) {
	number, proto, found := strings.Cut(spec, "/")
	if !found {
		proto = "tcp"
	}
	if port := portNumber(number); port != 0 && (proto == "tcp" || proto == "udp") {
		return port, proto, nil
	}
	return 0, "", fmt.Errorf("invalid port specification %q; expected a port from 1-65535 and tcp or udp", spec)
}
