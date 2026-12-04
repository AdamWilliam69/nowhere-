package maintenance

import (
	"context"
	"errors"
	"fmt"
	"github.com/siyep/nowhere-/core/internal/nowhere/probe"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

type Manager struct {
	Output          io.Writer
	Control         service.Controller
	Timers          Timers
	RepairComponent func(context.Context, Component, string) error
	RepairStatus    func(Component, error)
	RepairSummary   func(healthy, failed int)
	WatchdogPassed  func(checked int)
}

type maintenanceLease struct {
	file *os.File
}

func (lease *maintenanceLease) take(ctx context.Context, wait time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	file, err := lock.Acquire(ctx, LockPath)
	if err == nil {
		lease.file = file
	}
	return err
}

func (lease *maintenanceLease) close() {
	if lease.file != nil {
		_ = lease.file.Close()
		lease.file = nil
	}
}

// The component's existing command owns its own maintenance lock while it runs.
func (m Manager) repairComponent(ctx context.Context, lease *maintenanceLease, c Component, init string) (repairErr, leaseErr error) {
	if m.RepairComponent == nil {
		return fmt.Errorf("%s has no repair command", c.Name), nil
	}
	lease.close()
	repairErr = m.RepairComponent(ctx, c, init)
	leaseErr = lease.take(ctx, 30*time.Second)
	return
}

// Repair runs independent component repairs before reconciling shared host state.
func (m Manager) Repair(ctx context.Context, only string) error {
	var lease maintenanceLease
	if err := lease.take(ctx, 30*time.Second); err != nil {
		return err
	}
	defer lease.close()
	var result error
	healthy, failed := 0, 0
	for _, c := range installedComponents(ctx) {
		if strings.HasPrefix(c.Unit, "snell-port@") || (only != "" && c.Name != only) {
			continue
		}
		fmt.Fprintf(m.Output, ">>> %s\n", c.Name)
		repair, reacquire := m.repairComponent(ctx, &lease, c, m.Control.Init)
		if m.RepairStatus != nil {
			m.RepairStatus(c, repair)
		}
		if repair != nil {
			failed++
			result = errors.Join(result, fmt.Errorf("%s repair: %w", c.Name, repair))
		} else {
			healthy++
		}
		if reacquire != nil {
			return errors.Join(result, reacquire)
		}
		if repair == nil && c.Name == "nowhere" && m.Control.Init != "none" {
			if _, err := probe.RefreshPin(ctx, m.Control.Init); err != nil {
				m.log(ctx, err.Error())
			}
		}
	}
	if only != "" && healthy+failed == 0 {
		return fmt.Errorf("%s is not installed", only)
	}
	settings, err := settings()
	if err != nil {
		return errors.Join(result, err)
	}
	result = errors.Join(result, repairPrivateModes())
	registry := ports.Collect(ports.Discover(ctx, ""))
	result = errors.Join(result, registry.Reserve())
	firewall := registry
	if only != "" {
		firewall = ports.Registry{}
		for _, entry := range registry.Entries {
			if entry.Service == only || entry.Service == "ssh" {
				firewall.Entries = append(firewall.Entries, entry)
			}
		}
	}
	result = errors.Join(result, firewall.SyncActiveFirewall(ctx))
	if err := m.Timers.Install(ctx, settings["MAINT_WATCHDOG"] != "0"); err != nil && !errors.Is(err, ErrNoScheduler) {
		result = errors.Join(result, err)
	}
	if only == "" && m.RepairSummary != nil && (result == nil || failed > 0) {
		m.RepairSummary(healthy, failed)
	} else if result == nil {
		fmt.Fprintln(m.Output, "Maintenance repair complete")
	}
	return result
}

// Watchdog restarts enabled services with bounded retries and a separate repair cooldown.
func (m Manager) Watchdog(ctx context.Context) error {
	var lease maintenanceLease
	if err := lease.take(ctx, 100*time.Millisecond); err != nil {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			return nil
		}
		return err
	}
	defer lease.close()
	active, err := WatchdogEnabled()
	if err != nil || !active || m.Control.Init == "none" {
		return err
	}
	notifier, err := LoadNotifier(NotifyPath)
	if err != nil {
		m.log(ctx, err.Error())
	}
	checked, unhealthy := 0, false
	for _, c := range installedComponents(ctx) {
		if m.Control.Control(ctx, "is-enabled", c.Unit) != nil || renewing(c) {
			continue
		}
		checked++
		if c.healthy(ctx, m.Control) == nil {
			continue
		}
		unhealthy = true
		oldPin := probe.ReadPin()
		now := time.Now()
		normal, err := spendAttempt(stamp(c.Unit, 1), now, 3)
		if err != nil {
			return err
		}
		if normal {
			m.log(ctx, "[watchdog] "+c.Unit+" unhealthy; restarting")
			_ = m.Control.Control(ctx, "reset-failed", c.Unit)
			if err := m.Control.Control(ctx, "restart", c.Unit); err == nil {
				wait, cancel := context.WithTimeout(ctx, 4*time.Second)
				err = service.WaitHealthy(wait, func() error { return c.healthy(wait, m.Control) })
				cancel()
				if err == nil {
					m.log(ctx, "[watchdog] "+c.Unit+" recovered")
					m.refreshPin(ctx, notifier, c, oldPin)
					continue
				}
			}
		}
		healKey := c.Unit
		if c.Name == "snell" {
			healKey = "snell"
		}
		allowed, err := spendAttempt(stamp(healKey, 2), now, 1)
		if err != nil {
			return err
		}
		if !allowed {
			m.log(ctx, "[watchdog] "+c.Unit+" repair cooldown is active")
			continue
		}
		m.log(ctx, "[watchdog] "+c.Unit+" attempting component repair")
		repairErr, reacquire := m.repairComponent(ctx, &lease, c, m.Control.Init)
		if reacquire != nil {
			return errors.Join(repairErr, reacquire)
		}
		if repairErr == nil && c.healthy(ctx, m.Control) == nil {
			m.log(ctx, "[watchdog] "+c.Unit+" recovered after component repair")
			m.alert(ctx, notifier, "Service Self-Healed: "+c.Unit, c.Unit+" recovered after component repair.")
			m.refreshPin(ctx, notifier, c, oldPin)
		} else {
			m.log(ctx, "[watchdog] "+c.Unit+" remains unhealthy after component repair")
			m.alert(ctx, notifier, "Service Down Alert: "+c.Unit, c.Unit+" remains unhealthy after repair.")
		}
	}
	if !unhealthy && m.WatchdogPassed != nil {
		m.WatchdogPassed(checked)
	}
	return nil
}

func renewing(c Component) bool {
	_, err := os.Stat("/run/nowhere-certbot-renewing")
	if err != nil {
		return false
	}
	return c.Name == "nowhere" || c.Name == "xray" || c.Name == "caddy"
}

func spendAttempt(path string, now time.Time, maximum int) (bool, error) {
	lines, err := Tail(path, maximum+4)
	if err != nil {
		return false, err
	}
	valid := make([]string, 0, maximum+1)
	for _, line := range lines {
		ts, err := strconv.ParseInt(strings.TrimSpace(line), 10, 64)
		if err == nil && ts <= now.Unix() && now.Unix()-ts < 1800 {
			valid = append(valid, line)
		}
	}
	if len(valid) >= maximum {
		return false, nil
	}
	valid = append(valid, strconv.FormatInt(now.Unix(), 10))
	return true, config.WriteAtomic(path, []byte(strings.Join(valid, "\n")+"\n"), 0o600)
}

func (m Manager) log(ctx context.Context, message string) {
	fmt.Fprintln(m.Output, message)
	_ = AppendEvent(ctx, LogPath, message, time.Now())
}

func (m Manager) alert(ctx context.Context, n Notifier, title, body string) {
	if err := n.Send(ctx, title, body, false); err != nil {
		m.log(ctx, err.Error())
	}
}

func (m Manager) refreshPin(ctx context.Context, n Notifier, c Component, oldPin string) {
	if c.Name != "nowhere" {
		return
	}
	if newPin, err := probe.RefreshPin(ctx, m.Control.Init); err != nil {
		m.log(ctx, err.Error())
	} else if newPin != "" && newPin != oldPin {
		m.alert(ctx, n, "Nowhere TLS Pin Changed", "Nowhere restarted and its TLS pin changed. Check "+probe.PinPath+".")
	}
}
