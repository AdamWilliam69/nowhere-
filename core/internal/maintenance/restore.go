package maintenance

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/backup"
	"github.com/siyep/nowhere-/core/internal/fail2ban"
	"github.com/siyep/nowhere-/core/internal/nowhere/probe"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

// RestoreServiceError identifies a service that failed to reload restored configuration.
type RestoreServiceError struct {
	Component, Unit string
	Err             error
}

func (e *RestoreServiceError) Error() string {
	return fmt.Sprintf("%s restore: %v", e.Component, e.Err)
}
func (e *RestoreServiceError) Unwrap() error { return e.Err }

// Restore validates and authorizes the archive before stopping the services it affects.
func (m Manager) Restore(ctx context.Context, archive string, confirm func([]string) error) error {
	var lease maintenanceLease
	defer lease.close()
	selected := make(map[string]bool)
	wasActive := make(map[string]bool)
	wasEnabled := make(map[string]bool)
	hadUnit := make(map[string]bool)
	var stopped []string

	result := backup.RestoreValidated(archive, "/", func(names []string) error {
		if err := confirm(names); err != nil {
			return err
		}
		if err := lease.take(ctx, 30*time.Second); err != nil {
			return err
		}
		for _, name := range names {
			for _, target := range []struct{ prefix, component string }{
				{"etc/nowhere/", "nowhere"}, {"etc/snell/", "snell"},
				{"etc/adam-xray/", "xray"}, {"etc/adam-realm/", "realm"},
				{"etc/adam-caddy/", "caddy"}, {"var/lib/adam-caddy/", "caddy"},
				{"etc/adam-cloudflared/", "tunnel"}, {"etc/fail2ban/", "fail2ban"},
				{"etc/letsencrypt/", "nowhere"}, {"etc/letsencrypt/", "xray"},
				{"root/.acme.sh/", "nowhere"},
			} {
				if strings.HasPrefix(name, target.prefix) {
					selected[target.component] = true
				}
			}
		}
		if m.Control.Init == "none" {
			return nil
		}
		for _, c := range installedComponents(ctx) {
			if !selected[c.Name] {
				continue
			}
			hadUnit[c.Unit] = unitExists(c.Unit, m.Control.Init)
			wasEnabled[c.Unit] = hadUnit[c.Unit] && m.Control.Control(ctx, "is-enabled", c.Unit) == nil
			if m.Control.Control(ctx, "is-active", c.Unit) != nil {
				continue
			}
			wasActive[c.Unit] = true
			if err := m.Control.Control(ctx, "stop", c.Unit); err != nil {
				return fmt.Errorf("stop %s before restore: %w", c.Unit, err)
			}
			stopped = append(stopped, c.Unit)
		}
		return nil
	})
	if result != nil {
		recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
		defer cancel()
		for _, unit := range stopped {
			result = errors.Join(result, m.Control.Control(recovery, "start", unit))
		}
		return result
	}

	repaired := make(map[string]bool)
	for _, c := range installedComponents(ctx) {
		if !selected[c.Name] || strings.HasPrefix(c.Unit, "snell-port@") {
			continue
		}
		init := "none"
		if wasEnabled[c.Unit] || wasActive[c.Unit] || (!hadUnit[c.Unit] && m.Control.Init != "none") {
			init = m.Control.Init
		}
		if c.Name == "snell" && init == "none" {
			for unit := range wasActive {
				if strings.HasPrefix(unit, "snell-port@") {
					init = m.Control.Init
					break
				}
			}
		}
		err, lockErr := m.repairComponent(ctx, &lease, c, init)
		if err != nil {
			result = errors.Join(result, &RestoreServiceError{c.Name, c.Unit, err})
		}
		if lockErr != nil {
			return errors.Join(result, lockErr)
		}
		repaired[c.Name] = err == nil && init != "none"
		if wasActive[c.Unit] && !wasEnabled[c.Unit] && err == nil {
			if err := disableAutostart(ctx, m.Control, c.Unit); err != nil {
				result = errors.Join(result, err)
			}
		}
	}
	for _, c := range installedComponents(ctx) {
		if c.Name == "snell" && strings.HasPrefix(c.Unit, "snell-port@") &&
			hadUnit[c.Unit] && repaired["snell"] && !wasEnabled[c.Unit] {
			if err := disableAutostart(ctx, m.Control, c.Unit); err != nil {
				result = errors.Join(result, err)
			}
		}
	}
	// A failed repair must not leave a previously running service stopped.
	for _, c := range installedComponents(ctx) {
		if wasActive[c.Unit] && !repaired[c.Name] && m.Control.Control(ctx, "is-active", c.Unit) != nil {
			result = errors.Join(result, m.Control.Control(ctx, "start", c.Unit))
		}
	}
	if repaired["nowhere"] {
		if _, err := probe.RefreshPin(ctx, m.Control.Init); err != nil {
			m.log(ctx, err.Error())
		}
	}
	if selected["fail2ban"] && fail2ban.Installed() && m.Control.Init != "none" {
		manager := fail2ban.Manager{Control: m.Control}
		if err := manager.Restart(ctx); err != nil {
			result = errors.Join(result, &RestoreServiceError{"fail2ban", "fail2ban", err})
		}
	}
	return errors.Join(result, repairPrivateModes(), syncHostPorts(ctx))
}

func unitExists(unit, init string) bool {
	dir, name := "/etc/systemd/system", unit+".service"
	if init == "openrc" {
		dir, name = "/etc/init.d", unit
	} else if strings.HasPrefix(unit, "snell-port@") {
		name = "snell-port@.service"
	}
	_, err := os.Stat(filepath.Join(dir, name))
	return err == nil
}

func disableAutostart(ctx context.Context, control service.Controller, unit string) error {
	switch control.Init {
	case "systemd":
		return control.Runner.Run(ctx, "systemctl", "disable", "--", unit)
	case "openrc":
		return control.Runner.Run(ctx, "rc-update", "del", unit, "default")
	}
	return nil
}

func syncHostPorts(ctx context.Context) error {
	registry := ports.Collect(ports.Discover(ctx, ""))
	err := registry.Reserve()
	return errors.Join(err, registry.SyncActiveFirewall(ctx))
}
