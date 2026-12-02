package maintenance

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/xray"
)

// ErrLegacyDaily identifies scheduled operations still implemented by protocol modules.
var ErrLegacyDaily = errors.New("daily maintenance requires a legacy component operation")

func (m Manager) Daily(ctx context.Context) error {
	var lease maintenanceLease
	if err := lease.take(ctx, 5*time.Minute); err != nil {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			return nil
		}
		return err
	}
	defer lease.close()
	kv, err := settings()
	if err != nil {
		return err
	}
	if legacyDaily(kv) {
		return ErrLegacyDaily
	}
	if err := xray.Daily(ctx, m.Control); err != nil {
		m.log(ctx, "[daily] Xray reconciliation: "+err.Error())
	}
	if err := cert.SyncNowhere(ctx, "/etc/nowhere", m.Control); err != nil {
		m.log(ctx, "[daily] Nowhere certificate sync: "+err.Error())
	}
	if err := CheckCertificates(ctx, m.Output, ""); err != nil {
		m.log(ctx, "[daily] Certificate checks: "+err.Error())
	}
	registry := ports.Collect(ports.Discover(ctx, ""))
	if err := registry.Reserve(); err != nil {
		m.log(ctx, "[daily] Reserved ports: "+err.Error())
	}
	if kv["MAINT_DAILY_RESTART"] != "1" || m.Control.Init == "none" {
		return nil
	}
	notifier, err := LoadNotifier(NotifyPath)
	if err != nil {
		m.log(ctx, err.Error())
	}
	for _, c := range installedComponents(ctx) {
		if renewing(c) || m.Control.Control(ctx, "is-active", c.Unit) != nil {
			continue
		}
		oldPin := ""
		if c.Name == "nowhere" {
			oldPin = readPin()
		}
		if err := m.Control.Control(ctx, "restart", c.Unit); err != nil {
			m.log(ctx, fmt.Sprintf("[daily] %s restart failed: %v", c.Unit, err))
			m.alert(ctx, notifier, "Daily Restart Failed: "+c.Unit, "The service did not restart.")
			continue
		}
		m.log(ctx, "[daily] "+c.Unit+" restarted")
		m.refreshPin(ctx, notifier, c, oldPin)
	}
	return nil
}

func legacyDaily(settings map[string]string) bool {
	for _, flag := range []string{
		"MAINT_SCRIPT_AUTO", "MAINT_NOWHERE_AUTO", "MAINT_REALM_AUTO",
		"MAINT_CADDY_AUTO", "MAINT_CF_TUNNEL_AUTO",
	} {
		if settings[flag] == "1" {
			return true
		}
	}
	snell, _ := config.ParseSafeEnvFile("/etc/snell/adam-snell.env", nil)
	if snell["SNELL_AUTO_UPDATE"] == "1" {
		return true
	}
	xrayState, _ := config.ParseSafeEnvFile(xray.StatePath, nil)
	return xrayState["XRAY_AUTO_UPDATE"] == "1" && xrayState["XRAY_CHANNEL"] != "pin"
}
