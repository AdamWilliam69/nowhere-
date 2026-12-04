package maintenance

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/nowhere"
	"github.com/siyep/nowhere-/core/internal/nowhere/acme"
	"github.com/siyep/nowhere-/core/internal/nowhere/probe"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/proxy"
	"github.com/siyep/nowhere-/core/internal/realm"
	"github.com/siyep/nowhere-/core/internal/selfupdate"
	"github.com/siyep/nowhere-/core/internal/service"
	"github.com/siyep/nowhere-/core/internal/snell"
	"github.com/siyep/nowhere-/core/internal/xray"
)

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
	if kv["MAINT_SCRIPT_AUTO"] == "1" && selfupdate.ReleaseTag != "" {
		version, err := selfupdate.Update(ctx, m.Timers.Executable, "", "")
		if err != nil {
			m.log(ctx, "[daily] Adam update: "+err.Error())
		} else if version != "" {
			m.log(ctx, "[daily] Adam updated to "+version)
			if notifier, err := LoadNotifier(NotifyPath); err == nil {
				m.alert(ctx, notifier, "Adam Updated", "Updated to "+version+".")
			}
		}
	}
	for _, update := range []struct {
		name, flag string
		run        func(context.Context, service.Controller) (string, error)
	}{
		{"Nowhere", "MAINT_NOWHERE_AUTO", nowhere.AutoUpdate},
		{"Snell", "", func(ctx context.Context, control service.Controller) (string, error) {
			control.Runner.Out = m.Output
			return snell.AutoUpdate(ctx, control)
		}},
		{"Xray", "", xray.AutoUpdate},
		{"Realm", "MAINT_REALM_AUTO", realm.AutoUpdate},
		{"Caddy", "MAINT_CADDY_AUTO", proxy.AutoUpdateCaddy},
		{"Cloudflare Tunnel", "MAINT_CF_TUNNEL_AUTO", proxy.AutoUpdateTunnel},
	} {
		if update.flag != "" && kv[update.flag] != "1" {
			continue
		}
		nw := Component{Name: "nowhere", Unit: "nowhere"}
		oldPin := ""
		if update.flag == "MAINT_NOWHERE_AUTO" {
			if renewing(nw) {
				continue
			}
			oldPin = probe.ReadPin()
		}
		version, err := update.run(ctx, m.Control)
		switch {
		case err != nil:
			m.log(ctx, "[daily] "+update.name+" update: "+err.Error())
			if errors.Is(err, service.ErrRolledBack) {
				if notifier, err := LoadNotifier(NotifyPath); err == nil {
					m.alert(ctx, notifier, update.name+" Auto-Rollback", "The previous binary was restored after a failed scheduled update.")
				}
			}
		case version != "":
			m.log(ctx, "[daily] "+update.name+" updated to "+version)
		}
		if update.flag == "MAINT_NOWHERE_AUTO" && (version != "" || errors.Is(err, service.ErrRolledBack)) {
			if notifier, err := LoadNotifier(NotifyPath); err == nil {
				m.refreshPin(ctx, notifier, nw, oldPin)
			}
		}
	}
	if err := xray.Daily(ctx, m.Control); err != nil {
		m.log(ctx, "[daily] Xray reconciliation: "+err.Error())
	}
	if hasComponent(Component{Name: "nowhere", Unit: "nowhere", binary: "/usr/local/bin/nowhere"}) {
		if err := acme.RenewPortalIfDue(ctx, m.Control); err != nil {
			m.log(ctx, "[daily] Nowhere certificate renewal: "+err.Error())
		}
		if err := cert.SyncNowhere(ctx, "/etc/nowhere", m.Control); err != nil {
			m.log(ctx, "[daily] Nowhere certificate sync: "+err.Error())
		}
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
			oldPin = probe.ReadPin()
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
