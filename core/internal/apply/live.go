package apply

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/maintenance"
	"github.com/siyep/nowhere-/core/internal/nowhere"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
	"github.com/siyep/nowhere-/core/internal/snell"
)

func live(ctx context.Context, ctl service.Controller, paths TargetPaths, kv map[string]string) error {
	adam, err := os.Executable()
	if err != nil {
		return err
	}
	if kv["APPLY_NOWHERE_ENABLE"] == "1" {
		values := portalValues(kv)
		if old, err := nowhere.Settings("portal"); err == nil && values["SHARED_KEY_VALUE"] == "" {
			values["SHARED_KEY_VALUE"] = old["SHARED_KEY_VALUE"]
			if !config.IsValidKey(values["SHARED_KEY_VALUE"]) {
				return fmt.Errorf("current Nowhere key is invalid, supply APPLY_NOWHERE_KEY explicitly")
			}
		} else if err != nil && !os.IsNotExist(err) {
			return err
		}
		_, err := nowhere.InstallLocked(ctx, ctl, nowhere.InstallOptions{Adam: adam, Role: "portal", Values: values})
		if err != nil {
			return fmt.Errorf("Nowhere apply: %w", err)
		}
	}
	if kv["APPLY_SNELL_ENABLE"] == "1" {
		port, _ := parsePort(kv["APPLY_SNELL_PORT"])
		settings := snell.Config{Port: port, PSK: kv["APPLY_SNELL_PSK"], Mode: def(kv["APPLY_SNELL_MODE"], "default"), DNS: def(kv["APPLY_SNELL_DNS_PREF"], "default")}
		if err := snell.ApplyLocked(ctx, ctl, settings); err != nil {
			return fmt.Errorf("Snell apply: %w", err)
		}
	}
	if err := saveMaintenance(ctx, ctl, adam, kv); err != nil {
		return fmt.Errorf("maintenance apply: %w", err)
	}
	if lang := kv["APPLY_LANG"]; lang != "" {
		if _, err := i18n.SetLang(i18n.DefaultLangFile, lang); err != nil {
			return err
		}
	}
	if kv["APPLY_FIREWALL_SYNC"] == "1" {
		backend := paths.FirewallBackend
		if backend == "" {
			backend = service.DetectFirewall()
		}
		registry := paths.portRegistry()
		if err := registry.Sync(ctx, backend); err != nil {
			return fmt.Errorf("managed firewall sync: %w", err)
		}
	} else if kv["APPLY_NOWHERE_ENABLE"] == "1" {
		if err := ports.Collect(ports.Discover(ctx, "")).Reserve(); err != nil {
			return err
		}
	}
	return nil
}

func saveMaintenance(ctx context.Context, ctl service.Controller, adam string, kv map[string]string) error {
	changes := make(map[string]string)
	for _, key := range []string{"MAINT_WATCHDOG", "MAINT_SCRIPT_AUTO", "MAINT_DAILY_RESTART"} {
		if next := kv["APPLY_"+key]; next != "" {
			changes[key] = next
		}
	}
	if len(changes) == 0 && (ctl.Init == "none" || kv["APPLY_NOWHERE_ENABLE"] != "1" && kv["APPLY_SNELL_ENABLE"] != "1") {
		return nil
	}
	original, err := config.ParseSafeEnvFile(maintenance.StatePath, nil)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	next := make(map[string]string, len(original)+len(changes))
	for key, value := range original {
		next[key] = value
	}
	for key, value := range changes {
		next[key] = value
	}
	if ctl.Init != "none" {
		timers := maintenance.Timers{Init: ctl.Init, Executable: adam, Runner: ctl.Runner}
		if err := timers.Install(ctx, next["MAINT_WATCHDOG"] != "0"); err != nil && !(len(changes) == 0 && errors.Is(err, maintenance.ErrNoScheduler)) {
			restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
			defer cancel()
			return errors.Join(err, timers.Install(restore, original["MAINT_WATCHDOG"] != "0"))
		}
	}
	if len(changes) == 0 {
		return nil
	}
	return config.WriteSafeEnvAtomic(maintenance.StatePath, next, 0o755, 0o600)
}

func acquire(ctx context.Context) (*os.File, error) {
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return lock.Acquire(wait, maintenance.LockPath)
}

func portalValues(kv map[string]string) map[string]string {
	port, _ := parsePort(def(kv["APPLY_NOWHERE_PORT"], "443"))
	return map[string]string{
		"DOMAIN_VALUE": kv["APPLY_NOWHERE_DOMAIN"], "PUBLIC_HOST_VALUE": def(kv["APPLY_NOWHERE_PUBLIC_HOST"], kv["APPLY_NOWHERE_DOMAIN"]),
		"PORT_VALUE": strconv.Itoa(port), "TCP_PORT_VALUE": strconv.Itoa(port), "UDP_PORT_VALUE": strconv.Itoa(port),
		"PORT_MODE_VALUE": "same", "LISTEN_HOST_VALUE": "", "TCP_FAMILY_VALUE": "", "UDP_FAMILY_VALUE": "",
		"NET_VALUE": def(kv["APPLY_NOWHERE_NET"], "mix"), "TLS_MODE_VALUE": def(kv["APPLY_NOWHERE_TLS_MODE"], "1"),
		"CERT_METHOD_VALUE": def(kv["APPLY_NOWHERE_CERT_METHOD"], "manual"), "CERT_EMAIL_VALUE": kv["APPLY_NOWHERE_EMAIL"],
		"DNS_API_VALUE": kv["APPLY_NOWHERE_DNS_API"], "CRT_VALUE": kv["APPLY_NOWHERE_CRT"], "KEY_PEM_VALUE": kv["APPLY_NOWHERE_KEY_PEM"],
		"SHARED_KEY_VALUE": kv["APPLY_NOWHERE_KEY"], "OUT_TYPE_VALUE": def(kv["APPLY_NOWHERE_OUT_TYPE"], "direct"),
		"SOCKS_VALUE": "none", "MORPH_VALUE": def(kv["APPLY_NOWHERE_MORPH"], "1"), "MORPH_GRADE_VALUE": def(kv["APPLY_NOWHERE_MORPH_GRADE"], "full"),
		"MORPH_CIPHER_VALUE": def(kv["APPLY_NOWHERE_MORPH_CIPHER"], "chacha"), "MORPH_TCP_PRELUDE_VALUE": "fade", "MORPH_UDP_PRELUDE_VALUE": "fade",
		"HANDSHAKE_TIMEOUT_VALUE": "auto", "DIAL_MODE_VALUE": "single", "DIAL_VALUE": "auto", "DIAL4_VALUE": "auto", "DIAL6_VALUE": "auto",
		"RATE_VALUE": "0", "ETAR_VALUE": "0", "GENERATE_VECTOR_VALUE": "0", "GENERATE_EGRESS_VALUE": "0",
		"VECTOR_CARRIER_VALUE": "tcp", "VECTOR_SOCKS_VALUE": "127.0.0.1:1080", "EGRESS_CARRIER_VALUE": "udp",
		"EGRESS_DIAL_MODE_VALUE": "single", "EGRESS_DIAL_VALUE": "auto", "EGRESS_DIAL4_VALUE": "auto", "EGRESS_DIAL6_VALUE": "auto",
	}
}
