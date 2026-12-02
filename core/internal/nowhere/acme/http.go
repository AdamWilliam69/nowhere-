package acme

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

const renewalSentinel = "/run/nowhere-certbot-renewing"

func withHTTPPort(ctx context.Context, control service.Controller, operation func() error) (result error) {
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	lease, err := lock.Acquire(wait, "/run/adam-port80.lock")
	cancel()
	if err != nil {
		return err
	}
	defer lease.Close()

	owner := "adam-core " + strconv.FormatInt(time.Now().Unix(), 10) + "\n"
	if err := config.WriteAtomic(renewalSentinel, []byte(owner), 0o600); err != nil {
		return err
	}
	var paused []string
	defer func() {
		recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer cancel()
		for _, unit := range paused {
			result = errors.Join(result, control.Control(recovery, "start", unit))
		}
		if err := os.Remove(renewalSentinel); err != nil && !os.IsNotExist(err) {
			result = errors.Join(result, err)
		}
	}()
	used, err := ports.Listening(ctx, "", 80, "tcp")
	if err != nil {
		return err
	}
	if used && control.Init != "none" {
		registry := ports.CollectListeners(ports.Discover(ctx, ""))
		names := map[string]string{"nowhere": "nowhere", "caddy": "adam-caddy", "xray": "adam-xray"}
		for _, entry := range registry.Entries {
			unit := names[entry.Service]
			if entry.Port != 80 || entry.Proto != "tcp" || unit == "" {
				continue
			}
			if control.Control(ctx, "is-active", unit) != nil {
				continue
			}
			paused = append(paused, unit)
			if err := control.Control(ctx, "stop", unit); err != nil {
				return fmt.Errorf("free port 80 by stopping %s: %w", unit, err)
			}
		}
		used, err = ports.Listening(ctx, "", 80, "tcp")
		if err != nil {
			return err
		}
	}
	if used {
		return fmt.Errorf("port 80 is held by another listener")
	}
	return ports.HTTPChallenge(ctx, operation)
}
