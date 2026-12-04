package service

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
)

var serviceName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9@._-]*$`)

type Controller struct {
	Init     string
	Runner   execx.Runner
	Progress func(string, ...any)
}

func (c Controller) Report(label string, details ...any) {
	if c.Progress != nil {
		c.Progress(label, details...)
	}
}

// Control performs one service action through the detected init system.
func (c Controller) Control(ctx context.Context, action, name string) error {
	if !serviceName.MatchString(name) {
		return fmt.Errorf("invalid service name %q", name)
	}
	if !slices.Contains([]string{"is-active", "is-enabled", "enable", "disable", "start", "stop", "restart", "reload", "reset-failed"}, action) {
		return fmt.Errorf("unknown service action %q", action)
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	switch c.Init {
	case "systemd":
		args := []string{action}
		switch action {
		case "is-active", "is-enabled":
			args = append(args, "--quiet")
		case "disable":
			args = append(args, "--now")
		case "reload":
			args[0] = "reload-or-restart"
		}
		return c.Runner.Run(ctx, "systemctl", append(args, "--", name)...)
	case "openrc":
		switch action {
		case "is-active":
			action = "status"
		case "is-enabled":
			output, err := c.Runner.Output(ctx, "rc-update", "show", "default")
			if err != nil {
				return err
			}
			for line := range strings.SplitSeq(string(output), "\n") {
				fields := strings.Fields(line)
				if len(fields) > 0 && fields[0] == name {
					return nil
				}
			}
			return fmt.Errorf("service %s is disabled", name)
		case "enable":
			return c.Runner.Run(ctx, "rc-update", "add", name, "default")
		case "disable":
			// Disable even if a stopped service returns an error to 'stop'.
			_ = c.Runner.Run(ctx, "rc-service", name, "stop")
			return c.Runner.Run(ctx, "rc-update", "del", name, "default")
		case "reset-failed":
			action = "zap"
		case "reload":
			if err := c.Runner.Run(ctx, "rc-service", name, "reload"); err == nil {
				return nil
			}
			action = "restart"
		}
		return c.Runner.Run(ctx, "rc-service", name, action)
	case "none":
		if slices.Contains([]string{"stop", "disable", "reset-failed"}, action) {
			return nil
		}
		return fmt.Errorf("no init system for %s %s", action, name)
	default:
		return fmt.Errorf("unsupported init system %q", c.Init)
	}
}

// EnsureEPEL installs the repository package when needed on RPM-based hosts.
func EnsureEPEL(ctx context.Context, distro, packageManager string, runner execx.Runner) error {
	if distro != "rhel" || (packageManager != "dnf" && packageManager != "yum") {
		return nil
	}
	err := runner.Run(ctx, "rpm", "-q", "epel-release")
	if err == nil {
		return nil
	}
	if code, ok := execx.ExitCode(err); !ok || code != 1 {
		return fmt.Errorf("check epel-release: %w", err)
	}
	return runner.Run(ctx, packageManager, "install", "-y", "-q", "epel-release")
}

// WaitHealthy waits between health probes until a check succeeds or the deadline expires.
func WaitHealthy(ctx context.Context, probe func() error) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := probe()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), err)
		case <-ticker.C:
		}
	}
}
