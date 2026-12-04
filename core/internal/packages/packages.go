// Package packages runs distribution package managers with literal arguments.
package packages

import (
	"context"
	"fmt"
	"regexp"
	"slices"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/service"
)

var packageName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+_-]*$`)

type Manager struct {
	Distro        string
	Name          string
	Runner        execx.Runner
	Progress      func(string, ...any)
	SkipAPTUpdate bool
}

func (m Manager) Install(ctx context.Context, names ...string) error {
	return m.change(ctx, "install", names)
}

func (m Manager) Upgrade(ctx context.Context, names ...string) error {
	return m.change(ctx, "upgrade", names)
}

func (m Manager) Remove(ctx context.Context, names ...string) error {
	return m.change(ctx, "remove", names)
}

func (m Manager) change(ctx context.Context, action string, names []string) error {
	for _, name := range names {
		if !packageName.MatchString(name) {
			return fmt.Errorf("invalid package name %q", name)
		}
	}
	if len(names) == 0 {
		return nil
	}
	runner := m.Runner
	switch m.Name {
	case "apt":
		packageArgs := []string{action, "-y", "-qq"}
		if action == "install" || action == "upgrade" {
			if !m.SkipAPTUpdate {
				if err := runner.Run(ctx, "apt-get", "update", "-qq"); err != nil && m.Progress != nil {
					m.Progress("apt-get update 失败，继续尝试安装")
				}
			}
			packageArgs[0] = "install"
			if action == "upgrade" {
				packageArgs = append(packageArgs, "--only-upgrade")
			}
		}
		runner.Env = slices.Concat(runner.Env, []string{"DEBIAN_FRONTEND=noninteractive"})
		return runner.Run(ctx, "apt-get", append(packageArgs, names...)...)
	case "dnf", "yum":
		if action == "install" && slices.ContainsFunc(names, func(name string) bool {
			return slices.Contains([]string{"certbot", "fail2ban", "ufw", "qrencode"}, name)
		}) {
			_ = service.EnsureEPEL(ctx, m.Distro, m.Name, runner)
		}
		return runner.Run(ctx, m.Name, append([]string{action, "-y", "-q"}, names...)...)
	case "apk":
		var args []string
		switch action {
		case "install":
			args = []string{"add", "--no-cache", "-q"}
		case "upgrade":
			args = []string{"upgrade"}
		case "remove":
			args = []string{"del"}
		}
		return runner.Run(ctx, "apk", append(args, names...)...)
	default:
		return fmt.Errorf("no supported package manager detected")
	}
}
