package maintenance

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/service"
)

const (
	StatePath     = config.MaintenancePath
	LockPath      = "/run/adam-maintain.lock"
	cronFile      = "/etc/cron.d/adam-maintain"
	alpineCrontab = "/etc/crontabs/root"
	cronBegin     = "# BEGIN ADAM MAINTENANCE"
	cronEnd       = "# END ADAM MAINTENANCE"
)

var ErrNoScheduler = errors.New("no maintenance scheduler is installed")

type Timers struct {
	Init       string
	Executable string
	Runner     execx.Runner
	ReportCron func(string)
}

func WatchdogEnabled() (bool, error) {
	values, err := config.ParseSafeEnvFile(StatePath, nil)
	if os.IsNotExist(err) {
		return true, nil
	}
	return values["MAINT_WATCHDOG"] != "0", err
}

func (t Timers) Install(ctx context.Context, watchdog bool) error {
	path := t.Executable
	if !filepath.IsAbs(path) || strings.ContainsAny(path, "\x00\n\r") {
		return fmt.Errorf("invalid executable path for maintenance timers")
	}
	if t.Init != "systemd" {
		return t.installCron(watchdog)
	}

	command := `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "$", "$$").Replace(path) + `"`
	for _, spec := range []struct {
		name, action, period, timeout string
	}{
		{"adam-watchdog", "watchdog", "OnBootSec=3min\nOnUnitActiveSec=5min\nAccuracySec=30s", "5min"},
		{"adam-maintain", "maintain", "OnCalendar=*-*-* 04:00:00\nRandomizedDelaySec=2h\nPersistent=true", "30min"},
	} {
		serviceUnit := fmt.Sprintf("[Unit]\nDescription=Adam %s\nAfter=network-online.target\n\n[Service]\nType=oneshot\nExecStart=%s %s\nTimeoutStartSec=%s\n", spec.action, command, spec.action, spec.timeout)
		timerUnit := fmt.Sprintf("[Unit]\nDescription=Adam %s timer\n\n[Timer]\n%s\n\n[Install]\nWantedBy=timers.target\n", spec.action, spec.period)
		if err := writeSchedule("/etc/systemd/system/"+spec.name+".service", serviceUnit); err != nil {
			return err
		}
		if err := writeSchedule("/etc/systemd/system/"+spec.name+".timer", timerUnit); err != nil {
			return err
		}
	}
	if err := t.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := t.Runner.Run(ctx, "systemctl", "enable", "--now", "--", "adam-maintain.timer"); err != nil {
		return err
	}
	action := "disable"
	if watchdog {
		action = "enable"
	}
	if err := t.Runner.Run(ctx, "systemctl", action, "--now", "--", "adam-watchdog.timer"); err != nil {
		return err
	}
	if err := clearCron(); err != nil {
		return err
	}
	const legacySnellTimer = "adam-snell-update.timer"
	state, err := t.Runner.Output(ctx, "systemctl", "show", "--property=LoadState", "--value", "--", legacySnellTimer)
	if err != nil || strings.TrimSpace(string(state)) != "not-found" {
		_ = t.Runner.Run(ctx, "systemctl", "disable", "--now", "--", legacySnellTimer)
	}
	return nil
}

func (t Timers) Remove(ctx context.Context) error {
	if err := clearCron(); err != nil {
		return err
	}
	control := service.Controller{Init: t.Init, Runner: t.Runner}
	for _, unit := range []string{"adam-watchdog", "adam-maintain", "adam-snell-update"} {
		path := "/etc/systemd/system/" + unit
		if t.Init == "systemd" {
			if _, err := os.Lstat(path + ".timer"); err == nil {
				if err := control.Control(ctx, "disable", unit+".timer"); err != nil {
					return err
				}
			}
			if control.Control(ctx, "is-active", unit+".service") == nil {
				if err := control.Control(ctx, "stop", unit+".service"); err != nil {
					return err
				}
			}
		}
		for _, file := range []string{path + ".timer", path + ".service", "/etc/systemd/system/timers.target.wants/" + unit + ".timer"} {
			if err := removeIfPresent(file); err != nil {
				return err
			}
		}
	}
	if t.Init == "systemd" {
		return t.Runner.Run(ctx, "systemctl", "daemon-reload")
	}
	return nil
}

func (t Timers) installCron(watchdog bool) error {
	if strings.ContainsAny(t.Executable, "%\n\r") {
		return fmt.Errorf("unsupported executable path for cron")
	}
	command := "'" + strings.ReplaceAll(t.Executable, "'", "'\\''") + "'"
	if st, err := os.Stat(filepath.Dir(alpineCrontab)); err == nil && st.IsDir() {
		entries := cronEntries(command, "", watchdog)
		if err := editAlpineCron(entries); err != nil {
			return err
		}
		if err := removeIfPresent(cronFile); err != nil {
			return err
		}
		if t.ReportCron != nil {
			t.ReportCron(alpineCrontab)
		}
		return nil
	}
	if st, err := os.Stat(filepath.Dir(cronFile)); err == nil && st.IsDir() {
		const header = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
		if err := writeSchedule(cronFile, header+cronEntries(command, "root ", watchdog)); err != nil {
			return err
		}
		if t.ReportCron != nil {
			t.ReportCron(cronFile)
		}
		return nil
	}
	return ErrNoScheduler
}

func cronEntries(command, username string, watchdog bool) string {
	var contents string
	if watchdog {
		contents = "*/5 * * * * " + username + command + " watchdog --scheduled\n"
	}
	return contents + "0 4 * * * " + username + command + " maintain --scheduled\n"
}

func clearCron() error {
	if err := removeIfPresent(cronFile); err != nil {
		return err
	}
	return editAlpineCron("")
}

// editAlpineCron preserves tasks outside the manager's marked block.
func editAlpineCron(entries string) error {
	info, err := os.Lstat(alpineCrontab)
	var original string
	mode := os.FileMode(0o600)
	if err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("root crontab is not a regular file")
		}
		data, err := os.ReadFile(alpineCrontab)
		if err != nil {
			return err
		}
		original = string(data)
		mode = info.Mode().Perm()
	} else if !os.IsNotExist(err) {
		return err
	}
	var lines []string
	block := false
	for line := range strings.SplitSeq(strings.TrimSuffix(original, "\n"), "\n") {
		switch line {
		case cronBegin:
			block = true
		case cronEnd:
			block = false
		default:
			if !block {
				lines = append(lines, line)
			}
		}
	}
	if block {
		return fmt.Errorf("unterminated maintenance block in root crontab")
	}
	clean := strings.Join(lines, "\n")
	if entries != "" {
		if clean != "" {
			clean += "\n"
		}
		clean += cronBegin + "\n" + entries + cronEnd
	}
	if clean != "" {
		clean += "\n"
	}
	if clean == original {
		return nil
	}
	return config.WriteAtomic(alpineCrontab, []byte(clean), mode)
}

func writeSchedule(path, contents string) error {
	info, err := os.Lstat(path)
	if err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("schedule path is not a regular file: %s", path)
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return config.WriteAtomic(path, []byte(contents), 0o644)
}

func removeIfPresent(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
