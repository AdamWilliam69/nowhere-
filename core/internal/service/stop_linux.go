package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// StopManaged disables a managed unit and verifies the daemon exited before its
// unit or executable can be removed. OpenRC's launcher may have exec'd into a
// different executable, so its stop command is not authoritative.
func (c Controller) StopManaged(ctx context.Context, executable string, units ...string) error {
	for _, unit := range units {
		if !serviceName.MatchString(unit) {
			return fmt.Errorf("invalid service name %q", unit)
		}
	}
	executable, err := managedExecutablePath(executable)
	if err != nil {
		return err
	}
	tracked, err := managedPIDs(units)
	if err != nil {
		return err
	}
	processes, err := managedProcesses(executable, tracked)
	if err != nil {
		return err
	}
	var stopErr error
	var failedStops []string
	for _, unit := range units {
		if len(processes) == 0 && !managedUnitExists(c.Init, unit) {
			continue
		}
		switch c.Init {
		case "systemd":
			if c.Control(ctx, "is-active", unit) == nil || c.Control(ctx, "is-enabled", unit) == nil {
				if err := c.Control(ctx, "disable", unit); err != nil {
					return fmt.Errorf("stop and disable %s: %w", unit, err)
				}
			}
		case "openrc":
			if c.Control(ctx, "is-active", unit) == nil {
				if err := c.Control(ctx, "stop", unit); err != nil {
					stopErr = errors.Join(stopErr, fmt.Errorf("stop %s: %w", unit, err))
					failedStops = append(failedStops, unit)
				}
			}
			if c.Control(ctx, "is-enabled", unit) == nil {
				if err := c.Runner.Run(ctx, "rc-update", "del", unit, "default"); err != nil {
					return errors.Join(stopErr, fmt.Errorf("disable %s: %w", unit, err))
				}
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	remaining, err := managedProcesses(executable, tracked)
	if err != nil {
		return errors.Join(stopErr, err)
	}
	if stopErr != nil {
		if len(processes) == 0 {
			return stopErr
		}
		if c.Runner.Err != nil {
			fmt.Fprintln(c.Runner.Err, stopErr, "— verifying and stopping managed PIDs directly")
		}
	}
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		if len(remaining) == 0 {
			break
		}
		for _, pid := range remaining {
			if err := signalManaged(pid, executable, sig); err != nil {
				return errors.Join(stopErr, err)
			}
		}
		wait, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := WaitHealthy(wait, func() error {
			var probeErr error
			remaining, probeErr = managedProcesses(executable, tracked)
			if probeErr != nil {
				return probeErr
			}
			if len(remaining) != 0 {
				return fmt.Errorf("%s still running (PIDs %v)", executable, remaining)
			}
			return nil
		})
		cancel()
		if err == nil {
			break
		}
		if sig == syscall.SIGKILL || ctx.Err() != nil {
			return errors.Join(stopErr, err)
		}
	}
	for _, unit := range failedStops {
		if err := c.Control(ctx, "reset-failed", unit); err != nil {
			return fmt.Errorf("clear OpenRC state for %s: %w", unit, err)
		}
	}
	for _, unit := range units {
		path := pidFile(unit)
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			continue
		} else if err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// procfs reports the resolved parent directory. Never follow a symlink at the
// executable itself, which could point at a program Adam does not own.
func managedExecutablePath(path string) (string, error) {
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if os.IsNotExist(err) {
		return filepath.Clean(path), nil
	}
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, filepath.Base(path)), nil
}

func managedUnitExists(init, unit string) bool {
	path := "/etc/init.d/" + unit
	if init == "systemd" {
		path = "/etc/systemd/system/" + unit + ".service"
		if n, _, ok := strings.Cut(unit, "@"); ok {
			if _, err := os.Lstat("/etc/systemd/system/" + n + "@.service"); err == nil {
				return true
			}
		}
	}
	_, err := os.Lstat(path)
	return err == nil
}

func pidFile(unit string) string { return filepath.Join("/run", unit+".pid") }

func managedPIDs(units []string) (map[int]bool, error) {
	tracked := make(map[int]bool)
	for _, unit := range units {
		path := pidFile(unit)
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Size() > 32 {
			return nil, fmt.Errorf("invalid managed PID file %s", path)
		}
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && pid > 1 {
			tracked[pid] = true
		}
	}
	return tracked, nil
}

func managedProcesses(executable string, tracked map[int]bool) ([]int, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var pids []int
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 || pid == os.Getpid() {
			continue
		}
		matches, err := managedExecutable(pid, executable, tracked[pid])
		if err != nil {
			return nil, err
		}
		if matches {
			if pid == 1 {
				return nil, fmt.Errorf("%s is running as PID 1; stop it through its host init first", executable)
			}
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

func managedExecutable(pid int, executable string, fromPIDFile bool) (bool, error) {
	dir := filepath.Join("/proc", strconv.Itoa(pid))
	link, err := os.Readlink(filepath.Join(dir, "exe"))
	if errors.Is(err, os.ErrPermission) {
		// Restricted procfs may hide some executables. A potential managed
		// daemon must be identified before it is safe to report success.
		comm, readErr := os.ReadFile(filepath.Join(dir, "comm"))
		name := filepath.Base(executable)
		if fromPIDFile || readErr == nil && strings.TrimSpace(string(comm)) == name[:min(len(name), 15)] {
			return false, fmt.Errorf("cannot verify executable for PID %d: %w", pid, err)
		}
		return false, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return strings.TrimSuffix(link, " (deleted)") == executable, err
}

func signalManaged(pid int, executable string, sig syscall.Signal) error {
	// On modern Linux FindProcess pins the PID with a pidfd. Identify the
	// executable after obtaining the process handle to avoid PID reuse.
	process, err := os.FindProcess(pid)
	if errors.Is(err, os.ErrProcessDone) {
		return nil
	}
	if err != nil {
		return err
	}
	defer process.Release()
	match, err := managedExecutable(pid, executable, true)
	if !match || err != nil {
		return err
	}
	if err := process.Signal(sig); err != nil && !errors.Is(err, os.ErrProcessDone) && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("signal %s PID %d: %w", executable, pid, err)
	}
	return nil
}
