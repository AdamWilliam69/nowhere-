package xray

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

const configLock = "/run/adam-xray-config.lock"

func acquire(ctx context.Context) (*os.File, error) {
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return lock.Acquire(wait, configLock)
}

func state() (map[string]string, error) {
	values, err := config.ParseSafeEnvFile(StatePath, nil)
	if os.IsNotExist(err) {
		return make(map[string]string), nil
	}
	return values, err
}

func stageEnv(path string, values map[string]string) (fileChange, error) {
	if values == nil {
		return stageFile(path, 0o600, 0, nil)
	}
	data, err := config.RenderSafeEnv(values)
	if err != nil {
		return fileChange{}, err
	}
	return stageFile(path, 0o600, 0, data)
}

func withConfig(ctx context.Context, work func(int) error) error {
	lease, err := acquire(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	if !installed() {
		return fmt.Errorf("Xray is not installed")
	}
	gid, err := service.EnsureSystemUser(ctx, unit)
	if err != nil {
		return err
	}
	if err := protectPaths(gid, false); err != nil {
		return err
	}
	return work(gid)
}

func validTag(tag string) bool {
	return len(tag) <= 64 && tagPattern.MatchString(tag) && tag != "." && tag != ".."
}

func applyChanges(changes []fileChange, applied *[]fileChange) error {
	for _, change := range changes {
		if bytes.Equal(change.before, change.after) {
			continue
		}
		*applied = append(*applied, change)
		if err := change.write(change.after); err != nil {
			return err
		}
	}
	return nil
}

func restoreChanges(applied []fileChange) error {
	var err error
	for i := len(applied) - 1; i >= 0; i-- {
		err = errors.Join(err, applied[i].write(applied[i].before))
	}
	return err
}

// applyConfiguration owns the transaction across persisted metadata, generated
// fragments and service activation. Callers hold configLock.
func applyConfiguration(ctx context.Context, ctl service.Controller, gid int, changes []fileChange) (result error) {
	var applied []fileChange
	managed := ctl.Init != "none"
	running := managed && ctl.Control(ctx, "is-active", unit) == nil
	enabled := managed && ctl.Control(ctx, "is-enabled", unit) == nil
	activation := false
	defer func() {
		if result == nil {
			return
		}
		result = errors.Join(result, restoreChanges(applied))
		if activation {
			recovery, stop := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
			defer stop()
			if enabled {
				result = errors.Join(result, ctl.Control(recovery, "enable", unit))
				if !running {
					result = errors.Join(result, ctl.Control(recovery, "stop", unit))
				}
			} else {
				result = errors.Join(result, ctl.Control(recovery, "disable", unit))
			}
			if running {
				result = errors.Join(result, ctl.Control(recovery, "restart", unit))
			}
		}
	}()
	if err := applyChanges(changes, &applied); err != nil {
		return err
	}
	nodes, err := loadNodes()
	if err != nil {
		return err
	}
	forwards, err := forwardRules()
	if err != nil {
		return err
	}
	values, err := state()
	if err != nil {
		return err
	}
	base, err := baseChanges(forwards, values["XRAY_CN_BLOCK"] != "0", gid)
	if err != nil {
		return err
	}
	if err := applyChanges(base, &applied); err != nil {
		return err
	}
	if err := validateConfig(ctx, ctl, binary, binaryDir); err != nil {
		return err
	}
	if !managed {
		return nil
	}
	activation = true
	expected := listeners(nodes, forwards)
	if len(expected) == 0 {
		if running || enabled {
			return ctl.Control(ctx, "disable", unit)
		}
		return nil
	}
	if err := ctl.Control(ctx, "restart", unit); err != nil {
		return err
	}
	if err := waitForXray(ctx, ctl, expected); err != nil {
		return err
	}
	return ctl.Control(ctx, "enable", unit)
}

func checkListeners(ctx context.Context, proposed, previous []ports.Reservation, confirm ports.ConfirmOccupied) error {
	registry := ports.CollectListeners(ports.Discover(ctx, ""))
	nodes, err := loadNodes()
	if err != nil {
		return err
	}
	forwards, err := forwardRules()
	if err != nil {
		return err
	}
	for _, listener := range proposed {
		for _, reservation := range listeners(nodes, forwards) {
			if sameListener(listener, reservation) {
				owned := false
				for _, old := range previous {
					if sameListener(listener, old) {
						owned = true
					}
				}
				if !owned {
					return fmt.Errorf("port %s is already managed by Xray", listener.Spec())
				}
			}
		}
		owner, conflict := registry.CheckConflict(listener.Port, listener.Proto, "xray")
		if conflict && confirm == nil {
			return fmt.Errorf("port %s is reserved by %s", listener.Spec(), owner)
		}
		unchanged := false
		for _, old := range previous {
			if sameListener(listener, old) {
				unchanged = true
			}
		}
		if unchanged && !conflict {
			continue
		}
		busy, err := ports.Listening(ctx, "", listener.Port, listener.Proto)
		if err != nil {
			return err
		}
		if busy {
			if confirm == nil {
				return fmt.Errorf("port %s is already in use", listener.Spec())
			}
			if err := confirm.Check(listener.Port, listener.Proto); err != nil {
				return err
			}
		} else if conflict {
			return fmt.Errorf("port %s is reserved by %s", listener.Spec(), owner)
		}
	}
	return nil
}

func sameListener(a, b ports.Reservation) bool {
	return a.Port == b.Port && a.Proto == b.Proto
}

func syncPorts(ctx context.Context, ctl service.Controller) {
	registry := ports.Collect(ports.Discover(ctx, ""))
	err := registry.Reserve()
	err = errors.Join(err, registry.SyncActiveFirewall(ctx))
	if err != nil && ctl.Runner.Err != nil {
		fmt.Fprintln(ctl.Runner.Err, err)
	}
}

func fragmentPath(tag string) string {
	return filepath.Join(fragmentDir, "10-in-"+tag+".json")
}
