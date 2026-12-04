package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/service"
)

func AdaptIPv6(ctx context.Context, ctl service.Controller, enabled bool) (result error) {
	if !installed() {
		return nil
	}
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	lease, err := lock.Acquire(wait, "/run/adam-xray-config.lock")
	cancel()
	if err != nil {
		return err
	}
	defer lease.Close()
	gid, err := service.EnsureSystemUser(ctx, unit)
	if err != nil {
		return err
	}
	if err := protectPaths(gid, false); err != nil {
		return err
	}
	target := "0.0.0.0"
	if enabled {
		target = "::"
	}
	wildcard := func(address string) bool {
		return address == "::" || address == "0.0.0.0"
	}
	var changes []fileChange
	entries, err := os.ReadDir(fragmentDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || !strings.HasPrefix(name, "10-in-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		change, err := stageFile(filepath.Join(fragmentDir, name), 0o640, gid, nil)
		if err != nil {
			return err
		}
		var data map[string]any
		decoder := json.NewDecoder(bytes.NewReader(change.before))
		decoder.UseNumber()
		if !json.Valid(change.before) {
			return fmt.Errorf("invalid Xray fragment %s", name)
		}
		if err := decoder.Decode(&data); err != nil {
			return err
		}
		inbounds, _ := data["inbounds"].([]any)
		changed := false
		for _, item := range inbounds {
			inbound, _ := item.(map[string]any)
			if address, ok := inbound["listen"].(string); ok && wildcard(address) && address != target {
				inbound["listen"] = target
				changed = true
			}
		}
		if changed {
			change.after, err = formatted(data)
			if err != nil {
				return err
			}
			changes = append(changes, change)
		}
	}
	nodesChanged := len(changes) > 0
	forwards, err := forwardRules()
	if err != nil {
		return err
	}
	var envErr error
	err = readStates(forwardDir, func(id string, kv map[string]string) {
		address := kv["FWD_LIP"]
		if !wildcard(address) || address == target || envErr != nil {
			return
		}
		change, err := stageFile(filepath.Join(forwardDir, id+".env"), 0o600, 0, nil)
		if err != nil {
			envErr = err
			return
		}
		lines := strings.Split(string(change.before), "\n")
		for i, line := range lines {
			key, _, _ := strings.Cut(line, "=")
			if strings.TrimSpace(key) == "FWD_LIP" {
				lines[i] = "FWD_LIP=\"" + target + "\""
			}
		}
		change.after = []byte(strings.Join(lines, "\n"))
		changes = append(changes, change)
	})
	if err != nil || envErr != nil {
		return errors.Join(err, envErr)
	}
	forwardChanged := false
	for i, forward := range forwards {
		if wildcard(forward.Listen) && forward.Listen != target {
			forwards[i].Listen = target
			forwardChanged = true
		}
	}
	if forwardChanged {
		settings, err := config.ParseSafeEnvFile(StatePath, nil)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		files, err := baseChanges(forwards, settings["XRAY_CN_BLOCK"] != "0", gid)
		if err != nil {
			return err
		}
		changes = append(changes, files...)
	}
	if len(changes) == 0 {
		return nil
	}
	active := ctl.Init != "none" && ctl.Control(ctx, "is-active", unit) == nil
	var applied []fileChange
	restarted := false
	defer func() {
		if result == nil {
			if nodesChanged {
				ctl.Report("Xray 节点的监听地址已按当前 IPv6 状态调整")
			}
			return
		}
		for i := len(applied) - 1; i >= 0; i-- {
			result = errors.Join(result, applied[i].write(applied[i].before))
		}
		if restarted {
			recover, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			result = errors.Join(result, ctl.Control(recover, "restart", unit))
		}
	}()
	for _, change := range changes {
		applied = append(applied, change)
		if err := change.write(change.after); err != nil {
			return err
		}
	}
	if err := validateConfig(ctx, ctl, binary, binaryDir); err != nil {
		return err
	}
	if !active {
		return nil
	}
	nodes, err := loadNodes()
	if err != nil {
		return err
	}
	restarted = true
	if err := ctl.Control(ctx, "restart", unit); err != nil {
		return err
	}
	return waitForXray(ctx, ctl, listeners(nodes, forwards))
}
