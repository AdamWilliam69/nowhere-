package realm

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

var ErrRulesRestored = errors.New("previous Realm configuration restored")

type SavedRule struct {
	ID     string            `json:"id"`
	Values map[string]string `json:"values"`
}

type Change struct {
	Action string
	ID     string
	Fields map[string]string
}

func Rules() ([]SavedRule, error) {
	return readSavedRules(rulesPath)
}

func readSavedRules(path string) ([]SavedRule, error) {
	entries, err := os.ReadDir(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rules []SavedRule
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".env")
		if !ok || !ruleID.MatchString(id) || !entry.Type().IsRegular() {
			continue
		}
		data, err := config.ParseSafeEnvFile(filepath.Join(path, entry.Name()), nil)
		if err != nil {
			return nil, fmt.Errorf("Realm rule %s: %w", id, err)
		}
		rules = append(rules, SavedRule{id, data})
	}
	return rules, nil
}

func Mutate(ctx context.Context, control service.Controller, operations []Change, confirm ports.ConfirmOccupied) ([]string, error) {
	lease, err := acquireLock(ctx)
	if err != nil {
		return nil, err
	}
	defer lease.Close()
	if err := requireInstalled(); err != nil {
		return nil, err
	}
	return applyChanges(ctx, control, operations, nil, confirm)
}

func applyChanges(ctx context.Context, control service.Controller, operations []Change, base []byte, confirm ports.ConfirmOccupied) ([]string, error) {
	initial, err := Rules()
	if err != nil {
		return nil, err
	}
	before := make(map[string]map[string]string, len(initial))
	for _, rule := range initial {
		before[rule.ID] = rule.Values
	}
	after := maps.Clone(before)
	changed := make(map[string]bool)
	var ids []string
	for _, operation := range operations {
		id := operation.ID
		if operation.Action == "add" && id == "" {
			id = nextRuleID(after)
		}
		if !ruleID.MatchString(id) {
			return nil, fmt.Errorf("invalid Realm rule ID %q", id)
		}
		values := after[id]
		switch operation.Action {
		case "add":
			if values != nil {
				return nil, fmt.Errorf("Realm rule %s already exists", id)
			}
			values = map[string]string{"RULE_ENABLED": "1", "RULE_PROTO": "both"}
		case "replace":
			values = map[string]string{}
		case "edit", "toggle", "delete":
			if values == nil {
				return nil, fmt.Errorf("Realm rule %s does not exist", id)
			}
			values = maps.Clone(values)
		default:
			return nil, fmt.Errorf("unknown Realm rule action %q", operation.Action)
		}
		switch operation.Action {
		case "delete":
			delete(after, id)
		case "toggle":
			if values["RULE_ENABLED"] == "1" {
				values["RULE_ENABLED"] = "0"
			} else {
				values["RULE_ENABLED"] = "1"
				if _, err := renderRule(id, values); err != nil {
					return nil, fmt.Errorf("Realm rule %s: %w", id, err)
				}
			}
			after[id] = values
		default:
			maps.Copy(values, operation.Fields)
			values["RULE_ID"] = id
			if _, err := renderRule(id, values); err != nil {
				return nil, fmt.Errorf("Realm rule %s: %w", id, err)
			}
			after[id] = values
		}
		changed[id] = true
		ids = append(ids, id)
	}
	if err := validateListeners(ctx, before, after, confirm); err != nil {
		return nil, err
	}
	for _, dir := range []string{directory, rulesPath, fragmentsPath} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, err
		}
		if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
			return nil, fmt.Errorf("Realm state path must be a regular directory: %s", dir)
		}
	}
	if err := service.ProtectPath(rulesPath, 0o700, 0); err != nil {
		return nil, err
	}
	var undo []func() error
	rollback := func(cause error, reload bool) ([]string, error) {
		var restoreErr error
		for i := len(undo) - 1; i >= 0; i-- {
			restoreErr = errors.Join(restoreErr, undo[i]())
		}
		if reload {
			recover, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
			defer cancel()
			restoreErr = errors.Join(restoreErr, repairLocked(recover, control))
			if restoreErr == nil {
				return nil, errors.Join(ErrRulesRestored, cause)
			}
		}
		return nil, errors.Join(cause, restoreErr)
	}
	for _, id := range slices.Sorted(maps.Keys(changed)) {
		previous, next := before[id], after[id]
		if maps.Equal(previous, next) {
			continue
		}
		path := filepath.Join(rulesPath, id+".env")
		info, err := os.Lstat(path)
		if err == nil && !info.Mode().IsRegular() {
			return rollback(fmt.Errorf("Realm rule path must be a regular file: %s", id), false)
		}
		if err != nil && !os.IsNotExist(err) {
			return rollback(err, false)
		}
		if err := storeRule(path, next); err != nil {
			return rollback(err, false)
		}
		undo = append(undo, func() error { return storeRule(path, previous) })
	}
	if base != nil {
		path := filepath.Join(fragmentsPath, "00-base.toml")
		previous, err := os.ReadFile(path)
		if err != nil && !os.IsNotExist(err) {
			return rollback(err, false)
		}
		if err := config.WriteAtomic(path, base, 0o640); err != nil {
			return rollback(err, false)
		}
		undo = append(undo, func() error {
			if previous == nil {
				return os.Remove(path)
			}
			return config.WriteAtomic(path, previous, 0o640)
		})
	}
	if err := repairLocked(ctx, control); err != nil {
		return rollback(err, true)
	}
	if err := syncPorts(ctx); err != nil {
		return ids, err
	}
	return ids, nil
}

func nextRuleID(rules map[string]map[string]string) string {
	for i := 1; ; i++ {
		id := fmt.Sprintf("r%02d", i)
		if rules[id] == nil {
			return id
		}
	}
}

func requireInstalled() error {
	if info, err := os.Lstat(binary); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
		return nil
	}
	return fmt.Errorf("Realm is not installed")
}

func storeRule(path string, data map[string]string) error {
	if data != nil {
		return config.WriteSafeEnvAtomic(path, data, 0o700, 0o600)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func validateListeners(ctx context.Context, before, after map[string]map[string]string, confirm ports.ConfirmOccupied) error {
	type socket struct {
		port     int
		protocol string
	}
	registered := ports.Collect(ports.Discover(ctx, ""))
	previous := map[socket]bool{}
	seen := map[socket]string{}
	collect := func(values map[string]string) []socket {
		if values["RULE_ENABLED"] != "1" {
			return nil
		}
		var sockets []socket
		n := port(values["RULE_LPORT"])
		if n == 0 {
			return nil
		}
		for _, proto := range []string{"tcp", "udp"} {
			if selected := values["RULE_PROTO"]; selected == "" || selected == "both" || selected == proto {
				sockets = append(sockets, socket{n, proto})
			}
		}
		return sockets
	}
	for _, values := range before {
		for _, s := range collect(values) {
			previous[s] = true
		}
	}
	for _, id := range slices.Sorted(maps.Keys(after)) {
		for _, s := range collect(after[id]) {
			if owner := seen[s]; owner != "" {
				return fmt.Errorf("Realm rule %s conflicts with %s on %d/%s", id, owner, s.port, s.protocol)
			}
			seen[s] = id
			if previous[s] {
				continue
			}
			owner, conflict := registered.CheckConflict(s.port, s.protocol, "realm")
			if conflict && confirm == nil {
				return fmt.Errorf("port %d/%s is owned by %s", s.port, s.protocol, owner)
			}
			busy, err := ports.ListeningOther(ctx, s.port, s.protocol, "realm")
			if err != nil {
				return err
			}
			if busy {
				if err := confirm.Check(s.port, s.protocol); err != nil {
					return err
				}
			} else if conflict {
				return fmt.Errorf("port %d/%s is owned by %s", s.port, s.protocol, owner)
			}
		}
	}
	return nil
}

func syncPorts(ctx context.Context) error {
	registry := ports.Collect(ports.Discover(ctx, ""))
	err := registry.Reserve()
	err = errors.Join(err, registry.SyncActiveFirewall(ctx))
	return err
}
