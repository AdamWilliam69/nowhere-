package realm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/backup"
	"github.com/siyep/nowhere-/core/internal/service"
)

func Configure(ctx context.Context, control service.Controller, dns string, tcp, udp, keepalive int) error {
	if !slices.Contains([]string{"ipv4_and_ipv6", "ipv4_only", "ipv6_only", "ipv4_then_ipv6", "ipv6_then_ipv4"}, dns) {
		return fmt.Errorf("invalid Realm DNS mode %q", dns)
	}
	if tcp < 1 || udp < 1 || keepalive < 1 {
		return fmt.Errorf("Realm timeouts and keepalive must be positive")
	}
	base := strings.NewReplacer(
		`mode = "ipv4_and_ipv6"`, `mode = "`+dns+`"`,
		"tcp_timeout = 5", "tcp_timeout = "+strconv.Itoa(tcp),
		"udp_timeout = 30", "udp_timeout = "+strconv.Itoa(udp),
		"tcp_keepalive = 15", "tcp_keepalive = "+strconv.Itoa(keepalive),
	).Replace(baseConfig)
	lease, err := acquireLock(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	if err := requireInstalled(); err != nil {
		return err
	}
	_, err = applyChanges(ctx, control, nil, []byte(base), nil)
	return err
}

func TestConnections(ctx context.Context, out io.Writer) error {
	rules, err := Rules()
	if err != nil {
		return err
	}
	var result error
	dialer := net.Dialer{Timeout: 4 * time.Second}
	for _, rule := range rules {
		v := rule.Values
		if v["RULE_ENABLED"] != "1" {
			continue
		}
		remote := net.JoinHostPort(strings.Trim(v["RULE_RHOST"], "[]"), v["RULE_RPORT"])
		if v["RULE_PROTO"] == "udp" {
			fmt.Fprintf(out, "%s %s UDP\n", rule.ID, remote)
			continue
		}
		conn, err := dialer.DialContext(ctx, "tcp", remote)
		if err != nil {
			result = errors.Join(result, fmt.Errorf("rule %s: %w", rule.ID, err))
			continue
		}
		_ = conn.Close()
		fmt.Fprintf(out, "%s %s reachable\n", rule.ID, remote)
	}
	return result
}

func Export(ctx context.Context, file string) (string, error) {
	lease, err := acquireLock(ctx)
	if err != nil {
		return "", err
	}
	defer lease.Close()
	if file == "" {
		file = "/root/adam-realm-" + time.Now().Format("20060102-150405") + ".tgz"
	}
	return file, backup.ExportRealm(file)
}

func Import(ctx context.Context, control service.Controller, archive string, confirmReplace func() (bool, error)) (bool, error) {
	if err := requireInstalled(); err != nil {
		return false, err
	}
	stage, err := os.MkdirTemp("", "adam-realm-import-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(stage)
	if err := backup.RestoreValidated(archive, stage, func(names []string) error {
		for _, path := range names {
			if !strings.HasPrefix(path, "etc/adam-realm/") {
				return fmt.Errorf("not a Realm archive: %s", path)
			}
		}
		return nil
	}); err != nil {
		return false, err
	}
	base := filepath.Join(stage, "etc", "adam-realm")
	rules, err := readSavedRules(filepath.Join(base, "rules"))
	if err != nil {
		return false, err
	}
	var ops []Change
	for _, r := range rules {
		ops = append(ops, Change{Action: "replace", ID: r.ID, Fields: r.Values})
	}
	cfg, err := os.ReadFile(filepath.Join(base, "conf.d", "00-base.toml"))
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	if len(cfg) == 0 && len(ops) == 0 {
		return false, fmt.Errorf("archive does not contain Realm configuration")
	}
	if confirmReplace != nil {
		ok, err := confirmReplace()
		if err != nil || !ok {
			return false, err
		}
	}
	lease, err := acquireLock(ctx)
	if err != nil {
		return false, err
	}
	defer lease.Close()
	if err := requireInstalled(); err != nil {
		return false, err
	}
	if confirmReplace != nil {
		imported := make(map[string]bool, len(ops))
		for _, op := range ops {
			imported[op.ID] = true
		}
		current, err := Rules()
		if err != nil {
			return false, err
		}
		for _, rule := range current {
			if !imported[rule.ID] {
				ops = append(ops, Change{Action: "delete", ID: rule.ID})
			}
		}
	}
	_, err = applyChanges(ctx, control, ops, cfg, nil)
	return err == nil, err
}

// AdaptIPv6 updates managed wildcard routes and preserves explicitly bound addresses.
func AdaptIPv6(ctx context.Context, control service.Controller, enabled bool) error {
	if requireInstalled() != nil {
		return nil
	}
	rows, err := Rules()
	if err != nil {
		return err
	}
	next := "0.0.0.0"
	if enabled {
		next = "::"
	}
	var changes []Change
	for _, row := range rows {
		address := strings.Trim(row.Values["RULE_LIP"], "[]")
		if address != next && (address == "::" || address == "0.0.0.0") {
			changes = append(changes, Change{Action: "edit", ID: row.ID, Fields: map[string]string{"RULE_LIP": next}})
		}
	}
	if len(changes) == 0 {
		return nil
	}
	if control.Init != "none" && control.Control(ctx, "is-active", unit) != nil {
		control.Init = "none"
	}
	_, err = Mutate(ctx, control, changes, nil)
	return err
}
