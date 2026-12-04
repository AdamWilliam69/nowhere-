package snell

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

type Listener struct {
	Port      int
	Primary   bool
	Mode, DNS string
}

func Listeners() ([]Listener, error) {
	primary, extras := ports.SnellPorts(ports.Paths{SnellConf: mainConfig, SnellPortDir: extraDir})
	if primary == 0 {
		return nil, fmt.Errorf("Snell is missing its primary listener")
	}
	ordered := append([]int{primary}, extras...)
	listeners := make([]Listener, 0, len(ordered))
	for index, port := range ordered {
		file := mainConfig
		if index != 0 {
			file = extraPath(port)
		}
		cfg, err := ReadConfig(file)
		if err != nil {
			return nil, err
		}
		listeners = append(listeners, Listener{Port: port, Primary: index == 0, Mode: cfg.Mode, DNS: cfg.DNS})
	}
	return listeners, nil
}

func Settings() (map[string]string, error) {
	cfg, err := config.ParseSafeEnvFile(statePath, nil)
	if os.IsNotExist(err) {
		return map[string]string{}, nil
	}
	return cfg, err
}

func ChangeSettings(ctx context.Context, values map[string]string) error {
	if err := validateSettings(values); err != nil {
		return err
	}
	lease, err := acquireLock(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	return saveSettings(values)
}

func validateSettings(values map[string]string) error {
	for key, value := range values {
		switch key {
		case "SNELL_CHANNEL":
			if value != "beta" && value != "stable" {
				return fmt.Errorf("Snell channel must be stable or beta")
			}
		case "SNELL_PUBLIC_HOST":
			if value != "" && !config.IsSafeHost(value) {
				return fmt.Errorf("invalid Snell public host")
			}
		case "SNELL_NODE_NAME":
			if !ValidNodeName(value) {
				return fmt.Errorf("invalid Snell node name")
			}
		default:
			return fmt.Errorf("invalid Snell setting %s", key)
		}
	}
	return nil
}

// ValidNodeName reports whether a name can be used in Snell client config lines.
func ValidNodeName(value string) bool {
	return strings.Trim(value, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-") == ""
}

func saveSettings(newValues map[string]string) error {
	values, err := Settings()
	if err != nil {
		return err
	}
	for key, value := range newValues {
		values[key] = value
	}
	return config.WriteSafeEnvAtomic(statePath, values, 0o750, 0o600)
}

func ClientLines(ctx context.Context) ([]string, error) {
	listeners, err := Listeners()
	if err != nil {
		return nil, err
	}
	state, err := Settings()
	if err != nil {
		return nil, err
	}
	major := uint32(supportedMajor)
	if tag, err := installedTag(ctx); err == nil {
		if version, err := netdl.ParseVersion(tag); err == nil {
			major = version.Major()
		}
	}
	host := state["SNELL_PUBLIC_HOST"]
	if host == "" {
		host = netdl.PublicHost(ctx)
	}
	if host == "" {
		return nil, fmt.Errorf("Snell requires a public host to export client settings")
	}
	base := defaultValue(state["SNELL_NODE_NAME"], fmt.Sprintf("Snell-v%d", major))
	var lines []string
	for _, listener := range listeners {
		name, file := base, mainConfig
		if !listener.Primary {
			name += "-" + strconv.Itoa(listener.Port)
			file = extraPath(listener.Port)
		}
		cfg, err := ReadConfig(file)
		if err != nil {
			return nil, err
		}
		lines = append(lines, fmt.Sprintf("%s = snell, %s, %d, psk=%s, version=%d, mode=%s, reuse=true",
			name, host, listener.Port, cfg.PSK, major, cfg.Mode))
	}
	return lines, nil
}

func Configure(ctx context.Context, control service.Controller, action string, next Config, client map[string]string) error {
	lease, err := acquireLock(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	if err := validateSettings(client); err != nil {
		return err
	}
	previous, err := readRegular(statePath)
	if err != nil {
		return err
	}
	if len(client) != 0 {
		if err := saveSettings(client); err != nil {
			return err
		}
	}
	if next == (Config{}) && action == "edit" {
		return nil
	}
	err = configureLocked(ctx, control, action, next)
	if err != nil && len(client) != 0 {
		return errors.Join(err, restoreSettings(previous))
	}
	return err
}

func configureLocked(ctx context.Context, control service.Controller, action string, next Config) error {
	old, err := Listeners()
	if err != nil {
		return err
	}
	primary := old[0].Port
	used := func(port int) bool { return slices.ContainsFunc(old, func(l Listener) bool { return l.Port == port }) }
	if next.Port == 0 && action == "add" {
		next.Port, err = ChoosePort(ctx)
		if err != nil {
			return err
		}
	}
	if action == "add" || (action == "edit" && next.Port > 0 && next.Port != primary) {
		if used(next.Port) {
			return fmt.Errorf("Snell already configures port %d", next.Port)
		}
		if err := CheckPort(ctx, next.Port); err != nil {
			return err
		}
	}
	var changes []fileEdit
	var stop int
	switch action {
	case "edit":
		cfg, err := encodeConfig(mainConfig, next)
		if err != nil {
			return err
		}
		changes = append(changes, fileEdit{mainConfig, cfg})
	case "add":
		file := extraPath(next.Port)
		cfg, err := encodeConfig(file, next)
		if err != nil {
			return err
		}
		changes = append(changes, fileEdit{file, cfg})
	case "delete":
		if !used(next.Port) || len(old) == 1 {
			return fmt.Errorf("cannot delete listener %d; uninstall Snell to remove its last port", next.Port)
		}
		stop = next.Port
		if next.Port == primary {
			stop = old[1].Port
			raw, err := readRegular(extraPath(stop))
			if err != nil {
				return err
			}
			changes = append(changes, fileEdit{mainConfig, raw})
		}
		changes = append(changes, fileEdit{extraPath(stop), nil})
	default:
		return fmt.Errorf("invalid Snell configuration action")
	}
	return applyConfig(ctx, control, changes, stop)
}

type fileEdit struct {
	path string
	next []byte
}

func applyConfig(ctx context.Context, control service.Controller, changes []fileEdit, stop int) error {
	for _, path := range []string{configDir, extraDir} {
		if err := os.MkdirAll(path, 0o750); err != nil {
			return err
		}
		if info, err := os.Lstat(path); err != nil || !info.IsDir() {
			return fmt.Errorf("invalid Snell configuration directory")
		}
	}
	var before []fileEdit
	restore := func(cause error) error {
		for i := len(before) - 1; i >= 0; i-- {
			cause = errors.Join(cause, before[i].save())
		}
		recover, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
		defer cancel()
		return errors.Join(cause, repairLocked(recover, control))
	}
	if control.Init != "none" && stop != 0 {
		unit := "snell-port@" + strconv.Itoa(stop)
		if control.Control(ctx, "is-enabled", unit) == nil || control.Control(ctx, "is-active", unit) == nil {
			if err := control.Control(ctx, "disable", unit); err != nil {
				return err
			}
		}
	}
	for _, change := range changes {
		raw, err := readRegular(change.path)
		if err != nil {
			return restore(err)
		}
		before = append(before, fileEdit{change.path, raw})
		if err := change.save(); err != nil {
			return restore(err)
		}
	}
	if err := repairLocked(ctx, control); err != nil {
		return restore(err)
	}
	return syncPorts(ctx)
}

func (e fileEdit) save() error {
	if e.next != nil {
		return config.WriteAtomic(e.path, e.next, 0o640)
	}
	if err := os.Remove(e.path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func readRegular(path string) ([]byte, error) {
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > 65536 {
		return nil, fmt.Errorf("invalid Snell configuration file")
	}
	return os.ReadFile(path)
}

func extraPath(port int) string {
	return filepath.Join(extraDir, strconv.Itoa(port)+".conf")
}

// CheckPort checks the host and service registry for a free Snell TCP port.
func CheckPort(ctx context.Context, port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid Snell port")
	}
	registry := ports.Collect(ports.Discover(ctx, ""))
	if owner, busy := registry.CheckConflict(port, "tcp", ""); busy {
		return fmt.Errorf("port %d/tcp is owned by %s", port, owner)
	}
	busy, err := ports.ListeningOther(ctx, port, "tcp", "snell-server")
	if err != nil {
		return err
	}
	if busy {
		return fmt.Errorf("port %d/tcp is already listening", port)
	}
	return nil
}

// ChoosePort suggests an unused TCP port for a new Snell listener.
func ChoosePort(ctx context.Context) (int, error) {
	for range 50 {
		n, err := rand.Int(rand.Reader, big.NewInt(35001))
		if err != nil {
			return 0, err
		}
		port := 20000 + int(n.Int64())
		if err := CheckPort(ctx, port); err == nil {
			return port, nil
		}
	}
	return 0, fmt.Errorf("no available Snell port was found")
}

func syncPorts(ctx context.Context) error {
	registry := ports.Collect(ports.Discover(ctx, ""))
	err := registry.Reserve()
	err = errors.Join(err, registry.SyncActiveFirewall(ctx))
	return err
}

// AdaptIPv6 updates wildcard listeners after the kernel changes address family.
func AdaptIPv6(ctx context.Context, control service.Controller, enabled bool) error {
	if _, err := os.Lstat(Binary); os.IsNotExist(err) {
		return nil
	}
	if _, err := os.Lstat(mainConfig); os.IsNotExist(err) {
		return nil
	}
	lease, err := acquireLock(ctx)
	if err != nil {
		return err
	}
	defer lease.Close()
	listeners, err := Listeners()
	if err != nil {
		return err
	}
	var changes []fileEdit
	active := false
	for _, listener := range listeners {
		path, unit := mainConfig, "snell"
		if !listener.Primary {
			path, unit = extraPath(listener.Port), "snell-port@"+strconv.Itoa(listener.Port)
		}
		raw, err := readRegular(path)
		if err != nil {
			return err
		}
		address := fmt.Sprintf("0.0.0.0:%d", listener.Port)
		if enabled {
			address += fmt.Sprintf(",[::]:%d", listener.Port)
		}
		lines := strings.Split(string(raw), "\n")
		for i, line := range lines {
			key, _, _ := strings.Cut(line, "=")
			if strings.TrimSpace(key) == "listen" {
				lines[i] = "listen = " + address
			}
		}
		if next := strings.Join(lines, "\n"); next != string(raw) {
			changes = append(changes, fileEdit{path, []byte(next)})
		}
		if control.Init != "none" && control.Control(ctx, "is-active", unit) == nil {
			active = true
		}
	}
	if len(changes) == 0 {
		return nil
	}
	if !active {
		control.Init = "none"
	}
	if err := applyConfig(ctx, control, changes, 0); err != nil {
		return err
	}
	control.Report("Snell 的监听地址已按当前 IPv6 状态调整")
	return nil
}
