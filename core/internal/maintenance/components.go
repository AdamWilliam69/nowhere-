package maintenance

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

type Component struct {
	Name       string
	Unit       string
	binary     string
	listeners  []ports.Reservation
	idle       bool
	incomplete bool
}

func installedComponents(ctx context.Context) []Component {
	paths := ports.Discover(ctx, "")
	reg := ports.CollectListeners(paths)
	components := []Component{
		{Name: "nowhere", Unit: "nowhere", binary: "/usr/local/bin/nowhere"},
		{Name: "snell", Unit: "snell", binary: "/usr/local/bin/snell-server"},
		{Name: "xray", Unit: "adam-xray", binary: "/opt/adam-xray/xray"},
		{Name: "realm", Unit: "adam-realm", binary: "/usr/local/bin/realm"},
		{Name: "caddy", Unit: "adam-caddy", binary: "/usr/local/bin/caddy"},
		{Name: "tunnel", Unit: "adam-cloudflared", binary: "/usr/local/bin/cloudflared"},
	}
	present := make([]Component, 0, len(components))
	primary, extras := ports.SnellPorts(paths)
	for _, c := range components {
		if !hasComponent(c) {
			continue
		}
		for _, entry := range reg.Entries {
			if entry.Service == c.Name && (c.Name != "snell" || entry.Port == primary) {
				c.listeners = append(c.listeners, entry)
			}
		}
		if len(c.listeners) == 0 {
			switch c.Name {
			case "realm", "caddy", "xray":
				c.idle = true
			case "snell":
				c.incomplete = true
			case "nowhere":
				role, _ := os.ReadFile("/etc/nowhere/role")
				c.incomplete = strings.TrimSpace(string(role)) != "egress"
			}
		}
		present = append(present, c)
		if c.Name == "snell" {
			for _, port := range extras {
				unit := "snell-port@" + strconv.Itoa(port)
				entry := ports.Reservation{Service: "snell", Port: port, Proto: "tcp"}
				present = append(present, Component{Name: "snell", Unit: unit, listeners: []ports.Reservation{entry}})
			}
		}
	}
	return present
}

func hasComponent(c Component) bool {
	if info, err := os.Stat(c.binary); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
		return true
	}
	for _, file := range []string{"/etc/systemd/system/" + c.Unit + ".service", "/etc/init.d/" + c.Unit} {
		if info, err := os.Stat(file); err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	return false
}

func (c Component) healthy(ctx context.Context, control service.Controller) error {
	if c.idle {
		return nil
	}
	if err := control.Control(ctx, "is-active", c.Unit); err != nil {
		return err
	}
	if c.incomplete {
		return fmt.Errorf("%s listener configuration is incomplete", c.Unit)
	}
	for _, addr := range c.listeners {
		ok, err := ports.Listening(ctx, "", addr.Port, addr.Proto)
		if err != nil {
			// An unobservable socket does not justify restarting an active service.
			continue
		}
		if !ok {
			return fmt.Errorf("%s is not listening on %s", c.Unit, addr.Spec())
		}
	}
	return nil
}

func settings() (map[string]string, error) {
	kv, err := config.ParseSafeEnvFile(StatePath, nil)
	if os.IsNotExist(err) {
		return map[string]string{}, nil
	}
	return kv, err
}

func repairPrivateModes() error {
	for _, file := range []string{StatePath, NotifyPath, "/etc/cloudflare/credentials.ini"} {
		info, err := os.Lstat(file)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			if err := os.Chmod(file, 0o600); err != nil {
				return err
			}
		}
	}
	return nil
}

func stamp(unit string, stage int) string {
	unit = strings.ReplaceAll(unit, "@", "_")
	if stage == 1 {
		unit = "r1." + unit
	}
	return filepath.Join("/run", "adam-wd-heal."+unit)
}
