package nowhere

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/nowhere/portal"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

const (
	binary      = "/usr/local/bin/nowhere"
	dir         = "/etc/nowhere"
	runtimeFile = dir + "/.service.env"
)

var handshakeDuration = regexp.MustCompile(`^[1-9][0-9]*(ms|s|m|h)$`)

func Repair(ctx context.Context, control service.Controller, adam string) error {
	claim, cancel := context.WithTimeout(ctx, 30*time.Second)
	lease, err := lock.Acquire(claim, "/run/adam-maintain.lock")
	cancel()
	if err != nil {
		return err
	}
	defer lease.Close()
	if info, err := os.Stat(binary); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("Nowhere executable is missing")
	}
	roleData, _ := os.ReadFile(dir + "/role")
	egress := strings.TrimSpace(string(roleData)) == "egress"
	if len(strings.TrimSpace(string(roleData))) == 0 {
		if unit, err := os.ReadFile("/etc/systemd/system/nowhere.service"); err == nil {
			egress = strings.Contains(string(unit), "NOWHERE_EGRESS")
		}
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return fmt.Errorf("invalid Nowhere configuration directory")
	}
	file := dir + "/nowhere.env"
	uriKey := "NOWHERE_PORTAL"
	var env []string
	var listeners []portal.Listener
	var uri string
	if egress {
		file = dir + "/egress.env"
		uriKey = "NOWHERE_EGRESS"
	}
	values, err := config.ParseSafeEnvFile(file, nil)
	if err != nil {
		return err
	}
	name, gid := "root", 0
	if group, err := service.EnsureSystemUser(ctx, "nowhere"); err == nil {
		name, gid = "nowhere", group
	}
	if egress {
		uri = values[uriKey]
		if !strings.HasPrefix(uri, "egress://") || strings.ContainsAny(uri, " \r\n\t\x00") {
			return fmt.Errorf("invalid saved Nowhere Egress URL")
		}
		prelude := values["EGRESS_PRELUDE"]
		if prelude != "full8" && prelude != "low7" {
			prelude = "fade"
		}
		env = []string{"NOW_MORPH_TCP_PRELUDE=" + prelude, "NOW_MORPH_UDP_PRELUDE=" + prelude}
	} else {
		if values["TLS_MODE_VALUE"] == "2" {
			base := dir + "/certs"
			crt, key := values["CRT_VALUE"], values["KEY_PEM_VALUE"]
			if crt == base+"/fullchain.pem" && config.IsValidDomain(values["DOMAIN_VALUE"]) {
				domain := strings.TrimSpace(values["DOMAIN_VALUE"])
				path := "/etc/letsencrypt/live/" + domain
				if values["CERT_METHOD_VALUE"] == "letsencrypt-dns" {
					path = base + "/" + domain
				}
				if _, err := os.Stat(path + "/fullchain.pem"); err == nil {
					crt, key = path+"/fullchain.pem", path+"/privkey.pem"
				}
			}
			values["CRT_VALUE"], values["KEY_PEM_VALUE"] = crt, key
			values["CRT_RUNTIME_VALUE"], values["KEY_PEM_RUNTIME_VALUE"] = base+"/active/fullchain.pem", base+"/active/privkey.pem"
		}
		uri, listeners, err = portal.BuildURL(values)
		if err != nil {
			return err
		}
		if values["TLS_MODE_VALUE"] == "2" {
			if _, err := cert.SyncCertCopy(values["CRT_VALUE"], values["KEY_PEM_VALUE"], values["CRT_RUNTIME_VALUE"], values["KEY_PEM_RUNTIME_VALUE"], name); err != nil {
				return err
			}
		}
		values[uriKey] = uri
		if err := config.WriteSafeEnvAtomic(file, values, 0o750, 0o600); err != nil {
			return err
		}
		if value := values["HANDSHAKE_TIMEOUT_VALUE"]; handshakeDuration.MatchString(value) {
			env = []string{"NOW_HANDSHAKE_TIMEOUT=" + value}
		}
	}
	projected := map[string]string{uriKey: uri}
	for _, pair := range env {
		key, v, _ := strings.Cut(pair, "=")
		projected[key] = v
	}
	if err := config.WriteSafeEnvAtomic(runtimeFile, projected, 0o750, 0o600); err != nil {
		return err
	}
	if err := protectFiles(gid); err != nil {
		return err
	}
	if err := writeUnit(control.Init, adam, name, gid, uriKey); err != nil {
		return err
	}
	if control.Init == "none" {
		return nil
	}
	startErr := activate(ctx, control, listeners)
	if startErr == nil || name == "root" {
		return startErr
	}
	if err := writeUnit(control.Init, adam, "root", 0, uriKey); err != nil {
		return errors.Join(startErr, err)
	}
	if err := activate(ctx, control, listeners); err != nil {
		restore := writeUnit(control.Init, adam, name, gid, uriKey)
		if restore == nil && control.Init == "systemd" {
			restore = control.Runner.Run(ctx, "systemctl", "daemon-reload")
		}
		return errors.Join(startErr, err, restore)
	}
	return nil
}

func protectFiles(gid int) error {
	if err := service.ProtectPath(dir, 0o750, gid); err != nil {
		return err
	}
	for _, file := range []string{"nowhere.env", "egress.env", "tls-pin.txt", "config.txt", "egress-config.txt", ".install-draft.env"} {
		if err := service.ProtectPath(filepath.Join(dir, file), 0o600, 0); err != nil {
			return err
		}
	}
	for _, file := range []string{"role", "version.txt", "version.previous.txt"} {
		if err := service.ProtectPath(filepath.Join(dir, file), 0o644, 0); err != nil {
			return err
		}
	}
	if err := service.ProtectPath(binary, 0o755, 0); err != nil {
		return err
	}
	err := filepath.WalkDir(dir+"/certs", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return service.ProtectPath(path, 0o750, gid)
		}
		if d.Type().IsRegular() {
			return service.ProtectPath(path, 0o640, gid)
		}
		return nil
	})
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func writeUnit(backend, adam, name string, gid int, key string) error {
	mode := os.FileMode(0o600)
	spec := service.UnitSpec{Name: "nowhere", Description: "Adam Nowhere", User: name, Group: name, NetBindCap: key == "NOWHERE_PORTAL"}
	var path string
	switch backend {
	case "systemd":
		path = "/etc/systemd/system"
		spec.ExecStart = binary + " ${" + key + "}"
		spec.EnvFile = runtimeFile
	case "openrc", "none":
		if strings.ContainsAny(adam, "\r\n\t \\''\"$`") {
			return fmt.Errorf("unsupported adam-core path for Nowhere service")
		}
		mode = 0o640
		path = "/etc/adam/services"
		if backend == "openrc" {
			path = "/etc/init.d"
		}
		spec.ExecStart = adam + " run-nowhere " + key
	default:
		return fmt.Errorf("unsupported init system %q", backend)
	}
	if err := service.ProtectPath(runtimeFile, mode, gid); err != nil {
		return err
	}
	_, err := service.InstallUnit(backend, path, spec)
	return err
}

func activate(ctx context.Context, control service.Controller, listeners []portal.Listener) error {
	if control.Init == "systemd" {
		if err := control.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			return err
		}
	}
	_ = control.Control(ctx, "reset-failed", "nowhere")
	if err := control.Control(ctx, "restart", "nowhere"); err != nil {
		return err
	}
	wait, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	err := service.WaitHealthy(wait, func() error {
		if err := control.Control(wait, "is-active", "nowhere"); err != nil {
			return err
		}
		for _, listener := range listeners {
			ok, err := ports.Listening(wait, "", listener.Port, listener.Protocol)
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("Nowhere is not listening on %d/%s", listener.Port, listener.Protocol)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return control.Control(ctx, "enable", "nowhere")
}

// Run executes the configured service from OpenRC without sourcing its environment file.
func Run(key string) error {
	if key != "NOWHERE_PORTAL" && key != "NOWHERE_EGRESS" {
		return fmt.Errorf("invalid Nowhere service role")
	}
	cfg, err := config.ParseSafeEnvFile(runtimeFile, map[string]bool{
		"NOWHERE_PORTAL": true, "NOWHERE_EGRESS": true, "NOW_MORPH_TCP_PRELUDE": true,
		"NOW_MORPH_UDP_PRELUDE": true, "NOW_HANDSHAKE_TIMEOUT": true,
	})
	if err != nil {
		return err
	}
	uri := cfg[key]
	if uri == "" {
		return fmt.Errorf("Nowhere service URL is missing")
	}
	env := os.Environ()
	for k, v := range cfg {
		if k != "NOWHERE_PORTAL" && k != "NOWHERE_EGRESS" {
			env = append(env, k+"="+v)
		}
	}
	return syscall.Exec(binary, []string{binary, uri}, env)
}
