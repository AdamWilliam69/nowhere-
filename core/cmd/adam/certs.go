package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/service"
)

func handleCerts(action string, args, fullArgv []string, stdout, stderr io.Writer, loc i18n.Localizer) int {
	sub := "list"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
	}
	if sub == "sync-nowhere" {
		sub = "sync"
	}
	if action == "certs" && sub != "list" && sub != "check" && sub != "sync" {
		return delegateOrMissing("certs "+sub, fullArgv, stdout, stderr, loc)
	}
	jsonOut := false
	for _, a := range args {
		if a == "--json" {
			jsonOut = true
		}
	}
	root := os.Getenv("ADAM_ROOT_PREFIX")
	cfgDir := os.Getenv("ADAM_NOWHERE_DIR")
	if cfgDir == "" {
		cfgDir = filepath.Join(root, "etc/nowhere")
		if root == "" {
			cfgDir = "/etc/nowhere"
		}
	}
	envPath := filepath.Join(cfgDir, "nowhere.env")
	kv, err := config.ParseSafeEnvFile(envPath, nil)
	role, _ := os.ReadFile(filepath.Join(cfgDir, "role"))
	if err != nil || strings.TrimSpace(string(role)) == "egress" {
		if jsonOut {
			fmt.Fprintln(stdout, "[]")
		} else {
			fmt.Fprintln(stdout, loc.T("当前未登记 Nowhere 受管 TLS 证书"))
		}
		if sub == "check" || sub == "sync" {
			return 1
		}
		return 0
	}
	runtimeCert := kv["CRT_RUNTIME_VALUE"]
	if runtimeCert == "" {
		runtimeCert = kv["CRT_VALUE"]
	}
	st := cert.InspectStatus(
		"nowhere",
		kv["DOMAIN_VALUE"],
		kv["TLS_MODE_VALUE"],
		kv["CERT_METHOD_VALUE"],
		kv["CRT_VALUE"],
		runtimeCert,
		filepath.Join(cfgDir, "tls-pin.txt"),
		time.Now(),
	)
	if sub == "sync" && st.TLSMode == "2" && st.SourceCert != "" && st.RuntimeCert != st.SourceCert {
		if err := syncNowhereCertificate(cfgDir, root, kv, st); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		st = cert.InspectStatus(st.Service, st.Domain, st.TLSMode, st.Method, st.SourceCert, st.RuntimeCert, filepath.Join(cfgDir, "tls-pin.txt"), time.Now())
	}
	if jsonOut {
		b, _ := json.MarshalIndent([]cert.CertStatus{st}, "", "  ")
		fmt.Fprintln(stdout, string(b))
	} else {
		fmt.Fprintf(stdout, "%-12s %-24s tls=%-2s days=%-4d sync=%s fp=%s\n",
			st.Service, st.Domain, st.TLSMode, st.RuntimeDays, st.SyncState, st.Fingerprint)
	}
	if sub == "check" || sub == "sync" {
		if st.TLSMode == "1" && st.Fingerprint == "" {
			return 1
		}
		if st.SyncState == "drift" || st.SyncState == "runtime-missing" || st.SyncState == "source-missing" ||
			(st.TLSMode == "2" && st.RuntimeDays < 14) {
			return 1
		}
	}
	return 0
}

func syncNowhereCertificate(cfgDir, root string, kv map[string]string, st cert.CertStatus) error {
	runtimeKey := kv["KEY_PEM_RUNTIME_VALUE"]
	expected := filepath.Dir(st.RuntimeCert)
	managerCerts := filepath.Join(cfgDir, "certs")
	if (expected != managerCerts && expected != filepath.Join(managerCerts, "active")) ||
		st.RuntimeCert != filepath.Join(expected, "fullchain.pem") ||
		runtimeKey != filepath.Join(expected, "privkey.pem") {
		return fmt.Errorf("invalid managed Nowhere certificate destinations")
	}
	ctx := context.Background()
	live := root == "" && cfgDir == "/etc/nowhere"
	if live {
		lockCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		lease, err := lock.Acquire(lockCtx, "/run/adam-maintain.lock")
		cancel()
		if err != nil {
			return err
		}
		defer lease.Close()
		// A reconfiguration may have completed while the maintenance lock was busy.
		current, err := config.ParseSafeEnvFile(filepath.Join(cfgDir, "nowhere.env"), nil)
		if err != nil {
			return err
		}
		for _, key := range []string{"CRT_VALUE", "KEY_PEM_VALUE", "CRT_RUNTIME_VALUE", "KEY_PEM_RUNTIME_VALUE", "DOMAIN_VALUE", "TLS_MODE_VALUE"} {
			if current[key] != kv[key] {
				return fmt.Errorf("Nowhere certificate configuration changed during synchronization")
			}
		}
	}
	init := "none"
	if live {
		init = service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE"))
	}
	if init == "none" {
		_, err := cert.SyncCertCopy(st.SourceCert, kv["KEY_PEM_VALUE"], st.RuntimeCert, runtimeKey, "nowhere")
		return err
	}

	// A restart interrupted after publication must be retried on the next sync.
	pending := filepath.Join(cfgDir, ".cert-restart-pending")
	marker, err := os.OpenFile(pending, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	alreadyPending := os.IsExist(err)
	if err != nil && !alreadyPending {
		return err
	}
	if marker != nil {
		if err := marker.Close(); err != nil {
			return err
		}
	}
	changed, err := cert.SyncCertCopy(st.SourceCert, kv["KEY_PEM_VALUE"], st.RuntimeCert, runtimeKey, "nowhere")
	if err != nil {
		if !alreadyPending {
			return errors.Join(err, os.Remove(pending))
		}
		return err
	}
	if changed || alreadyPending {
		control := service.Controller{Init: init, Runner: execx.Runner{Err: os.Stderr}}
		if err := control.Control(ctx, "restart", "nowhere"); err != nil {
			return err
		}
	}
	return os.Remove(pending)
}
