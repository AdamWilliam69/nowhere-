package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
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
	var rows []cert.CertStatus
	now := time.Now()
	days := 14
	if action == "certs" && sub != "sync" {
		rows = cert.ManagedStatus(root, cfgDir, now)
		if sub == "check" {
			for _, arg := range args[1:] {
				if arg == "--json" {
					continue
				}
				var err error
				days, err = strconv.Atoi(arg)
				if err != nil {
					fmt.Fprintln(stderr, "usage: adam certs check [days] [--json]")
					return 1
				}
			}
		}
	} else {
		st, kv, ok := cert.NowhereStatus(cfgDir, now)
		if ok {
			if sub == "sync" && st.TLSMode == "2" && st.SourceCert != "" && st.RuntimeCert != st.SourceCert {
				if err := syncNowhereCertificate(cfgDir, root, kv, st); err != nil {
					fmt.Fprintln(stderr, err)
					return 1
				}
				st, _, _ = cert.NowhereStatus(cfgDir, time.Now())
			}
			rows = append(rows, st)
		}
	}
	if jsonOut {
		if len(rows) == 0 {
			rows = []cert.CertStatus{}
		}
		b, _ := json.MarshalIndent(rows, "", "  ")
		fmt.Fprintln(stdout, string(b))
	} else {
		if len(rows) == 0 {
			fmt.Fprintln(stdout, loc.T("当前没有已登记的受管 TLS 证书"))
		}
		for _, st := range rows {
			fmt.Fprintf(stdout, "%-12s %-24s tls=%-2s days=%-4d sync=%s fp=%s\n",
				st.Service, st.Domain, st.TLSMode, st.RuntimeDays, st.SyncState, st.Fingerprint)
		}
	}
	if sub == "sync" && len(rows) == 0 {
		return 1
	}
	if sub == "check" || sub == "sync" {
		for _, st := range rows {
			if st.NeedsAttention(days) {
				return 1
			}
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
