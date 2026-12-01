package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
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
		st, _, ok := cert.NowhereStatus(cfgDir, now)
		if ok {
			if sub == "sync" && st.TLSMode == "2" && st.SourceCert != "" && st.RuntimeCert != st.SourceCert {
				if err := syncNowhereCertificate(cfgDir, root, stderr); err != nil {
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

func syncNowhereCertificate(cfgDir, root string, stderr io.Writer) error {
	ctx := context.Background()
	init := "none"
	if root == "" && cfgDir == "/etc/nowhere" {
		lockCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		lease, err := lock.Acquire(lockCtx, "/run/adam-maintain.lock")
		cancel()
		if err != nil {
			return err
		}
		defer lease.Close()
		init = service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE"))
	}
	return cert.SyncNowhere(ctx, cfgDir, service.Controller{Init: init, Runner: execx.Runner{Err: stderr}})
}
