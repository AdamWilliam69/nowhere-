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
	"github.com/siyep/nowhere-/core/internal/nowhere/acme"
	"github.com/siyep/nowhere-/core/internal/service"
	"github.com/siyep/nowhere-/core/internal/xray"
)

func handleCerts(action string, args []string, stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
	sub := "list"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
	}
	if action == "certs" && sub == "issue" {
		return issueCertificate(args[1:], stdout, stderr)
	}
	renew := action == "certs" && sub == "renew"
	nowhereOnly := action == "cert-status" || sub == "sync-nowhere" || renew
	if sub == "sync-nowhere" || renew {
		sub = "sync"
	}
	if action == "certs" && sub != "list" && sub != "check" && sub != "sync" {
		fmt.Fprintln(stderr, "usage: adam certs list|check|sync|renew|issue")
		return 1
	}
	jsonOut := false
	for _, a := range args {
		if a == "--json" {
			jsonOut = true
		}
	}
	interactive := !jsonOut && !opts.NonInteractive && opts.prompter(stderr).IsTerminal()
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
	if renew {
		if root != "" || cfgDir != "/etc/nowhere" || os.Geteuid() != 0 {
			fmt.Fprintln(stderr, "certificate renewal requires root on the live host")
			return 1
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		init := service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE"))
		control := service.Controller{Init: init, Runner: execx.Runner{Err: stderr}}
		if err := acme.Renew(ctx, control); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	if sub == "sync" {
		if err := syncCertificates(cfgDir, root, nowhereOnly, stderr); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	if nowhereOnly {
		if st, _, ok := cert.NowhereStatus(cfgDir, now); ok {
			rows = append(rows, st)
		}
	} else {
		rows = cert.ManagedStatus(root, cfgDir, now)
	}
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
			if interactive {
				switch st.SyncState {
				case "runtime-missing":
					fmt.Fprintln(stdout, loc.T("运行副本证书缺失:"), st.RuntimeCert)
				case "drift":
					fmt.Fprintln(stdout, loc.T("运行副本与源证书不一致，请检查同步:"), st.RuntimeCert)
				}
			}
		}
	}
	if sub == "sync" && len(rows) == 0 {
		return 1
	}
	if sub == "check" || sub == "sync" {
		if interactive && sub == "sync" {
			fmt.Fprintln(stdout, loc.T("已完成受管证书同步检查"))
		}
		for _, st := range rows {
			if st.NeedsAttention(days) {
				return 1
			}
		}
		if interactive && sub == "check" && len(rows) > 0 {
			fmt.Fprintln(stdout, loc.T("全部受管 TLS 证书状态正常"))
		}
	}
	return 0
}

func syncCertificates(cfgDir, root string, nowhereOnly bool, stderr io.Writer) error {
	ctx := context.Background()
	init := "none"
	live := root == "" && cfgDir == "/etc/nowhere"
	if live {
		if os.Geteuid() != 0 {
			return fmt.Errorf("certificate sync requires root on the live host")
		}
		lockCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		lease, err := lock.Acquire(lockCtx, "/run/adam-maintain.lock")
		cancel()
		if err != nil {
			return err
		}
		defer lease.Close()
		init = service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE"))
	}
	control := service.Controller{Init: init, Runner: execx.Runner{Err: stderr}}
	if err := cert.SyncNowhere(ctx, cfgDir, control); err != nil {
		return err
	}
	if live && !nowhereOnly {
		return xray.SyncCertificates(ctx, control)
	}
	return nil
}

func issueCertificate(args []string, stdout, stderr io.Writer) int {
	if len(args) != 3 {
		fmt.Fprintln(stderr, "usage: adam certs issue <method> <domain> <email>")
		return 1
	}
	if os.Geteuid() != 0 || os.Getenv("ADAM_ROOT_PREFIX") != "" {
		fmt.Fprintln(stderr, "certificate issuance requires root on the live host")
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	control := service.Controller{
		Init:   service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE")),
		Runner: execx.Runner{Err: stderr},
	}
	result, err := acme.Issue(ctx, control, args[0], args[1], args[2])
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, result.Chain)
	fmt.Fprintln(stdout, result.Key)
	return 0
}
