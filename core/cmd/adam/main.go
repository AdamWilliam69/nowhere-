package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/AdamWilliam69/nowhere-/core/internal/apply"
	"github.com/AdamWilliam69/nowhere-/core/internal/backup"
	"github.com/AdamWilliam69/nowhere-/core/internal/cert"
	"github.com/AdamWilliam69/nowhere-/core/internal/config"
	"github.com/AdamWilliam69/nowhere-/core/internal/doctor"
	"github.com/AdamWilliam69/nowhere-/core/internal/i18n"
	"github.com/AdamWilliam69/nowhere-/core/internal/ports"
	"github.com/AdamWilliam69/nowhere-/core/internal/service"
)

const (
	CoreVersion     = "8.8-core"
	TargetNWVersion = "v3.5.0"
)

type cliOpts struct {
	Lang           string
	AssumeYes      bool
	NonInteractive bool
	Args           []string
}

func parseGlobalFlags(argv []string) (cliOpts, error) {
	var o cliOpts
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "--lang":
			if i+1 >= len(argv) {
				return o, fmt.Errorf("missing value for --lang (expected zh or en)")
			}
			i++
			o.Lang = argv[i]
		case strings.HasPrefix(a, "--lang="):
			o.Lang = strings.TrimPrefix(a, "--lang=")
		case a == "--yes" || a == "-y":
			o.AssumeYes = true
		case a == "--non-interactive":
			o.NonInteractive = true
		case a == "--":
			o.Args = append(o.Args, argv[i+1:]...)
			return o, nil
		default:
			o.Args = append(o.Args, a)
		}
	}
	return o, nil
}

func run(argv []string, stdout, stderr io.Writer) int {
	opts, err := parseGlobalFlags(argv)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	langFile := os.Getenv("ADAM_LANG_FILE")
	if langFile == "" {
		langFile = i18n.DefaultLangFile
	}
	loc := i18n.Localizer{
		Lang: i18n.ResolveLang(opts.Lang, os.Getenv("ADAM_LANG"), langFile),
	}

	action := "help"
	var rest []string
	if len(opts.Args) > 0 {
		action = opts.Args[0]
		rest = opts.Args[1:]
	}

	switch action {
	case "--version", "-V", "version":
		fmt.Fprintf(stdout, "adam-core %s\n", CoreVersion)
		return 0

	case "help", "-h", "--help":
		printUsage(stdout, loc)
		return 0

	case "lang":
		if len(rest) == 0 {
			fmt.Fprintf(stdout, "%s %s\n", loc.T("当前语言:"), loc.Lang)
			return 0
		}
		got, err := i18n.SetLang(langFile, rest[0])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		loc.Lang = got
		fmt.Fprintf(stdout, "%s %s\n", loc.T("语言已切换为"), got)
		return 0

	case "generate-key":
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintln(stdout, hex.EncodeToString(b[:]))
		return 0

	case "caps":
		caps := service.DetectCapabilities("", os.Getenv("SVC_INIT_OVERRIDE"))
		if len(rest) > 0 && rest[0] == "--json" {
			enc, _ := json.MarshalIndent(caps, "", "  ")
			fmt.Fprintln(stdout, string(enc))
			return 0
		}
		fmt.Fprintf(stdout, "distro=%s\npkg_mgr=%s\ninit=%s\nfirewall=%s\nscheduler=%s\nvirt=%s\nxanmod=%t\nip_local_reserved_ports=%t\n",
			caps.Distro, caps.PkgMgr, caps.Init, caps.Firewall, caps.Scheduler, caps.Virt, caps.XanModSupported, caps.ReservedPortsRW)
		return 0

	case "doctor":
		rep := doctor.Collect(doctor.Options{
			CoreVersion:     CoreVersion,
			TargetNWVersion: TargetNWVersion,
			Lang:            loc.Lang,
			RootPrefix:      os.Getenv("ADAM_ROOT_PREFIX"),
		})
		if len(rest) > 0 && rest[0] == "--json" {
			js, err := rep.ToJSON()
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			fmt.Fprint(stdout, js)
			return 0
		}
		fmt.Fprintf(stdout, "=== %s (adam-core %s) ===\n", loc.T("一键诊断"), rep.ScriptVersion)
		fmt.Fprintf(stdout, "host=%s lang=%s ntp=%s disk_mb=%d firewall=%s perm_issues=%d\n",
			rep.Hostname, rep.Lang, rep.NTPSync, rep.DiskAvailMB, rep.Firewall, rep.PermIssueCount)
		return 0

	case "cert-status", "certs":
		return handleCerts(rest, stdout, stderr, loc)

	case "ports":
		return handlePorts(rest, stdout, stderr, loc)

	case "apply":
		return handleApply(rest, stdout, stderr, loc)

	case "restore":
		return handleRestore(rest, stdout, stderr, loc)

	case "backup":
		return handleBackup(rest, stdout, stderr, loc)

	default:
		// Seamless compatibility fallback to Bash manager for interactive wizards / legacy modules.
		mgr := os.Getenv("ADAM_LEGACY_SCRIPT")
		if mgr == "" {
			mgr = "/usr/local/bin/adam-nowhere-manager.sh"
		}
		if fi, err := os.Stat(mgr); err == nil && !fi.IsDir() {
			cmd := exec.Command("bash", append([]string{mgr}, argv...)...)
			cmd.Stdin = os.Stdin
			cmd.Stdout = stdout
			cmd.Stderr = stderr
			if err := cmd.Run(); err != nil {
				if ee, ok := err.(*exec.ExitError); ok {
					return ee.ExitCode()
				}
				fmt.Fprintln(stderr, err)
				return 1
			}
			return 0
		}
		fmt.Fprintf(stderr, "%s %s\n", loc.T("未知命令:"), action)
		printUsage(stderr, loc)
		return 1
	}
}

func handleCerts(args []string, stdout, stderr io.Writer, loc i18n.Localizer) int {
	sub := "list"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
	}
	jsonOut := false
	for _, a := range args {
		if a == "--json" {
			jsonOut = true
		}
	}
	cfgDir := os.Getenv("ADAM_NOWHERE_DIR")
	if cfgDir == "" {
		cfgDir = "/etc/nowhere"
	}
	envPath := filepath.Join(cfgDir, "nowhere.env")
	kv, err := config.ParseSafeEnvFile(envPath, nil)
	if err != nil {
		if jsonOut {
			fmt.Fprintln(stdout, "[]")
			return 0
		}
		fmt.Fprintln(stdout, loc.T("当前没有已登记的受管 TLS 证书"))
		return 0
	}
	st := cert.InspectStatus(
		"nowhere",
		kv["DOMAIN_VALUE"],
		kv["TLS_MODE_VALUE"],
		kv["CERT_METHOD_VALUE"],
		kv["CRT_VALUE"],
		kv["CRT_RUNTIME_VALUE"],
		filepath.Join(cfgDir, "tls-pin.txt"),
		time.Now(),
	)
	if jsonOut {
		b, _ := json.MarshalIndent([]cert.CertStatus{st}, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	if sub == "sync" {
		if st.TLSMode == "2" && st.SourceCert != "" && st.RuntimeCert != "" && st.SourceCert != st.RuntimeCert {
			if err := cert.SyncCertCopy(st.SourceCert, kv["KEY_PEM_VALUE"], st.RuntimeCert, kv["KEY_PEM_RUNTIME_VALUE"], "nowhere"); err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
		}
		fmt.Fprintln(stdout, loc.T("全部受管 TLS 证书状态正常"))
		return 0
	}
	fmt.Fprintf(stdout, "%-12s %-24s tls=%-2s days=%-4d sync=%s fp=%s\n",
		st.Service, st.Domain, st.TLSMode, st.RuntimeDays, st.SyncState, st.Fingerprint)
	if sub == "check" && (st.SyncState == "drift" || st.SyncState == "runtime-missing" || st.SyncState == "source-missing" || (st.TLSMode == "2" && st.RuntimeDays < 14)) {
		return 1
	}
	return 0
}

func handlePorts(args []string, stdout, stderr io.Writer, loc i18n.Localizer) int {
	sub := "list"
	if len(args) > 0 {
		sub = args[0]
	}
	nwDir := os.Getenv("ADAM_NOWHERE_DIR")
	if nwDir == "" {
		nwDir = "/etc/nowhere"
	}
	snDir := os.Getenv("ADAM_SNELL_DIR")
	if snDir == "" {
		snDir = "/etc/snell"
	}
	reg := ports.Collect(ports.Paths{
		NowhereEnv:   filepath.Join(nwDir, "nowhere.env"),
		SnellConf:    filepath.Join(snDir, "snell-server.conf"),
		SnellPortDir: filepath.Join(snDir, "ports"),
	})
	switch sub {
	case "list":
		fmt.Fprintf(stdout, "%-12s %s\n", "SERVICE", "PORT/PROTO")
		for _, e := range reg.Entries {
			fmt.Fprintf(stdout, "%-12s %s\n", e.Service, e.Spec())
		}
		return 0
	case "check":
		if len(args) < 2 {
			fmt.Fprintln(stderr, "usage: adam-core ports check <port[/proto]>")
			return 1
		}
		spec := args[1]
		proto := "tcp"
		portStr := spec
		if idx := strings.IndexByte(spec, '/'); idx > 0 {
			portStr = spec[:idx]
			proto = spec[idx+1:]
		}
		var port int
		if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil || port < 1 || port > 65535 {
			fmt.Fprintf(stderr, "invalid port %q\n", spec)
			return 1
		}
		if owner, conflict := reg.CheckConflict(port, proto, ""); conflict {
			fmt.Fprintf(stderr, "conflict: %d/%s owned by %s\n", port, proto, owner)
			return 1
		}
		fmt.Fprintf(stdout, "%s %d/%s\n", loc.T("端口可用，无冲突:"), port, proto)
		return 0
	default:
		fmt.Fprintln(stderr, "usage: adam-core ports [list|check <port/proto>]")
		return 1
	}
}

func handleApply(args []string, stdout, stderr io.Writer, loc i18n.Localizer) int {
	var profile string
	var dryRun, useEnv bool
	for _, a := range args {
		switch a {
		case "--dry-run":
			dryRun = true
		case "--env":
			useEnv = true
		default:
			if profile == "" && !strings.HasPrefix(a, "-") {
				profile = a
			}
		}
	}
	var kv map[string]string
	var err error
	if useEnv {
		kv, err = apply.ParseProfileEnv()
	} else {
		if profile == "" {
			fmt.Fprintln(stderr, "usage: adam-core apply <profile.env|--env> [--dry-run]")
			return 1
		}
		kv, err = apply.ParseProfileFile(profile)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	paths := apply.DefaultPaths()
	if root := os.Getenv("ADAM_ROOT_PREFIX"); root != "" {
		paths = apply.TargetPaths{
			NowhereDir:        filepath.Join(root, "etc/nowhere"),
			NowhereBin:        filepath.Join(root, "usr/local/bin/nowhere"),
			SnellDir:          filepath.Join(root, "etc/snell"),
			SnellBin:          filepath.Join(root, "usr/local/bin/snell-server"),
			MaintDir:          filepath.Join(root, "etc/adam"),
			UnitDir:           filepath.Join(root, "etc/systemd/system"),
			ReservedPortsFile: filepath.Join(root, "etc/sysctl.d/99-adam-reserved-ports.conf"),
			InitOverride:      os.Getenv("SVC_INIT_OVERRIDE"),
		}
	}
	actions, err := apply.Execute(kv, paths, dryRun)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "=== %s ===\n", loc.T("声明式配置应用"))
	for _, act := range actions {
		fmt.Fprintf(stdout, "  - %s\n", act)
	}
	if dryRun {
		fmt.Fprintln(stdout, loc.T("预演校验通过（未做任何修改）"))
	} else {
		fmt.Fprintln(stdout, loc.T("声明式配置全部应用完成"))
	}
	return 0
}

func handleRestore(args []string, stdout, stderr io.Writer, loc i18n.Localizer) int {
	var archive string
	validateOnly := false
	rootDir := os.Getenv("ADAM_ROOT_PREFIX")
	if rootDir == "" {
		rootDir = "/"
	}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--validate-only":
			validateOnly = true
		case "--root":
			if i+1 < len(args) {
				i++
				rootDir = args[i]
			}
		default:
			if archive == "" {
				archive = args[i]
			}
		}
	}
	if archive == "" {
		fmt.Fprintln(stderr, "usage: adam-core restore <archive.tgz|.tgz.enc> [--validate-only] [--root <dir>]")
		return 1
	}
	work := archive
	if strings.HasSuffix(archive, ".enc") || backup.IsEncryptedFile(archive) {
		pass := os.Getenv("ADAM_BACKUP_PASSPHRASE")
		if pass == "" {
			fmt.Fprintln(stderr, "ADAM_BACKUP_PASSPHRASE required for encrypted backup")
			return 1
		}
		tmp, err := os.CreateTemp("", "adam-restore-*.tgz")
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		work = tmp.Name()
		_ = tmp.Close()
		defer os.Remove(work)
		if err := backup.DecryptFile(archive, work, pass); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	if validateOnly {
		if err := backup.ValidateArchive(work); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintln(stdout, loc.T("备份归档安全校验通过"))
		return 0
	}
	if err := backup.ExtractValidated(work, rootDir); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, loc.T("恢复完成"))
	return 0
}

func handleBackup(args []string, stdout, stderr io.Writer, loc i18n.Localizer) int {
	var src, dst string
	encrypt := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--encrypt", "-e":
			encrypt = true
		case "--in":
			if i+1 < len(args) {
				i++
				src = args[i]
			}
		case "--out":
			if i+1 < len(args) {
				i++
				dst = args[i]
			}
		}
	}
	if encrypt && src != "" && dst != "" {
		pass := os.Getenv("ADAM_BACKUP_PASSPHRASE")
		if pass == "" {
			fmt.Fprintln(stderr, "ADAM_BACKUP_PASSPHRASE required for --encrypt")
			return 1
		}
		if err := backup.EncryptFile(src, dst, pass); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintf(stdout, "%s: %s\n", loc.T("备份完成"), dst)
		return 0
	}
	fmt.Fprintln(stderr, "usage: adam-core backup --encrypt --in <file.tgz> --out <file.tgz.enc>")
	return 1
}

func printUsage(w io.Writer, loc i18n.Localizer) {
	fmt.Fprintf(w, "%s: adam [--lang zh|en] [--yes|-y] [--non-interactive] <command>\n\n", loc.T("用法"))
	fmt.Fprintf(w, "%s\n", loc.T("全局选项:"))
	fmt.Fprintln(w, "  --lang zh|en               Override UI language for this run")
	fmt.Fprintln(w, "  --yes | -y                 Auto-confirm non-dangerous prompts")
	fmt.Fprintln(w, "  --non-interactive          Run without interactive prompts")
	fmt.Fprintln(w, "  --version | -V             Print adam-core version")
	fmt.Fprintln(w, "\nCommands:")
	fmt.Fprintln(w, "  caps [--json]              Detect distro, init, firewall & kernel capabilities")
	fmt.Fprintln(w, "  certs [list|check|sync]    Inspect/sync managed TLS certificates")
	fmt.Fprintln(w, "  cert-status [--json]       Inspect Nowhere tls=1/tls=2 certificate status")
	fmt.Fprintln(w, "  ports [list|check <spec>]  Unified TCP/UDP port registry")
	fmt.Fprintln(w, "  apply <file|--env> [--dry-run]  Declarative headless deployment")
	fmt.Fprintln(w, "  doctor [--json]            System & permission diagnostics")
	fmt.Fprintln(w, "  restore <file> [--validate-only] [--root <dir>]  C1/C2 hardened archive restore")
	fmt.Fprintln(w, "  backup --encrypt --in <f> --out <f.enc>  OpenSSL PBKDF2-SHA256 encrypt")
	fmt.Fprintln(w, "  lang [zh|en]               Show or switch persisted language")
	fmt.Fprintln(w, "  generate-key               Generate CSPRNG 32-hex Nowhere key")
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
