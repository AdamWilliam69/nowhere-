package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/apply"
	"github.com/siyep/nowhere-/core/internal/backup"
	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/doctor"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

const (
	CoreVersion     = "8.9-core"
	TargetNWVersion = "v3.5.0"
	DefaultRepo     = "siyep/nowhere-"
	DefaultTag      = "nowhereV8.9"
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

func legacyManagerPath() string {
	if mgr := os.Getenv("ADAM_LEGACY_SCRIPT"); mgr != "" {
		return mgr
	}
	if exe, err := os.Executable(); err == nil {
		sibling := filepath.Join(filepath.Dir(exe), "adam-nowhere-manager.sh")
		if legacyManagerExists(sibling) {
			return sibling
		}
	}
	return "/usr/local/bin/adam-nowhere-manager.sh"
}

func legacyManagerExists(mgr string) bool {
	fi, err := os.Stat(mgr)
	return err == nil && !fi.IsDir()
}

func execLegacyManager(mgr string, argv []string, stdout, stderr io.Writer) int {
	runner := execx.Runner{In: os.Stdin, Out: stdout, Err: stderr}
	err := runner.Run(context.Background(), "bash", append([]string{"--", mgr}, argv...)...)
	if code, ok := execx.ExitCode(err); ok {
		return code
	}
	fmt.Fprintln(stderr, err)
	return 1
}

func printMissingLegacyError(stderr io.Writer, cmdLabel, mgr string, loc i18n.Localizer) {
	dlURL := fmt.Sprintf("https://github.com/%s/releases/download/%s/nowhere-install.sh", DefaultRepo, DefaultTag)
	if loc.Lang == "en" {
		fmt.Fprintf(stderr, "Error: command %q requires the Bash manager script, which is missing: %s\n", cmdLabel, mgr)
		fmt.Fprintln(stderr, "Note: interactive menu, shortcuts zt(status) / pz(config) / cxpz(reconfig) / cq(restart), full 'backup', and protocol wizards are provided by the Bash manager.")
		fmt.Fprintf(stderr, "Install it with:\n  curl -fsSL %s -o %s && chmod 755 %s\n", dlURL, mgr, mgr)
		fmt.Fprintf(stderr, "Or re-run: adam-bootstrap.sh --tag %s\n", DefaultTag)
		return
	}
	// Default zh mode includes bilingual English guidance so non-Chinese users also understand immediately.
	fmt.Fprintf(stderr, "错误：命令 %q 需要 Bash 管理脚本，但文件不存在 / Command %q requires the Bash manager script (missing): %s\n", cmdLabel, cmdLabel, mgr)
	fmt.Fprintln(stderr, "说明：交互菜单、快捷命令 zt(status) / pz(config) / cxpz(reconfig) / cq(restart)、完整 backup 及协议向导均由 Bash 管理脚本提供。")
	fmt.Fprintln(stderr, "Note: interactive menu, shortcuts zt(status) / pz(config) / cxpz(reconfig) / cq(restart), full 'backup', and wizards require the Bash manager.")
	fmt.Fprintf(stderr, "修复 / Install:\n  curl -fsSL %s -o %s && chmod 755 %s\n", dlURL, mgr, mgr)
	fmt.Fprintf(stderr, "或重新运行 / Or run: adam-bootstrap.sh --tag %s\n", DefaultTag)
}

func delegateOrMissing(cmdLabel string, argv []string, stdout, stderr io.Writer, loc i18n.Localizer) int {
	mgr := legacyManagerPath()
	if legacyManagerExists(mgr) {
		return execLegacyManager(mgr, argv, stdout, stderr)
	}
	printMissingLegacyError(stderr, cmdLabel, mgr, loc)
	return 1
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

	// Bare 'adam' (no subcommand): open interactive Bash menu when Bash manager exists;
	// fall back to printing Go help only when it is not installed.
	if len(opts.Args) == 0 {
		mgr := legacyManagerPath()
		if legacyManagerExists(mgr) {
			return execLegacyManager(mgr, argv, stdout, stderr)
		}
		printUsage(stdout, loc)
		return 0
	}

	action := opts.Args[0]
	rest := opts.Args[1:]

	switch action {
	case "--version", "-V", "version":
		fmt.Fprintf(stdout, "adam-core %s\n", CoreVersion)
		return 0

	case "help", "-h", "--help":
		printUsage(stdout, loc)
		return 0

	case "menu":
		return delegateOrMissing("menu", argv, stdout, stderr, loc)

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
		fmt.Fprintln(stdout, loc.T("说明：32 位小写十六进制 Nowhere v3 (NW3) 共享密钥（16 字节 CSPRNG），Portal / Vector / Egress / Anywhere 四端须填完全相同的值。"))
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
		printDoctorText(stdout, rep, loc)
		return 0

	case "cert-status", "certs":
		return handleCerts(action, rest, argv, stdout, stderr, loc)

	case "ports":
		return handlePorts(rest, argv, stdout, stderr, loc)

	case "apply":
		if os.Getenv("ADAM_ROOT_PREFIX") == "" {
			return delegateOrMissing("apply", argv, stdout, stderr, loc)
		}
		return handleApply(rest, stdout, stderr, loc)

	case "restore":
		return handleRestore(rest, stdout, stderr, loc)

	case "backup":
		return handleBackup(rest, argv, stdout, stderr, loc)

	default:
		return delegateOrMissing(action, argv, stdout, stderr, loc)
	}
}

func printDoctorText(w io.Writer, rep doctor.Report, loc i18n.Localizer) {
	fmt.Fprintf(w, "=== %s (adam-core %s) ===\n", loc.T("一键诊断"), rep.ScriptVersion)
	fmt.Fprintf(w, "host=%s lang=%s ntp=%s disk_mb=%d firewall=%s perm_issues=%d\n",
		rep.Hostname, rep.Lang, rep.NTPSync, rep.DiskAvailMB, rep.Firewall, rep.PermIssueCount)
	fmt.Fprintf(w, "%s watchdog=%s maintain=%s\n", loc.T("定时任务:"), rep.Timers.Watchdog, rep.Timers.Maintain)
	fmt.Fprintln(w, loc.T("服务状态:"))
	fmt.Fprintf(w, "  %-12s state=%-14s installed=%-5t role=%s\n",
		"nowhere", rep.Services.Nowhere.State, rep.Services.Nowhere.Installed, rep.Services.Nowhere.Role)
	fmt.Fprintf(w, "  %-12s state=%-14s installed=%t\n",
		"snell", rep.Services.Snell.State, rep.Services.Snell.Installed)
	fmt.Fprintf(w, "  %-12s state=%-14s installed=%-5t nodes=%d\n",
		"xray", rep.Services.Xray.State, rep.Services.Xray.Installed, rep.Services.Xray.Nodes)
	fmt.Fprintf(w, "  %-12s state=%-14s installed=%t\n",
		"realm", rep.Services.Realm.State, rep.Services.Realm.Installed)
	fmt.Fprintf(w, "  %-12s state=%-14s installed=%t\n",
		"caddy", rep.Services.Caddy.State, rep.Services.Caddy.Installed)
	fmt.Fprintf(w, "  %-12s state=%-14s installed=%t\n",
		"cloudflared", rep.Services.Cloudflared.State, rep.Services.Cloudflared.Installed)
	if rep.PermIssueCount > 0 {
		fmt.Fprintln(w, loc.T("权限告警项:"))
		for _, p := range rep.PermIssues {
			fmt.Fprintf(w, "  - %s\n", p)
		}
	}
}

func handleCerts(action string, args, fullArgv []string, stdout, stderr io.Writer, loc i18n.Localizer) int {
	sub := "list"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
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
	cfgDir := os.Getenv("ADAM_NOWHERE_DIR")
	if cfgDir == "" {
		cfgDir = "/etc/nowhere"
	}
	envPath := filepath.Join(cfgDir, "nowhere.env")
	kv, err := config.ParseSafeEnvFile(envPath, nil)
	if err != nil {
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
	if sub == "sync" {
		if st.TLSMode == "2" && st.SourceCert != "" && st.RuntimeCert != "" && st.SourceCert != st.RuntimeCert {
			if cfgDir == "/etc/nowhere" {
				syncArgs := []string{"certs", "sync-nowhere"}
				if rc := delegateOrMissing("certs sync", syncArgs, io.Discard, stderr, loc); rc != 0 {
					return rc
				}
			} else if err := cert.SyncCertCopy(st.SourceCert, kv["KEY_PEM_VALUE"], st.RuntimeCert, kv["KEY_PEM_RUNTIME_VALUE"], "nowhere"); err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			st = cert.InspectStatus(st.Service, st.Domain, st.TLSMode, st.Method, st.SourceCert, st.RuntimeCert, filepath.Join(cfgDir, "tls-pin.txt"), time.Now())
		}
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

func handlePorts(args, fullArgv []string, stdout, stderr io.Writer, loc i18n.Localizer) int {
	sub := "list"
	if len(args) > 0 {
		sub = args[0]
	}
	ctx := context.Background()
	root := os.Getenv("ADAM_ROOT_PREFIX")
	var syncDryRun bool
	if sub == "sync" {
		syncDryRun = len(args) == 2 && args[1] == "--dry-run"
		if len(args) != 1 && !syncDryRun {
			fmt.Fprintln(stderr, "usage: adam ports sync [--dry-run]")
			return 1
		}
		if !syncDryRun {
			if root != "" || os.Geteuid() != 0 {
				fmt.Fprintln(stderr, "ports sync requires root on the live host; use --dry-run to inspect the plan")
				return 1
			}
			lockCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			lease, err := lock.Acquire(lockCtx, "/run/adam-maintain.lock")
			cancel()
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			defer lease.Close()
		}
	}
	paths := ports.Discover(ctx, root)
	if dir := os.Getenv("ADAM_NOWHERE_DIR"); dir != "" {
		paths.NowhereEnv = filepath.Join(dir, "nowhere.env")
		paths.NowhereRole = filepath.Join(dir, "role")
	}
	if dir := os.Getenv("ADAM_SNELL_DIR"); dir != "" {
		paths.SnellConf = filepath.Join(dir, "snell-server.conf")
		paths.SnellPortDir = filepath.Join(dir, "ports")
	}
	reg := ports.Collect(paths)

	switch sub {
	case "list":
		fmt.Fprintf(stdout, "%-12s %s\n", "SERVICE", "PORT/PROTO")
		for _, e := range reg.Entries {
			fmt.Fprintf(stdout, "%-12s %s\n", e.Service, e.Spec())
		}
		return 0
	case "check":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "usage: adam-core ports check <port[/proto]>")
			return 1
		}
		port, proto, err := ports.ParseSpec(args[1])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if owner, conflict := reg.CheckConflict(port, proto, ""); conflict {
			fmt.Fprintf(stderr, "conflict: %d/%s owned by %s\n", port, proto, owner)
			return 1
		}
		inUse, err := ports.Listening(ctx, root, port, proto)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if inUse {
			fmt.Fprintf(stderr, "conflict: %d/%s is already listening\n", port, proto)
			return 1
		}
		fmt.Fprintf(stdout, "%s %d/%s\n", loc.T("端口可用，无冲突:"), port, proto)
		return 0
	case "sync":
		backend := os.Getenv("PORT_REG_FW_BACKEND")
		if backend == "" {
			backend = service.DetectFirewall()
		}
		if syncDryRun {
			commands, err := reg.BuildSyncCommands(backend)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			for _, args := range commands {
				fmt.Fprintln(stdout, strings.Join(args, " "))
			}
			return 0
		}
		if err := reg.Sync(ctx, backend); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintln(stdout, loc.T("已完成统一端口注册表与防火墙/保留端口同步"))
		return 0
	default:
		return delegateOrMissing("ports "+sub, fullArgv, stdout, stderr, loc)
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
		realRoot, err := filepath.EvalSymlinks(root)
		if filepath.Clean(root) == "/" || (err == nil && realRoot == "/") {
			fmt.Fprintln(stderr, "ADAM_ROOT_PREFIX must name an isolated sandbox root")
			return 1
		}
		paths = apply.TargetPaths{
			RootPrefix:        root,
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
		fmt.Fprintln(stdout, "Sandbox configuration staged. Service activation and firewall changes require live apply.")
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

func handleBackup(args, fullArgv []string, stdout, stderr io.Writer, loc i18n.Localizer) int {
	var src, dst string
	encrypt := false
	hasInOut := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--encrypt", "-e":
			encrypt = true
		case "--in":
			hasInOut = true
			if i+1 < len(args) {
				i++
				src = args[i]
			}
		case "--out":
			hasInOut = true
			if i+1 < len(args) {
				i++
				dst = args[i]
			}
		}
	}
	// Pure-Go archive encryption mode is explicitly triggered via --in and --out.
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
	if hasInOut {
		fmt.Fprintln(stderr, "usage: adam-core backup --encrypt --in <file.tgz> --out <file.tgz.enc>")
		return 1
	}
	// 'backup' without --in/--out (e.g. 'adam backup' or 'adam backup --encrypt') delegates
	// to the Bash manager's full backup creation flow.
	return delegateOrMissing("backup", fullArgv, stdout, stderr, loc)
}

func printUsage(w io.Writer, loc i18n.Localizer) {
	fmt.Fprintf(w, "%s: adam [--lang zh|en] [--yes|-y] [--non-interactive] [%s]\n\n", loc.T("用法"), loc.T("命令"))
	fmt.Fprintln(w, loc.T("全局选项:"))
	fmt.Fprintf(w, "  %-26s %s\n", "--lang zh|en", loc.T("指定本次运行界面语言（zh 或 en）"))
	fmt.Fprintf(w, "  %-26s %s\n", "--yes | -y", loc.T("自动确认非高风险交互提示"))
	fmt.Fprintf(w, "  %-26s %s\n", "--non-interactive", loc.T("以非交互模式运行"))
	fmt.Fprintf(w, "  %-26s %s\n", "--version | -V", loc.T("打印 adam-core 版本号"))
	fmt.Fprintf(w, "\n%s\n", loc.T("命令:"))
	fmt.Fprintf(w, "  %-46s %s\n", "menu", loc.T("打开交互式主菜单（直接输入 adam 也可打开；委派给 Bash 管理脚本）"))
	fmt.Fprintf(w, "  %-46s %s\n", "caps [--json]", loc.T("检测发行版、init 后端、防火墙与内核能力"))
	fmt.Fprintf(w, "  %-46s %s\n", "certs [list|check|sync]", loc.T("检查/同步 Nowhere 证书（仅限 Nowhere；ACME 签发续期及 Caddy/Xray 走 Bash 版）"))
	fmt.Fprintf(w, "  %-46s %s\n", "cert-status [--json]", loc.T("查看 Nowhere tls=1/tls=2 证书状态（ACME 续期走 Bash 版）"))
	fmt.Fprintf(w, "  %-46s %s\n", "ports [list|check <spec>|sync [--dry-run]]", loc.T("统一 TCP/UDP 端口注册表与防火墙同步"))
	fmt.Fprintf(w, "  %-46s %s\n", "apply <file|--env> [--dry-run]", loc.T("声明式无头部署（支持 KEY=VAL 或 KEY=\"VAL\" 配置档）"))
	fmt.Fprintf(w, "  %-46s %s\n", "doctor [--json]", loc.T("系统、服务与权限一键诊断"))
	fmt.Fprintf(w, "  %-46s %s\n", "restore <file> [--validate-only] [--root <d>]", loc.T("C1/C2 加固归档安全校验与恢复"))
	fmt.Fprintf(w, "  %-46s %s\n", "backup [--encrypt [--in <f> --out <f.enc>]]", loc.T("纯 Go 加密已有 .tgz（不带 --in/--out 时委派给 Bash 创建备份）"))
	fmt.Fprintf(w, "  %-46s %s\n", "lang [zh|en]", loc.T("查看或切换持久化界面语言"))
	fmt.Fprintf(w, "  %-46s %s\n", "generate-key", loc.T("生成 32 位十六进制 Nowhere v3 共享密钥"))
	fmt.Fprintf(w, "\n%s\n", loc.T("其他交互向导、协议子命令（status/config/migrate-tls2 等）及快捷命令（zt/pz/cxpz/cq）均自动委派给 Bash 管理脚本。"))
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
