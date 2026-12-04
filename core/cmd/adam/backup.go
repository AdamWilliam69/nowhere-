package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/siyep/nowhere-/core/internal/backup"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/maintenance"
	"github.com/siyep/nowhere-/core/internal/prompt"
)

func handleBackup(args []string, stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
	if err := runBackup(args, stdout, stderr, opts, loc); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func runBackup(args []string, stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) error {
	const usage = "usage: adam backup [--encrypt [--in <file.tgz> --out <file.tgz.enc>]]"
	var src, dst string
	var encrypt, customPaths bool
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--encrypt", "-e":
			encrypt = true
		case "--in", "--out":
			customPaths = true
			if i+1 == len(args) {
				return fmt.Errorf("%s", usage)
			}
			i++
			if args[i-1] == "--in" {
				src = args[i]
			} else {
				dst = args[i]
			}
		default:
			return fmt.Errorf("%s", usage)
		}
	}
	if customPaths && (!encrypt || src == "" || dst == "") {
		return fmt.Errorf("%s", usage)
	}

	ui := opts.prompter(stderr)
	interactive := ui.IsTerminal() && !opts.NonInteractive
	g := guide{stdout, ui, loc}
	if interactive {
		g.heading("备份全部配置")
	}
	passphrase := os.Getenv("ADAM_BACKUP_PASSPHRASE")
	if !customPaths && !encrypt {
		switch {
		case passphrase != "":
			encrypt = true
		case ui.IsTerminal() && !opts.NonInteractive:
			encrypt = opts.AssumeYes
			if !encrypt {
				answer, err := ui.Line(loc.T("使用 AES-256-CBC (PBKDF2) 加密备份文件（推荐用于异地/网盘存放）？") + " [y/N]: ")
				if err != nil && err != io.EOF {
					return err
				}
				answer = strings.ToLower(strings.TrimSpace(answer))
				encrypt = answer == "y" || answer == "yes"
			}
		}
	}
	if encrypt && passphrase == "" {
		if opts.NonInteractive || !ui.IsTerminal() {
			return fmt.Errorf("ADAM_BACKUP_PASSPHRASE required for --encrypt")
		}
		var err error
		passphrase, err = ui.Secret(loc.T("输入备份加密口令（至少 8 位）:") + " ")
		if err != nil {
			return err
		}
		if utf8.RuneCountInString(passphrase) < 8 {
			return fmt.Errorf("%s", loc.T("加密口令过短（至少 8 位）"))
		}
		again, err := ui.Secret(loc.T("再次输入加密口令:") + " ")
		if err != nil {
			return err
		}
		if again != passphrase {
			return fmt.Errorf("%s", loc.T("两次输入的口令不一致"))
		}
	}

	if customPaths {
		if err := backup.EncryptFile(src, dst, passphrase); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "%s: %s\n", loc.T("备份完成"), dst)
		return nil
	}
	if encrypt && utf8.RuneCountInString(passphrase) < 8 {
		return fmt.Errorf("%s", loc.T("加密口令过短（至少 8 位）"))
	}
	rootDir := os.Getenv("ADAM_ROOT_PREFIX")
	if rootDir == "" {
		rootDir = "/"
	} else {
		var err error
		rootDir, err = isolatedRoot(rootDir)
		if err != nil {
			return err
		}
	}
	dir := os.Getenv("ADAM_BACKUP_DIR")
	if dir == "" {
		dir = filepath.Join(rootDir, "root")
	}
	lockPath := filepath.Join(rootDir, "run/adam-maintain.lock")
	if rootDir != "/" {
		if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	lease, err := lock.Acquire(ctx, lockPath)
	cancel()
	if err != nil {
		return err
	}
	defer lease.Close()
	path, err := backup.Create(rootDir, dir, passphrase)
	if path != "" {
		fmt.Fprintf(stdout, "%s: %s\n", loc.T("备份完成"), path)
		if interactive && err == nil {
			if passphrase == "" {
				g.print("（只留最近 5 份）", "备份含共享密钥与证书私钥，只能放本机，勿外发、勿传网盘",
					"注意：定时器单元文件不在备份中，异机恢复后需重装定时器（自动维护菜单 11）")
			} else {
				g.print("（AES-256-CBC PBKDF2，只留最近 5 份）",
					"注意：请妥善牢记加密口令，遗忘后无法恢复；定时器单元文件不在备份中，异机恢复后需重装定时器（自动维护菜单 11）")
			}
		}
	}
	if err != nil && interactive {
		return fmt.Errorf("%s: %w", loc.T("备份打包或加密失败"), err)
	}
	return err
}

func handleRestore(args []string, stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
	root := os.Getenv("ADAM_ROOT_PREFIX")
	var archive string
	var validateOnly, customRoot bool
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--validate-only":
			validateOnly = true
		case "--root":
			customRoot = true
			if i+1 < len(args) {
				i++
				root = args[i]
			} else {
				fmt.Fprintln(stderr, "--root requires a directory")
				return 1
			}
		default:
			if archive != "" || strings.HasPrefix(args[i], "-") {
				fmt.Fprintln(stderr, "usage: adam restore <archive.tgz|.tgz.enc> [--validate-only] [--root <dir>]")
				return 1
			}
			archive = args[i]
		}
	}
	live := !validateOnly && root == "" && !customRoot
	ui := opts.prompter(stderr)
	if live && ui.IsTerminal() && !opts.NonInteractive {
		g := guide{stdout, ui, loc}
		g.heading("恢复配置")
	}
	if live && archive == "" && ui.IsTerminal() && !opts.NonInteractive {
		var err error
		dir := firstValue(os.Getenv("ADAM_BACKUP_DIR"), "/root")
		fmt.Fprintln(stdout, loc.T("例如："), filepath.Join(dir, "adam-backup-*.tgz"))
		archive, err = ui.Line(loc.T("备份文件路径（.tgz 或 .tgz.enc）:") + " ")
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	if archive == "" {
		fmt.Fprintln(stderr, "usage: adam restore <archive.tgz|.tgz.enc> [--validate-only] [--root <dir>]")
		return 1
	}
	if live && os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "restoring a live host requires root")
		return 1
	}
	if !validateOnly && !live {
		var err error
		root, err = isolatedRoot(root)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	interactive := live && ui.IsTerminal() && !opts.NonInteractive
	if interactive {
		if _, err := os.Stat(archive); os.IsNotExist(err) {
			fmt.Fprintln(stderr, loc.T("找不到备份文件："), archive)
			return 1
		}
	}
	work := archive
	if strings.HasSuffix(archive, ".enc") || backup.IsEncryptedFile(archive) {
		passphrase := os.Getenv("ADAM_BACKUP_PASSPHRASE")
		if passphrase == "" {
			if opts.NonInteractive || !ui.IsTerminal() {
				fmt.Fprintln(stderr, "ADAM_BACKUP_PASSPHRASE required for encrypted backup")
				return 1
			}
			var err error
			passphrase, err = ui.Secret(loc.T("输入备份解密口令:") + " ")
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
		}
		tmp, err := os.MkdirTemp("", "adam-decrypt-*")
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		defer os.RemoveAll(tmp)
		work = filepath.Join(tmp, "backup.tgz")
		if err := backup.DecryptFile(archive, work, passphrase); err != nil {
			if interactive {
				fmt.Fprintln(stderr, loc.T("解密失败（口令错误或文件损坏）"))
			}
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
	var err error
	if live {
		err = restoreLive(work, archive, stdout, stderr, ui, opts, loc)
	} else {
		err = backup.ExtractValidated(work, root)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !live {
		fmt.Fprintln(stdout, loc.T("恢复完成"))
	}
	return 0
}

func restoreLive(work, archive string, stdout, stderr io.Writer, ui *prompt.Prompter, opts cliOpts, loc i18n.Localizer) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	var progress func(string, ...any)
	if ui.IsTerminal() && !opts.NonInteractive {
		progress = (guide{stdout, ui, loc}).serviceProgress
	}
	manager := maintenanceManager(executable, stdout, stderr, progress)
	cancelled := errors.New("restore cancelled")
	err = manager.Restore(ctx, work, func(names []string) error {
		for _, name := range names[:min(len(names), 20)] {
			fmt.Fprintln(stdout, name)
		}
		fmt.Fprintln(stderr, loc.T("恢复会覆盖 /etc/nowhere、/etc/snell、/etc/adam-xray、/etc/adam-realm、/etc/adam-caddy、/etc/adam-cloudflared 等现有配置，并重启已启用的服务"))
		if opts.AssumeYes || opts.NonInteractive || !ui.IsTerminal() {
			return cancelled
		}
		answer, err := ui.Line(fmt.Sprintf(loc.T("确认从 %s 恢复？"), archive) + " [y/N]: ")
		if err != nil && err != io.EOF {
			return err
		}
		switch strings.ToLower(strings.TrimSpace(answer)) {
		case "y", "yes":
			return nil
		default:
			return cancelled
		}
	})
	switch {
	case errors.Is(err, cancelled):
		fmt.Fprintln(stdout, loc.T("已取消"))
	case err == nil:
		if manager.Control.Init == "none" {
			fmt.Fprintln(stdout, loc.T("未检测到服务管理器，已恢复配置与权限，请手动重启相关服务"))
		} else {
			fmt.Fprintln(stdout, loc.T("恢复完成（已重启启用的服务）"))
		}
	default:
		if ui.IsTerminal() && !opts.NonInteractive {
			printRestoreServiceHints(stderr, loc, manager.Control.Init, err)
		}
		return err
	}
	return nil
}

func printRestoreServiceHints(out io.Writer, loc i18n.Localizer, init string, err error) {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, child := range joined.Unwrap() {
			printRestoreServiceHints(out, loc, init, child)
		}
		return
	}
	var failed *maintenance.RestoreServiceError
	if !errors.As(err, &failed) {
		return
	}
	label := map[string]string{
		"nowhere": "Nowhere 服务恢复后重载失败，请检查日志",
		"realm":   "Realm 服务恢复后重载失败，请检查日志",
		"caddy":   "Caddy 服务恢复后重载失败，请检查日志",
		"tunnel":  "cloudflared 服务恢复后启动失败，请检查日志",
	}[failed.Component]
	if label != "" {
		fmt.Fprintln(out, loc.T(label))
	}
	switch init {
	case "systemd":
		fmt.Fprintln(out, failed.Unit, loc.T("重启失败，请看 journalctl -u"), failed.Unit)
	case "openrc":
		fmt.Fprintln(out, loc.T("请检查服务状态："), "rc-service", failed.Unit, "status")
	}
}

// isolatedRoot resolves the longest existing parent and verifies the effective root.
func isolatedRoot(dir string) (string, error) {
	if dir == "" {
		return "", fmt.Errorf("a sandbox root directory is required")
	}
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	candidate := absolute
	for {
		resolved, err := filepath.EvalSymlinks(candidate)
		if err == nil {
			remaining, err := filepath.Rel(candidate, absolute)
			if err != nil {
				return "", err
			}
			path := filepath.Join(resolved, remaining)
			if path == "/" {
				return "", fmt.Errorf("the sandbox root must be an isolated directory")
			}
			return path, nil
		}
		if !os.IsNotExist(err) || candidate == "/" {
			return "", err
		}
		candidate = filepath.Dir(candidate)
	}
}
