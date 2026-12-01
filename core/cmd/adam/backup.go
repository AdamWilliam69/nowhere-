package main

import (
	"context"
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

	ui := prompt.New(os.Stdin, stderr)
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
	}
	return err
}

func handleRestore(args, argv []string, stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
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
	if !validateOnly && root == "" && !customRoot {
		return delegateOrMissing("restore", argv, stdout, stderr, loc)
	}
	if archive == "" {
		fmt.Fprintln(stderr, "usage: adam restore <archive.tgz|.tgz.enc> [--validate-only] [--root <dir>]")
		return 1
	}
	if !validateOnly {
		var err error
		root, err = isolatedRoot(root)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	}
	work := archive
	if strings.HasSuffix(archive, ".enc") || backup.IsEncryptedFile(archive) {
		passphrase := os.Getenv("ADAM_BACKUP_PASSPHRASE")
		if passphrase == "" {
			ui := prompt.New(os.Stdin, stderr)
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
	if err := backup.ExtractValidated(work, root); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, loc.T("恢复完成"))
	return 0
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
