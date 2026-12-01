package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/maintenance"
	"github.com/siyep/nowhere-/core/internal/prompt"
)

func handleMaintenanceLog(stdout, stderr io.Writer, loc i18n.Localizer) int {
	root := os.Getenv("ADAM_ROOT_PREFIX")
	path := maintenance.LogPath
	if root != "" {
		path = filepath.Join(root, path)
	}
	lines, err := maintenance.Tail(path, 30)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, loc.T("最近的维护事件（")+path+loc.T("）："))
	if len(lines) == 0 {
		fmt.Fprintln(stdout, " ", loc.T("（暂无记录）"))
	}
	for _, line := range lines {
		fmt.Fprintln(stdout, line)
	}
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, loc.T("最近一次每日任务输出："))
	if root == "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		runner := execx.Runner{Out: stdout}
		_ = runner.Run(ctx, "journalctl", "-u", "adam-maintain", "--no-pager", "-n", "20", "-o", "cat")
	}
	return 0
}

func handleLogCleanup(stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
	if os.Getenv("ADAM_ROOT_PREFIX") != "" || os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "journal cleanup requires root on the live host")
		return 1
	}
	if _, err := exec.LookPath("journalctl"); err != nil {
		fmt.Fprintln(stderr, loc.T("未找到 journalctl，跳过日志清理"))
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	runner := execx.Runner{Out: stdout, Err: stderr}
	_ = runner.Run(ctx, "journalctl", "--disk-usage")
	agree := opts.AssumeYes
	if !agree && !opts.NonInteractive {
		answer, err := prompt.New(os.Stdin, stderr).Line(loc.T("清理 journal 日志，只保留最近 200M？") + " [y/N]: ")
		if err != nil && err != io.EOF {
			fmt.Fprintln(stderr, err)
			return 1
		}
		answer = strings.ToLower(strings.TrimSpace(answer))
		agree = answer == "y" || answer == "yes"
	}
	if !agree {
		fmt.Fprintln(stdout, loc.T("已取消"))
		return 0
	}
	if err := runner.Run(ctx, "journalctl", "--vacuum-size=200M"); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	_ = runner.Run(ctx, "journalctl", "--disk-usage")
	fmt.Fprintln(stdout, loc.T("日志清理完成"))
	return 0
}
