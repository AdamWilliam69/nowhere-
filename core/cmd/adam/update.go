package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/selfupdate"
	"github.com/siyep/nowhere-/core/internal/service"
)

func handleCoreUpdate(action string, args []string, out, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
	if action == "internal-release" {
		fmt.Fprintln(out, selfupdate.Identity())
		return 0
	}
	flags := flag.NewFlagSet(action, flag.ContinueOnError)
	flags.SetOutput(stderr)
	tag := flags.String("tag", "", "official Adam release tag")
	var directory *string
	var force bool
	if action == "install-core" {
		directory = flags.String("dir", "/usr/local/bin", "installation directory")
	} else {
		flags.BoolVar(&force, "force", false, "allow reinstalling the current official version")
	}
	if err := flags.Parse(args); err == flag.ErrHelp {
		return 0
	} else if err != nil || flags.NArg() != 0 {
		return 1
	}
	if os.Getenv("ADAM_ROOT_PREFIX") != "" {
		fmt.Fprintln(stderr, "Adam installation and updates require a live host")
		return 1
	}
	interactive := directory == nil && !opts.NonInteractive && opts.prompter(stderr).IsTerminal()
	if interactive {
		fmt.Fprintln(out, loc.T("更新管理脚本"))
		fmt.Fprintln(out, loc.T("正在查询 Adam 官方发布并准备下载..."))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Minute)
	defer cancel()
	source, err := os.Executable()
	version := ""
	if err == nil {
		if directory != nil {
			if *tag == "" {
				*tag = selfupdate.ReleaseTag
			}
			err = selfupdate.Install(ctx, source, *directory, *tag)
		} else if force {
			version, err = selfupdate.Reinstall(ctx, source, strings.TrimSuffix(CoreVersion, "-core"), *tag)
		} else {
			version, err = selfupdate.Update(ctx, source, strings.TrimSuffix(CoreVersion, "-core"), *tag)
		}
	}
	if err != nil {
		if interactive {
			fmt.Fprintln(stderr, loc.T("Adam 更新失败，请检查网络、官方发布与上方校验信息"))
		}
		fmt.Fprintln(stderr, err)
		return 1
	}
	if directory != nil {
		if filepath.Clean(*directory) == "/usr/local/bin" && os.Geteuid() == 0 {
			control := service.Controller{Init: service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE")), Runner: execx.Runner{Out: out, Err: stderr}}
			ensureMaintenanceSchedule(filepath.Join(*directory, "adam-core"), control)
		}
		fmt.Fprintln(out, fmt.Sprintf(loc.T("已安装 adam-core 至 %s"), *directory))
	} else if version == "" {
		fmt.Fprintln(out, loc.T("Adam 已是最新版本"))
	} else {
		fmt.Fprintln(out, fmt.Sprintf(loc.T("Adam 已更新至 %s"), version))
	}
	return 0
}
