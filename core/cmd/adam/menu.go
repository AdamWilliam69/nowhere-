package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/prompt"
	"github.com/siyep/nowhere-/core/internal/selfupdate"
	"github.com/siyep/nowhere-/core/internal/service"
	"github.com/siyep/nowhere-/core/internal/snell"
)

func (o cliOpts) prompter(stderr io.Writer) *prompt.Prompter {
	if o.ui != nil {
		return o.ui
	}
	return prompt.New(os.Stdin, stderr)
}

func (o cliOpts) confirmUninstall(ui *prompt.Prompter, loc i18n.Localizer, out io.Writer, label string) (bool, error) {
	if o.AssumeYes || o.NonInteractive || !ui.IsTerminal() {
		return false, fmt.Errorf("uninstall requires interactive confirmation")
	}
	answer, err := ui.Line(label)
	answer = strings.ToLower(strings.TrimSpace(answer))
	ok := answer == "y" || answer == "yes"
	if !ok && err == nil {
		fmt.Fprintln(out, loc.T("已取消"))
	}
	return ok, err
}

type menuEntry struct {
	label string
	args  []string
}

func topMenu(opts cliOpts, langFile string, loc i18n.Localizer, out, stderr io.Writer) int {
	if opts.NonInteractive {
		printUsage(out, loc)
		return 0
	}
	return selectMenu(opts, langFile, &loc, out, stderr, "Adam Nowhere", []menuEntry{
		{"Nowhere", []string{"nowhere"}}, {"Snell", []string{"snell"}},
		{"Xray", []string{"xray"}}, {"脚本更新", []string{"script"}},
		{"防火墙", []string{"fw"}}, {"Fail2ban", []string{"f2b"}},
		{"系统调优", []string{"tune"}}, {"自动维护", []string{"maintain", "menu"}},
		{"Realm", []string{"realm"}}, {"域名反代", []string{"proxy"}},
	})
}

func scriptMenu(opts cliOpts, langFile string, loc *i18n.Localizer, out, stderr io.Writer) int {
	return selectMenu(opts, langFile, loc, out, stderr, "脚本更新", []menuEntry{
		{"更新 Adam", []string{"update-script"}}, {"每日自动从仓库更新", []string{"maintain", "setting", "script", "toggle"}},
		{"重装快捷命令", []string{"shortcuts"}}, {"语言（中文 / English）", []string{"lang"}},
	})
}

func selectMenu(opts cliOpts, langFile string, loc *i18n.Localizer, out, stderr io.Writer, title string, entries []menuEntry) int {
	ui := opts.prompter(stderr)
	for {
		fmt.Fprintln(out, loc.T(title))
		for i, entry := range entries {
			fmt.Fprintf(out, "%2d) %s\n", i+1, loc.T(entry.label))
		}
		fmt.Fprintln(out, " 0) "+loc.T("返回"))
		if opts.NonInteractive {
			return 0
		}
		answer, err := ui.Line(loc.T("请选择") + " ")
		if err == io.EOF || strings.TrimSpace(answer) == "0" {
			return 0
		}
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		i, err := strconv.Atoi(strings.TrimSpace(answer))
		if err != nil || i < 1 || i > len(entries) {
			continue
		}
		opts.Args = entries[i-1].args
		if opts.Args[0] == "script" {
			scriptMenu(opts, langFile, loc, out, stderr)
			continue
		}
		if opts.Args[0] == "lang" {
			lang, err := ui.Line("zh / en: ")
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			opts.Args = append([]string{"lang"}, lang)
		}
		if dispatch(opts, langFile, *loc, out, stderr) == 0 && opts.Args[0] == "lang" {
			loc.Lang = i18n.ResolveLang("", "", langFile)
		}
	}
}

func shortcutAction(name string) string {
	switch name {
	case "zt":
		return "status"
	case "pz":
		return "config"
	case "cxpz":
		return "reconfig"
	case "cq":
		return "restart"
	default:
		return ""
	}
}

func installShortcuts(args []string, out, stderr io.Writer) int {
	if len(args) > 0 || os.Getenv("ADAM_ROOT_PREFIX") != "" {
		fmt.Fprintln(stderr, "usage: adam shortcuts")
		return 1
	}
	path, err := os.Executable()
	if err == nil {
		err = selfupdate.Shortcuts(path)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(out, "adam / zt / pz / cxpz / cq")
	return 0
}

func notificationMenu(opts cliOpts, out, stderr io.Writer, loc i18n.Localizer, args []string) int {
	if len(args) == 0 && !opts.NonInteractive {
		choice, err := opts.prompter(stderr).Line("telegram / bark / webhook / test / toggle / status [status]: ")
		if err != nil && err != io.EOF {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if strings.TrimSpace(choice) != "" {
			args = []string{strings.TrimSpace(choice)}
		}
	}
	return handleMaintenanceSettings(append([]string{"notify"}, args...), out, stderr, opts, loc)
}

func handleSnellAutoUpdate(out, stderr io.Writer) int {
	if os.Geteuid() != 0 || os.Getenv("ADAM_ROOT_PREFIX") != "" {
		fmt.Fprintln(stderr, "Snell update requires root on the live host")
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	version, err := snell.Update(ctx, service.Controller{Init: service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE")), Runner: execx.Runner{Out: out, Err: stderr}})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if version != "" {
		fmt.Fprintln(out, version)
	}
	return 0
}
