package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/maintenance"
	"github.com/siyep/nowhere-/core/internal/nowhere"
	"github.com/siyep/nowhere-/core/internal/proxy"
	"github.com/siyep/nowhere-/core/internal/realm"
	"github.com/siyep/nowhere-/core/internal/service"
	"github.com/siyep/nowhere-/core/internal/snell"
	"github.com/siyep/nowhere-/core/internal/xray"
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
		answer, err := opts.prompter(stderr).Line(loc.T("清理 journal 日志，只保留最近 200M？") + " [y/N]: ")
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
		fmt.Fprintln(stderr, loc.T("清理失败"), err)
		return 1
	}
	_ = runner.Run(ctx, "journalctl", "--disk-usage")
	fmt.Fprintln(stdout, loc.T("日志清理完成"))
	return 0
}

func handleMaintenanceTimers(args []string, stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
	if len(args) != 1 || (args[0] != "install" && args[0] != "remove") {
		fmt.Fprintln(stderr, "usage: adam maintain timers <install|remove>")
		return 1
	}
	if os.Getenv("ADAM_ROOT_PREFIX") != "" || os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "maintenance timer changes require root on the live host")
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	interactive := opts.prompter(stderr).IsTerminal() && !opts.NonInteractive
	wait, stop := context.WithTimeout(ctx, 30*time.Second)
	lease, err := lock.Acquire(wait, maintenance.LockPath)
	stop()
	if err != nil {
		if interactive && errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			fmt.Fprintln(stderr, loc.T("另一个维护或安装任务正在运行"))
		}
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer lease.Close()
	binary, err := os.Executable()
	if err == nil {
		timers := maintenance.Timers{
			Init:       service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE")),
			Executable: binary,
			Runner:     execx.Runner{Out: stdout, Err: stderr},
		}
		if interactive {
			timers.ReportCron = func(path string) { fmt.Fprintln(stdout, loc.T("已写入 cron 维护任务："), path) }
		}
		if args[0] == "install" {
			watchdog, stateErr := maintenance.WatchdogEnabled()
			if stateErr != nil {
				err = stateErr
			} else {
				err = timers.Install(ctx, watchdog)
			}
		} else {
			err = timers.Remove(ctx)
		}
	}
	if err != nil {
		if interactive && errors.Is(err, maintenance.ErrNoScheduler) {
			fmt.Fprintln(stderr, loc.T("未检测到可用的维护调度器，可手动执行 adam maintain 或 adam watchdog"))
		}
		fmt.Fprintln(stderr, err)
		return 1
	}
	if args[0] == "remove" {
		fmt.Fprintln(stdout, loc.T("移除定时器后，Nowhere 和 Xray 的计划证书同步与续期将停止；请在到期前手动续期或重装定时器"))
	}
	fmt.Fprintln(stdout, loc.T("维护定时任务已更新"))
	return 0
}

func handleMaintenanceAlerts(action string, stdout, stderr io.Writer) int {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	root := os.Getenv("ADAM_ROOT_PREFIX")
	var err error
	switch action {
	case "cert-check":
		if root != "" {
			root, err = isolatedRoot(root)
		}
		if err == nil {
			err = maintenance.CheckCertificates(ctx, stdout, root)
		}
	case "notify-test":
		if root != "" {
			err = fmt.Errorf("notification tests require a live host")
			break
		}
		var notifier maintenance.Notifier
		notifier, err = maintenance.LoadNotifier(maintenance.NotifyPath)
		if err == nil {
			err = notifier.Send(ctx, "Adam test notification", "Maintenance notifications are configured.", true)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func handleMaintenanceJob(action string, stdout, stderr io.Writer) int {
	return runMaintenanceJob(action, stdout, stderr, nil)
}

func handleModuleRepair(action, title string, stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
	ui := opts.prompter(stderr)
	if opts.NonInteractive || !ui.IsTerminal() {
		return handleMaintenanceJob(action, stdout, stderr)
	}
	guide{stdout, ui, loc}.heading(title)
	return runMaintenanceJob(action, stdout, stderr, &loc)
}

func runMaintenanceJob(action string, stdout, stderr io.Writer, loc *i18n.Localizer) int {
	if os.Getenv("ADAM_ROOT_PREFIX") != "" || os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "maintenance requires root on the live host")
		return 1
	}
	binary, err := os.Executable()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	timeout := 5 * time.Minute
	if action == "maintain" {
		timeout = 30 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var progress func(string, ...any)
	if loc != nil {
		progress = (guide{out: stdout, loc: *loc}).serviceProgress
	}
	manager := maintenanceManager(binary, stdout, stderr, progress)
	if loc != nil {
		if action == "repair" {
			fmt.Fprintln(stdout, loc.T("全局一键修复（全部已安装组件）"))
		}
		manager.RepairStatus = func(c maintenance.Component, err error) {
			if err == nil {
				fmt.Fprintln(stdout, c.Unit, loc.T("已修复"))
				return
			}
			switch manager.Control.Init {
			case "systemd":
				fmt.Fprintln(stderr, c.Unit, loc.T("修复失败，请查看日志："), "journalctl -u", c.Unit, "-n 30 --no-pager")
			case "openrc":
				fmt.Fprintln(stderr, c.Unit, loc.T("修复失败，请检查服务状态："), "rc-service", c.Unit, "status")
			}
		}
		manager.RepairSummary = func(repaired, failed int) {
			if repaired+failed == 0 {
				fmt.Fprintln(stdout, loc.T("未检测到已安装的服务组件，已刷新共享维护配置"))
				return
			}
			fmt.Fprintf(stdout, "%s %d/%d %s", loc.T("全局修复完成："), repaired, repaired+failed, loc.T("个组件已修复"))
			if failed > 0 {
				fmt.Fprintf(stdout, ", %d %s", failed, loc.T("个仍异常"))
			}
			fmt.Fprintln(stdout)
		}
		manager.WatchdogPassed = func(checked int) {
			if checked == 0 {
				fmt.Fprintln(stdout, loc.T("暂无已启用的受管服务需要巡检"))
				return
			}
			fmt.Fprintln(stdout, loc.T("保活巡检通过：全部"), checked, loc.T("个已启用服务运行正常"))
		}
	}
	switch action {
	case "watchdog":
		err = manager.Watchdog(ctx)
	case "maintain":
		err = manager.Daily(ctx)

	case "repair":
		err = manager.Repair(ctx, "")
	case "snell-repair":
		err = manager.Repair(ctx, "snell")
	case "tunnel-repair":
		err = manager.Repair(ctx, "tunnel")
	case "xray-repair":
		err = manager.Repair(ctx, "xray")
	case "realm-repair":
		err = manager.Repair(ctx, "realm")
	case "caddy-repair":
		err = manager.Repair(ctx, "caddy")
	case "nowhere-repair":
		err = manager.Repair(ctx, "nowhere")
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

func maintenanceManager(binary string, stdout, stderr io.Writer, progress func(string, ...any)) maintenance.Manager {
	init := service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE"))
	runner := execx.Runner{Out: stdout, Err: stderr}
	return maintenance.Manager{
		Output:  stdout,
		Control: service.Controller{Init: init, Progress: progress},
		Timers:  maintenance.Timers{Init: init, Executable: binary, Runner: runner},
		RepairComponent: func(ctx context.Context, component maintenance.Component, componentInit string) error {
			control := service.Controller{Init: componentInit, Runner: runner, Progress: progress}
			switch component.Name {
			case "snell":
				return snell.Repair(ctx, control)
			case "xray":
				return xray.Repair(ctx, control)
			case "tunnel":
				return proxy.RepairTunnel(ctx, control, binary)
			case "realm":
				return realm.Repair(ctx, control)
			case "caddy":
				return proxy.RepairCaddy(ctx, control)
			case "nowhere":
				return nowhere.Repair(ctx, control, binary)
			default:
				return fmt.Errorf("unknown component %s", component.Name)
			}
		},
	}
}

// ensureMaintenanceSchedule keeps successful provisioning usable when the
// host is a container without a scheduler.
func ensureMaintenanceSchedule(executable string, control service.Controller) {
	if control.Init == "none" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	lease, err := lock.Acquire(ctx, maintenance.LockPath)
	if err == nil {
		defer lease.Close()
		watchdog, stateErr := maintenance.WatchdogEnabled()
		err = stateErr
		if err == nil {
			timers := maintenance.Timers{Init: control.Init, Executable: executable, Runner: control.Runner}
			err = timers.Install(ctx, watchdog)
		}
	}
	if err != nil && !errors.Is(err, maintenance.ErrNoScheduler) && control.Runner.Err != nil {
		fmt.Fprintln(control.Runner.Err, err)
	}
}
