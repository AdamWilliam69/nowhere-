package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unicode"

	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/prompt"
)

const menuDivider = "──────────────────────────────────────────────────────────────"

type guide struct {
	out io.Writer
	ui  *prompt.Prompter
	loc i18n.Localizer
}

func (g guide) print(messages ...string) {
	for _, message := range messages {
		fmt.Fprintln(g.out, g.loc.T(message))
	}
}

func (g guide) heading(message string) {
	fmt.Fprintln(g.out)
	if g.ui.IsTerminal() {
		fmt.Fprintf(g.out, "\033[1;36m%s\033[0m\n", g.loc.T(message))
	} else {
		g.print(message)
	}
	g.print(menuDivider)
}

func (g guide) menuHeading(title string) {
	if g.ui.IsTerminal() && os.Getenv("TERM") != "dumb" {
		fmt.Fprint(g.out, "\033[2J\033[H")
	}
	g.heading(title)
}

func (g guide) menuNumber(max int) (int, error) {
	answer, err := g.ui.Line(fmt.Sprintf("%s [0-%d]: ", g.loc.T("请选择"), max))
	if err != nil {
		return 0, err
	}
	index, err := strconv.Atoi(strings.TrimSpace(answer))
	if err != nil || index < 0 || index > max {
		g.print("无效选择")
		return -1, nil
	}
	return index, nil
}

func (g guide) pause() error {
	if !g.ui.IsTerminal() {
		return nil
	}
	_, err := g.ui.Line(g.loc.T("按回车返回菜单...") + " ")
	return err
}

func (g guide) preflight(component, binary, dir string, assumeYes bool) error {
	fmt.Fprintf(g.out, "%s %s | %s %s | %s %s | %s %s\n", g.loc.T("安装预检："), component,
		g.loc.T("架构:"), runtime.GOARCH, g.loc.T("二进制:"), binary, g.loc.T("配置目录:"), dir)
	free := min(freeDiskMiB(filepath.Dir(binary)), freeDiskMiB(dir))
	switch {
	case free < 30:
		return fmt.Errorf("%s %dMB%s", g.loc.T("磁盘剩余空间严重不足（仅"), free, g.loc.T(" < 30MB），已中止安装以避免损坏配置"))
	case free < 200:
		fmt.Fprintf(g.out, "%s%dMB%s\n", g.loc.T("目标分区剩余空间偏低（"), free, g.loc.T(" < 200MB），建议先清理日志或磁盘后再安装"))
		if g.ui.IsTerminal() && !assumeYes {
			ok, err := g.confirm("仍要继续安装？", false)
			if err != nil {
				return err
			}
			if !ok {
				return errWizardCanceled
			}
		}
	}
	return nil
}

func freeDiskMiB(path string) uint64 {
	for {
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			var stats syscall.Statfs_t
			if syscall.Statfs(path, &stats) == nil && stats.Bsize > 0 {
				return uint64(stats.Bavail) * uint64(stats.Bsize) / (1024 * 1024)
			}
			break
		}
		parent := filepath.Dir(path)
		if parent == path {
			break
		}
		path = parent
	}
	return ^uint64(0)
}

func (g guide) line(label string) (string, error) {
	value, err := g.ui.Line(g.loc.T(label) + " ")
	return strings.TrimSpace(value), err
}

func (g guide) field(label, fallback string, valid func(string) bool, invalid string) (string, error) {
	for {
		display := g.loc.T(label)
		if fallback != "" {
			display += " [" + fallback + "]"
		}
		value, err := g.ui.Line(display + ": ")
		if err != nil {
			return "", err
		}
		value = strings.TrimSpace(value)
		if value == "" {
			value = fallback
		}
		if valid == nil || valid(value) {
			return value, nil
		}
		g.print(invalid)
	}
}

type choice struct {
	value, label string
}

func (g guide) choose(title, fallback string, choices ...choice) (string, error) {
	g.print(title)
	defaultNumber := ""
	for i, option := range choices {
		number := strconv.Itoa(i + 1)
		if option.value == "0" {
			number = "0"
		}
		fmt.Fprintf(g.out, "  %s) %s\n", number, g.loc.T(option.label))
		if option.value == fallback {
			defaultNumber = number
		}
	}
	for {
		value, err := g.field("请选择", defaultNumber, nil, "")
		if err != nil {
			return "", err
		}
		for i, option := range choices {
			if value == option.value || value == strconv.Itoa(i+1) && option.value != "0" {
				return option.value, nil
			}
		}
		g.print("无效选择")
	}
}

func (g guide) confirm(label string, defaultYes bool) (bool, error) {
	suffix := " [y/N]: "
	if defaultYes {
		suffix = " [Y/n]: "
	}
	answer, err := g.ui.Line(g.loc.T(label) + suffix)
	answer = strings.TrimSpace(answer)
	return answer == "" && defaultYes || yes(answer), err
}

func (g guide) port(label, fallback string) (string, error) {
	return g.field(label, fallback, validPort, "端口不合法（1-65535）")
}

func validPort(value string) bool {
	port, err := strconv.ParseUint(value, 10, 16)
	return err == nil && port > 0
}

func displayWidth(label string) int {
	width := 0
	for _, r := range label {
		width++
		if unicode.Is(unicode.Han, r) || r >= '！' && r <= '～' || strings.ContainsRune("、。【】✅", r) {
			width++
		}
	}
	return width
}

func (g guide) banner(labels ...string) {
	width := 62
	for _, label := range labels {
		width = max(width, displayWidth(label)+4)
	}
	if g.ui.IsTerminal() {
		fmt.Fprint(g.out, "\033[1;36m")
	}
	fmt.Fprintln(g.out, "╔"+strings.Repeat("═", width)+"╗")
	for _, label := range labels {
		padding := width - displayWidth(label)
		fmt.Fprintf(g.out, "║%s%s%s║\n", strings.Repeat(" ", padding/2), label, strings.Repeat(" ", (padding+1)/2))
	}
	fmt.Fprintln(g.out, "╚"+strings.Repeat("═", width)+"╝")
	if g.ui.IsTerminal() {
		fmt.Fprint(g.out, "\033[0m")
	}
}

func maybeEnableScriptUpdates(ctx context.Context, g guide, stderr io.Writer, assumeYes bool) {
	executable, err := os.Executable()
	if err != nil {
		return
	}
	manager := maintenanceManager(executable, g.out, stderr, nil)
	err = manager.AskScriptUpdates(ctx, func() (bool, error) {
		if assumeYes {
			return true, nil
		}
		return g.confirm("让本管理脚本每天自动从仓库拉取更新？（下载后校验完整性，仅替换为同版本或更新版本）", true)
	})
	if err != nil && err != io.EOF {
		fmt.Fprintln(stderr, err)
	}
}

func (g guide) retryDownloads(ctx context.Context, install func() (string, error)) (string, error) {
	for {
		version, err := install()
		var download *netdl.DownloadError
		if ctx.Err() != nil || !errors.As(err, &download) {
			return version, err
		}
		fmt.Fprintln(g.out, err)
		retry, promptErr := g.confirm("下载失败，是否立即重试？", true)
		if promptErr != nil || !retry {
			return version, errors.Join(err, promptErr)
		}
	}
}

func ruleDeletionLabel(g guide, id, listen, target string) string {
	return g.loc.T("确认删除规则 [") + id + "] " + listen + " -> " + target + g.loc.T("]？")
}

func (g guide) confirmOccupied(port int, protocol string) error {
	fmt.Fprintln(g.out, g.loc.T("端口"), fmt.Sprintf("%d/%s", port, protocol), g.loc.T("已被其他进程占用，服务仍可能无法绑定此端口。"))
	proceed, err := g.confirm("忽略占用强制继续？", false)
	if err != nil {
		return err
	}
	if !proceed {
		g.print("已取消")
		return errWizardCanceled
	}
	return nil
}
