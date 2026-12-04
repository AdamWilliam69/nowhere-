package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/clientexport"
	"github.com/siyep/nowhere-/core/internal/i18n"
)

func handleClientExport(args []string, stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
	var format string
	ui := opts.prompter(stderr)
	interactive := ui.IsTerminal() && !opts.NonInteractive
	switch len(args) {
	case 1:
		format = args[0]
	case 0:
		if opts.NonInteractive {
			fmt.Fprintln(stderr, "usage: adam export <mihomo|singbox|surge>")
			return 1
		}
		if interactive {
			fmt.Fprintln(stderr, loc.T("导出多客户端配置片段"))
		}
		fmt.Fprintln(stderr, "1) Mihomo / Clash Meta\n2) sing-box\n3) Surge\n0)", loc.T("取消"))
		answer, err := ui.Line(loc.T("选择导出格式") + " [0-3]: ")
		if err != nil && err != io.EOF {
			fmt.Fprintln(stderr, err)
			return 1
		}
		switch strings.TrimSpace(answer) {
		case "1":
			format = "mihomo"
		case "2":
			format = "singbox"
		case "3":
			format = "surge"
		case "", "0":
			return 0
		default:
			fmt.Fprintln(stderr, loc.T("无效选择"))
			return 1
		}
	default:
		fmt.Fprintln(stderr, "usage: adam export <mihomo|singbox|surge>")
		return 1
	}
	root := os.Getenv("ADAM_ROOT_PREFIX")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	version := strings.TrimSuffix(CoreVersion, "-core")
	data, err := clientexport.Render(ctx, format, root, version)
	if err == nil {
		_, err = io.WriteString(stdout, data)
	}
	if err != nil {
		if interactive && errors.Is(err, clientexport.ErrFormat) {
			fmt.Fprintln(stderr, loc.T("不支持的导出格式（可用: mihomo / singbox / surge）:"), format)
		} else {
			fmt.Fprintln(stderr, err)
		}
		return 1
	}
	return 0
}
