package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/packages"
	"github.com/siyep/nowhere-/core/internal/service"
)

func (g guide) qrEncoder(ctx context.Context) string {
	if path, err := exec.LookPath("qrencode"); err == nil {
		return path
	}
	if os.Geteuid() == 0 && os.Getenv("ADAM_ROOT_PREFIX") == "" {
		ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		manager := packages.Manager{
			Distro: service.DetectDistro("/etc/os-release"), Name: service.DetectPkgMgr(),
			Runner: execx.Runner{Out: io.Discard, Err: io.Discard},
		}
		_ = manager.Install(ctx, "qrencode")
	}
	path, err := exec.LookPath("qrencode")
	if err != nil {
		g.print("二维码工具不可用，请复制上方链接导入")
	}
	return path
}

func (g guide) printQR(ctx context.Context, encoder, heading, link string, options ...string) {
	if link == "" || encoder == "" {
		return
	}
	// Reading the link from stdin keeps its credentials out of the process arguments.
	runner := execx.Runner{In: strings.NewReader(link), Err: io.Discard}
	code, err := runner.Output(ctx, encoder, append([]string{"-t", "ANSIUTF8"}, options...)...)
	if err != nil {
		g.print("二维码生成失败，请复制上方链接导入")
		return
	}
	fmt.Fprintln(g.out)
	g.print(heading)
	fmt.Fprint(g.out, string(code))
}
