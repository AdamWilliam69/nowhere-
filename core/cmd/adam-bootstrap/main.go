// adam-bootstrap installs a verified native Adam binary on hosts without Go.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/selfupdate"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("adam-bootstrap", flag.ContinueOnError)
	tag := flags.String("tag", os.Getenv("ADAM_TAG"), "official Adam release tag")
	flags.Func("version", "official Adam release version", func(value string) error {
		*tag = "nowhereV" + strings.TrimPrefix(value, "v")
		return nil
	})
	local := flags.String("from-local", "", "local adam-core binary")
	dir := flags.String("install-dir", os.Getenv("ADAM_INSTALL_DIR"), "absolute installation directory (default /usr/local/bin)")
	launch := false
	for _, arg := range args {
		if arg == "--" {
			launch = true
			break
		}
	}
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return nil
		}
		return err
	}
	if !launch && flags.NArg() != 0 {
		return fmt.Errorf("prefix Adam arguments with --")
	}
	if *dir == "" {
		*dir = "/usr/local/bin"
	}
	if !filepath.IsAbs(*dir) {
		return fmt.Errorf("installation directory must be absolute")
	}
	if *local == "" && !selfupdate.ValidReleaseTag(*tag) {
		return fmt.Errorf("supply an official Adam release with --tag")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Minute)
	defer cancel()

	if err := install(ctx, *local, *dir, *tag); err != nil {
		return err
	}
	if launch {
		path := filepath.Join(*dir, "adam-core")
		return syscall.Exec(path, append([]string{path}, flags.Args()...), os.Environ())
	}
	return nil
}

func install(ctx context.Context, local, dir, tag string) error {
	work, err := os.MkdirTemp("", "adam-bootstrap-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	candidate := filepath.Join(work, "adam-core")
	if local != "" {
		tag = ""
		if err := copyLocal(local, candidate); err != nil {
			return err
		}
	} else if err := downloadCore(ctx, tag, candidate); err != nil {
		return err
	}
	if err := netdl.VerifyELF(candidate); err != nil {
		return err
	}
	if err := os.Chmod(candidate, 0o755); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, candidate, "install-core", "--dir", dir, "--tag", tag)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

func copyLocal(path, destination string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("local adam-core must be a regular file")
	}
	input, err := os.Open(path)
	if err != nil {
		return err
	}
	defer input.Close()
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(output, input)
	closeErr := output.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func downloadCore(ctx context.Context, tag, path string) error {
	name := "adam-core-linux-" + runtime.GOARCH
	base := "https://github.com/siyep/nowhere-/releases/download/" + tag + "/"
	client := netdl.New()
	sums, err := client.Read(ctx, base+name+".sha256", 64<<10)
	if err != nil {
		sums, err = client.Read(ctx, base+"SHA256SUMS", 64<<10)
		if err != nil {
			return fmt.Errorf("release checksum is unavailable: %w", err)
		}
	}
	digest := netdl.FileChecksum(string(sums), name, false)
	if !strings.HasPrefix(digest, "sha256:") {
		return fmt.Errorf("release checksum for %s is missing", name)
	}
	return client.Download(ctx, base+name, path, digest, 32<<20)
}
