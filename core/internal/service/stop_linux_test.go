package service

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
)

func TestStopManagedRecoversFromOpenRCLauncherMismatch(t *testing.T) {
	dir := t.TempDir()
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	testProgram, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"rc-service", "rc-update"} {
		if err := os.Symlink(testProgram, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	logPath := filepath.Join(dir, "calls")
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("MOCK_COMMAND_LOG", logPath)
	t.Setenv("MOCK_RC_STOP_FAILURE", "1")
	t.Setenv("GORACE", "atexit_sleep_ms=0")

	raw, err := os.ReadFile(testProgram)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	startDaemon := func(name string) (*os.Process, string) {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, raw, 0o700); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(ctx, path)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		})
		if ready, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || ready != "ready\n" {
			t.Fatalf("%s did not start: %q (%v)", name, ready, err)
		}
		return cmd.Process, path
	}
	managed, actual := startDaemon("managed-test-daemon")
	unrelated, other := startDaemon("unrelated-test-daemon")
	linkedDir := filepath.Join(dir, "linked-directory")
	if err := os.Symlink(root, linkedDir); err != nil {
		t.Fatal(err)
	}
	executable := filepath.Join(linkedDir, filepath.Base(actual))

	var stderr bytes.Buffer
	ctl := Controller{Init: "openrc", Runner: execx.Runner{Err: &stderr}}
	if err := ctl.StopManaged(ctx, executable, "managed-test-unit"); err != nil {
		t.Fatal(err)
	}
	if matches, err := managedExecutable(managed.Pid, actual, false); err != nil || matches {
		t.Fatalf("managed process was not stopped: matches=%t error=%v", matches, err)
	}
	if matches, err := managedExecutable(unrelated.Pid, other, false); err != nil || !matches {
		t.Fatalf("unrelated process was affected: matches=%t error=%v", matches, err)
	}
	calls, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read stop fixture calls: %v, stderr %q", err, stderr.String())
	}
	if !strings.Contains(stderr.String(), "verifying and stopping managed PIDs directly") {
		t.Fatalf("stop failure was not reported: stderr %q, calls %q", stderr.String(), calls)
	}
	if !strings.Contains(string(calls), "rc-service managed-test-unit stop") ||
		!strings.Contains(string(calls), "rc-update del managed-test-unit default") {
		t.Fatalf("expected native stop and disable attempts, got %q", calls)
	}
}
