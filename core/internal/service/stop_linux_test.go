package service

import (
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

	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Fatal(err)
	}
	sleep, err = filepath.EvalSymlinks(sleep)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(sleep)
	if err != nil {
		t.Fatal(err)
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	linkedDir := filepath.Join(dir, "linked-directory")
	if err := os.Symlink(realDir, linkedDir); err != nil {
		t.Fatal(err)
	}
	const daemon = "managed-daemon"
	executable := filepath.Join(linkedDir, daemon)
	actual := filepath.Join(realDir, daemon)
	if err := os.WriteFile(actual, raw, 0o700); err != nil {
		t.Fatal(err)
	}
	managed := exec.Command(executable, "30")
	if err := managed.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = managed.Process.Kill()
		_ = managed.Wait()
	}()
	if matches, err := managedExecutable(managed.Process.Pid, actual, false); err != nil || !matches {
		t.Fatalf("managed fixture was not identified before stop: matches=%t error=%v", matches, err)
	}
	unrelated := exec.Command(sleep, "30")
	if err := unrelated.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = unrelated.Process.Kill()
		_ = unrelated.Wait()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	var stderr bytes.Buffer
	ctl := Controller{Init: "openrc", Runner: execx.Runner{Err: &stderr}}
	if err := ctl.Control(ctx, "is-active", "managed-test-unit"); err != nil {
		t.Fatalf("status fixture failed: %v, stderr %q", err, stderr.String())
	}
	if err := ctl.Control(ctx, "stop", "managed-test-unit"); err == nil {
		t.Fatalf("stop fixture unexpectedly succeeded, stderr %q", stderr.String())
	}
	stderr.Reset()
	if err := os.Remove(logPath); err != nil {
		t.Fatal(err)
	}
	if err := ctl.StopManaged(ctx, executable, "managed-test-unit"); err != nil {
		t.Fatal(err)
	}
	if matches, err := managedExecutable(managed.Process.Pid, actual, false); err != nil || matches {
		t.Fatalf("managed process was not stopped: matches=%t error=%v", matches, err)
	}
	if matches, err := managedExecutable(unrelated.Process.Pid, sleep, false); err != nil || !matches {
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
