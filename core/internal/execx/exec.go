// Package execx runs host tools with literal argument vectors.
package execx

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
)

// Runner connects external tools to the caller's streams.
type Runner struct {
	In       io.Reader
	Out      io.Writer
	Err      io.Writer
	Env      []string
	UnsetEnv []string
}

func (r Runner) environment() []string {
	values := os.Environ()
	if len(r.UnsetEnv) > 0 {
		values = slices.DeleteFunc(values, func(pair string) bool {
			name, _, _ := strings.Cut(pair, "=")
			return slices.Contains(r.UnsetEnv, name)
		})
	}
	return append(values, r.Env...)
}

func (r Runner) Run(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = r.In, r.Out, r.Err
	cmd.Env = r.environment()
	return cmd.Run()
}

func (r Runner) Output(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin, cmd.Stderr = r.In, r.Err
	cmd.Env = r.environment()
	return cmd.Output()
}

func (r Runner) CombinedOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin, cmd.Env = r.In, r.environment()
	return cmd.CombinedOutput()
}

// ExitCode reports a tool's exit status. The second result is false if it could not start.
func ExitCode(err error) (int, bool) {
	if err == nil {
		return 0, true
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), true
	}
	return 0, false
}
