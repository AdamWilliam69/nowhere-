package ports

import (
	"context"
	"errors"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/service"
)

// HTTPChallenge temporarily admits TCP/80 for a standalone ACME operation.
func HTTPChallenge(ctx context.Context, operation func() error) (result error) {
	runner := execx.Runner{Env: []string{"LC_ALL=C"}}
	var program string
	var closeArgs []string
	switch service.DetectFirewall() {
	case "ufw":
		program = "ufw"
		firewall := Firewall{Runner: runner}
		active, err := firewall.Active(ctx)
		if err != nil || !active {
			return operation()
		}
		out, err := runner.Output(ctx, program, "show", "added")
		if err != nil {
			return err
		}
		for _, rule := range parseUFWAdded(string(out)) {
			if rule.allows(80, "tcp") {
				return operation()
			}
		}
		if err := runner.Run(ctx, program, "allow", "80/tcp"); err != nil {
			return err
		}
		closeArgs = []string{"--force", "delete", "allow", "80/tcp"}
	case "firewalld":
		program = "firewall-cmd"
		if runner.Run(ctx, program, "--state") != nil || runner.Run(ctx, program, "--query-port=80/tcp") == nil {
			return operation()
		}
		// Firewalld reclaims the rule even if Adam is interrupted.
		if err := runner.Run(ctx, program, "--add-port=80/tcp", "--timeout=600"); err != nil {
			return err
		}
		closeArgs = []string{"--remove-port=80/tcp"}
	default:
		return operation()
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		result = errors.Join(result, runner.Run(cleanup, program, closeArgs...))
	}()
	return operation()
}
