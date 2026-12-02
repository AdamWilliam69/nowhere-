package contract

import (
	"errors"
	"os/exec"
)

var errNoMatch = errors.New("pattern did not match")

// These contracts assert on command output and text files with the same pattern
// semantics that users rely on when piping Adam to grep. Commands run directly.
func (f *fixture) grep(input string, args ...string) result {
	r := f.commandWith(nil, input, false, append([]string{"grep"}, args...)...)
	var exit *exec.ExitError
	if errors.As(r.err, &exit) && exit.ExitCode() == 1 {
		r.err = errNoMatch
	}
	return r
}

func (f *fixture) sed(input string, args ...string) result {
	return f.commandWith(nil, input, false, append([]string{"sed"}, args...)...)
}
