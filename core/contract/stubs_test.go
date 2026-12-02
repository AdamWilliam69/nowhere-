package contract

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

// Stub executables are copies of the Go test binary with a handler ID in a
// trailer. The ID survives a managed binary being copied or renamed to .previous.
const stubMarker = "\nAdam contract stub: "

type stubHandler func(*fixture, string, []string) int

var stubHandlers = map[string]stubHandler{
	"noop": func(*fixture, string, []string) int { return 0 },
	"tcpfit-syntax": func(f *fixture, _ string, args []string) int {
		equal(f, strings.Join(args[:4], " "), "--noprofile --norc -n --")
		// Production asks Bash to validate the external TCPFit release. Alpine
		// ships a POSIX shell, which is sufficient for the fixture asset.
		f.success(f.command("/bin/sh", "-n", args[4]))
		return 0
	},
}

func TestMain(m *testing.M) {
	id, err := stubID()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if id != "" {
		handler := stubHandlers[id]
		if handler == nil {
			fmt.Fprintf(os.Stderr, "unknown test stub %q\n", id)
			os.Exit(2)
		}
		os.Exit(handler(&fixture{}, os.Args[0], os.Args[1:]))
	}
	os.Exit(m.Run())
}

func stubID() (string, error) {
	exe, err := os.Open("/proc/self/exe")
	if err != nil {
		return "", err
	}
	defer exe.Close()
	if _, err := exe.Seek(-192, io.SeekEnd); err != nil {
		return "", err
	}
	tail, err := io.ReadAll(exe)
	if err != nil {
		return "", err
	}
	_, id, found := bytes.Cut(tail, []byte(stubMarker))
	if !found || !bytes.HasSuffix(id, []byte("\n")) || bytes.Count(id, []byte("\n")) != 1 {
		return "", nil
	}
	return string(bytes.TrimSuffix(id, []byte("\n"))), nil
}

func (f *fixture) stub(path, id string) {
	if f.t != nil {
		f.t.Helper()
	}
	source, err := os.Open("/proc/self/exe")
	f.check(err)
	defer source.Close()
	// A test can replace a stub with another legacy version at the same path.
	mode := os.FileMode(0o755)
	exe, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	f.check(err)
	_, copyErr := io.Copy(exe, source)
	_, writeErr := fmt.Fprint(exe, stubMarker, id, "\n")
	f.check(copyErr)
	f.check(writeErr)
	f.check(exe.Close())
}
