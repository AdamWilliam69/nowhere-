package ports

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/service"
)

// SSHPorts gathers valid SSH listen ports from the session, configuration and sockets.
func SSHPorts(ctx context.Context, root string) []int {
	seen := make(map[int]bool)
	add := func(raw string) {
		if port := portNumber(raw); port != 0 {
			seen[port] = true
		}
	}
	readPorts := func(contents string) {
		for line := range strings.SplitSeq(contents, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.EqualFold(fields[0], "port") {
				add(fields[1])
			}
		}
	}

	paths := configFiles(rooted(root, "/etc/ssh/sshd_config.d"), ".conf")
	paths = append(paths, rooted(root, "/etc/ssh/sshd_config"))
	for _, path := range paths {
		if data, err := os.ReadFile(path); err == nil {
			readPorts(string(data))
		}
	}

	if root == "" {
		if conn := strings.Fields(os.Getenv("SSH_CONNECTION")); len(conn) == 4 {
			add(conn[3])
		}
		ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		runner := execx.Runner{}
		if out, err := runner.Output(ctx, "sshd", "-T"); err == nil {
			readPorts(string(out))
		}
		if stat, err := os.Stat("/run/systemd/system"); err == nil && stat.IsDir() {
			for _, name := range []string{"ssh.socket", "sshd.socket"} {
				if runner.Run(ctx, "systemctl", "is-active", "--quiet", name) != nil &&
					runner.Run(ctx, "systemctl", "is-enabled", "--quiet", name) != nil {
					continue
				}
				if out, err := runner.Output(ctx, "systemctl", "show", "--property=Listen", "--value", name); err == nil {
					for _, field := range strings.Fields(string(out)) {
						add(endpointPort(field))
					}
				}
			}
		}
		if out, err := runner.Output(ctx, "ss", "-H", "-tlnp"); err == nil {
			for line := range strings.SplitSeq(string(out), "\n") {
				fields := strings.Fields(line)
				if len(fields) >= 6 && (strings.Contains(line, `"sshd"`) || strings.Contains(line, `"sshd-session"`)) {
					add(endpointPort(fields[3]))
				}
			}
		}
	}

	ports := make([]int, 0, len(seen))
	for port := range seen {
		ports = append(ports, port)
	}
	slices.Sort(ports)
	return ports
}

func endpointPort(endpoint string) string {
	return endpoint[strings.LastIndexByte(endpoint, ':')+1:]
}

// Listening checks socket addresses independently of whether the kernel shares process details.
func Listening(ctx context.Context, root string, port int, proto string) (bool, error) {
	return listeningOther(ctx, root, port, proto, "")
}

// ListeningOther excludes a service's verified process for a socket it already owns.
func ListeningOther(ctx context.Context, port int, proto, process string) (bool, error) {
	return listeningOther(ctx, "", port, proto, process)
}

func listeningOther(ctx context.Context, root string, port int, proto, process string) (bool, error) {
	flag := "-tln"
	if proto == "udp" {
		flag = "-uln"
	}
	if process != "" {
		flag += "p"
	}
	var ssErr error
	if root == "" {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		var out []byte
		runner := execx.Runner{}
		out, ssErr = runner.Output(ctx, "ss", "-H", flag)
		if ssErr == nil {
			hidden, visibleOwner := false, false
			for line := range strings.SplitSeq(string(out), "\n") {
				fields := strings.Fields(line)
				if len(fields) < 4 || portNumber(endpointPort(fields[3])) != port {
					continue
				}
				if process == "" {
					return true, nil
				}
				if _, users, visible := strings.Cut(line, "users:("); visible {
					visibleOwner = true
					if !onlyOwner(users, process) {
						return true, nil
					}
				} else {
					hidden = true
				}
			}
			// Some container mounts hide the process field even from the manager.
			return hidden && (visibleOwner || runner.Run(ctx, "pgrep", "-x", process) != nil), nil
		}
	}

	readable := false
	var procErr error
	for _, suffix := range []string{"", "6"} {
		path := rooted(root, "/proc/net/"+proto+suffix)
		found, err := procListening(path, proto, port)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				procErr = errors.Join(procErr, err)
			}
			continue
		}
		if found {
			if process != "" && (execx.Runner{}).Run(ctx, "pgrep", "-x", process) == nil {
				return false, nil
			}
			return true, nil
		}
		readable = true
	}
	if procErr != nil {
		return false, procErr
	}
	if !readable && root == "" {
		return false, fmt.Errorf("unable to inspect %s listeners: %w", proto, ssErr)
	}
	return false, nil
}

func onlyOwner(users, process string) bool {
	found := false
	for {
		_, remaining, ok := strings.Cut(users, "(\"")
		if !ok {
			return found
		}
		name, rest, ok := strings.Cut(remaining, "\",")
		if !ok || name != process {
			return false
		}
		found = true
		users = rest
	}
}

func procListening(path, proto string, port int) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) <= 3 || (proto == "tcp" && fields[3] != "0A") {
			continue
		}
		n, err := strconv.ParseUint(endpointPort(fields[1]), 16, 16)
		if err == nil && int(n) == port {
			return true, nil
		}
	}
	return false, scanner.Err()
}

// StopManaged verifies the daemon is gone and its configured sockets are closed.
func StopManaged(ctx context.Context, ctl service.Controller, owner, executable string, units ...string) error {
	r := CollectListeners(Discover(ctx, ""))
	if err := ctl.StopManaged(ctx, executable, units...); err != nil {
		return err
	}
	for _, entry := range r.Entries {
		if entry.Service != owner {
			continue
		}
		listening, err := Listening(ctx, "", entry.Port, entry.Proto)
		if err != nil {
			return fmt.Errorf("verify %s listener %s: %w", owner, entry.Spec(), err)
		}
		if listening {
			return fmt.Errorf("%s listener %s is still open", owner, entry.Spec())
		}
	}
	return nil
}
