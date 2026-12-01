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
	flag := "-tln"
	if proto == "udp" {
		flag = "-uln"
	}
	var ssErr error
	if root == "" {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		var out []byte
		out, ssErr = (execx.Runner{}).Output(ctx, "ss", "-H", flag)
		if ssErr == nil {
			for line := range strings.SplitSeq(string(out), "\n") {
				fields := strings.Fields(line)
				if len(fields) >= 4 && portNumber(endpointPort(fields[3])) == port {
					return true, nil
				}
			}
			return false, nil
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
