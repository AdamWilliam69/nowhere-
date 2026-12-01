// Package clientexport renders client configuration from persisted service state.
package clientexport

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/netdl"
)

type xrayNode struct {
	port   int
	name   string
	values map[string]string
}

type snellNode struct {
	port, major           int
	name, host, psk, mode string
}

type inventory struct {
	host    string
	xray    []xrayNode
	snell   []snellNode
	nowhere bool
}

func Render(ctx context.Context, format, root, version string) (string, error) {
	switch format {
	case "mihomo", "clash", "singbox", "sing-box", "surge":
	default:
		return "", fmt.Errorf("unsupported client export format %q", format)
	}
	st := load(ctx, root)
	switch format {
	case "mihomo", "clash":
		return st.mihomo(version), nil
	case "surge":
		return st.surge(version), nil
	default:
		return st.singbox()
	}
}

func load(ctx context.Context, root string) inventory {
	xray := filepath.Join(root, "/etc/adam-xray")
	xstate, _ := config.ParseSafeEnvFile(filepath.Join(xray, "adam-xray.env"), nil)
	st := inventory{host: xstate["XRAY_PUBLIC_HOST"]}
	nodes, _ := os.ReadDir(filepath.Join(xray, "nodes"))
	for _, entry := range nodes {
		tag, matched := strings.CutSuffix(entry.Name(), ".env")
		if !matched || tag == "" || !entry.Type().IsRegular() {
			continue
		}
		kv, err := config.ParseSafeEnvFile(filepath.Join(xray, "nodes", entry.Name()), nil)
		if err != nil {
			continue
		}
		port := parsePort(kv["N_PORT"])
		if port == 0 {
			continue
		}
		st.xray = append(st.xray, xrayNode{port, first(kv["N_NAME"], tag), kv})
	}
	conf := filepath.Join(root, "/etc/snell")
	cfg, _ := config.ParseSafeEnvFile(filepath.Join(conf, "adam-snell.env"), nil)
	if st.host == "" && root == "" && (len(st.xray) != 0 || fileExists(filepath.Join(conf, "snell-server.conf"))) {
		st.host = netdl.PublicHost(ctx)
	}
	st.host = first(st.host, "YOUR_SERVER_IP")
	st.snell = readSnell(conf, cfg, st.host)
	role, _ := os.ReadFile(filepath.Join(root, "/etc/nowhere/role"))
	st.nowhere = strings.TrimSpace(string(role)) != "egress" && fileExists(filepath.Join(root, "/etc/nowhere/nowhere.env"))
	return st
}

func readSnell(dir string, cfg map[string]string, fallbackHost string) []snellNode {
	major, err := strconv.Atoi(cfg["SNELL_MAJOR"])
	if err != nil || major <= 0 {
		major = 5
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "version.txt")); err == nil {
		ver := strings.TrimPrefix(strings.TrimSpace(string(raw)), "v")
		if n, err := strconv.Atoi(strings.SplitN(ver, ".", 2)[0]); err == nil && n > 0 {
			major = n
		}
	}
	host := first(cfg["SNELL_PUBLIC_HOST"], fallbackHost)
	name := first(cfg["SNELL_NODE_NAME"], fmt.Sprintf("Snell-v%d", major))
	var nodes []snellNode
	add := func(file string, extra bool) {
		kv := readINI(file)
		idx := strings.LastIndexByte(kv["listen"], ':')
		if idx < 0 {
			return
		}
		port := strings.TrimSpace(kv["listen"][idx+1:])
		if parsed := parsePort(port); parsed != 0 && kv["psk"] != "" {
			label := name
			if extra {
				label += fmt.Sprintf("-%d", parsed)
			}
			nodes = append(nodes, snellNode{parsed, major, label, host, kv["psk"], first(kv["mode"], "default")})
		}
	}
	add(filepath.Join(dir, "snell-server.conf"), false)
	extra := filepath.Join(dir, "ports")
	entries, _ := os.ReadDir(extra)
	for _, entry := range entries {
		if entry.Type().IsRegular() && strings.HasSuffix(entry.Name(), ".conf") {
			add(filepath.Join(extra, entry.Name()), true)
		}
	}
	return nodes
}

func readINI(path string) map[string]string {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 65536 {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	values := make(map[string]string)
	for line := range strings.SplitSeq(string(data), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && !strings.HasPrefix(k, "#") && !strings.HasPrefix(k, ";") {
			values[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return values
}

func fileExists(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}

func parsePort(raw string) int {
	n, err := strconv.ParseUint(raw, 10, 16)
	if err != nil {
		return 0
	}
	return int(n)
}

func first(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}
