package ports

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/AdamWilliam69/nowhere-/core/internal/config"
)

// Reservation represents one managed TCP or UDP port ownership entry.
type Reservation struct {
	Service string `json:"service"`
	Port    int    `json:"port"`
	Proto   string `json:"proto"` // tcp | udp
}

func (r Reservation) Spec() string {
	return fmt.Sprintf("%d/%s", r.Port, r.Proto)
}

// Registry is the unified port reservation truth table.
type Registry struct {
	Entries []Reservation
}

// Paths locates service config files for building the unified registry.
type Paths struct {
	NowhereEnv   string
	SnellConf    string
	SnellPortDir string
	SSHPorts     []int
}

// Collect reads managed ports across SSH, Nowhere, and Snell into a deduplicated sorted Registry.
func Collect(p Paths) Registry {
	seen := make(map[string]bool)
	var list []Reservation
	add := func(svc string, port int, proto string) {
		if port < 1 || port > 65535 {
			return
		}
		k := fmt.Sprintf("%s|%d|%s", svc, port, proto)
		if seen[k] {
			return
		}
		seen[k] = true
		list = append(list, Reservation{Service: svc, Port: port, Proto: proto})
	}
	sshPorts := p.SSHPorts
	if len(sshPorts) == 0 {
		sshPorts = []int{22}
	}
	for _, sp := range sshPorts {
		add("ssh", sp, "tcp")
	}
	if p.NowhereEnv != "" {
		if kv, err := config.ParseSafeEnvFile(p.NowhereEnv, nil); err == nil {
			mode := kv["PORT_MODE_VALUE"]
			netMode := kv["NET_VALUE"]
			if netMode == "" {
				netMode = "mix"
			}
			if mode == "split" {
				if tp, err := strconv.Atoi(kv["TCP_PORT_VALUE"]); err == nil {
					add("nowhere", tp, "tcp")
				}
				if up, err := strconv.Atoi(kv["UDP_PORT_VALUE"]); err == nil {
					add("nowhere", up, "udp")
				}
			} else if port, err := strconv.Atoi(kv["PORT_VALUE"]); err == nil {
				if netMode == "mix" || netMode == "tcp" {
					add("nowhere", port, "tcp")
				}
				if netMode == "mix" || netMode == "udp" {
					add("nowhere", port, "udp")
				}
			}
			if kv["TLS_MODE_VALUE"] == "2" && kv["CERT_METHOD_VALUE"] == "letsencrypt-http" {
				add("nowhere", 80, "tcp")
			}
		}
	}
	if p.SnellConf != "" {
		if sp := parseSnellListenPort(p.SnellConf); sp > 0 {
			add("snell", sp, "tcp")
		}
	}
	if p.SnellPortDir != "" {
		if matches, err := filepath.Glob(filepath.Join(p.SnellPortDir, "*.conf")); err == nil {
			for _, m := range matches {
				if sp := parseSnellListenPort(m); sp > 0 {
					add("snell", sp, "tcp")
				}
			}
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Service != list[j].Service {
			return list[i].Service < list[j].Service
		}
		if list[i].Port != list[j].Port {
			return list[i].Port < list[j].Port
		}
		return list[i].Proto < list[j].Proto
	})
	return Registry{Entries: list}
}

func parseSnellListenPort(path string) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "listen") {
			continue
		}
		idx := strings.LastIndexByte(line, ':')
		if idx < 0 {
			continue
		}
		if p, err := strconv.Atoi(strings.TrimSpace(line[idx+1:])); err == nil && p >= 1 && p <= 65535 {
			return p
		}
	}
	return 0
}

// CheckConflict checks if port/proto is owned by any service other than excludeService.
func (r Registry) CheckConflict(port int, proto, excludeService string) (string, bool) {
	for _, e := range r.Entries {
		if e.Service == excludeService {
			continue
		}
		if e.Port == port && e.Proto == proto {
			return e.Service, true
		}
	}
	return "", false
}

// BuildSyncCommands returns ordered firewall commands for ufw or firewalld, always placing SSH ports FIRST.
func (r Registry) BuildSyncCommands(backend string) ([][]string, error) {
	var sshSpecs, otherSpecs []string
	seenSpec := make(map[string]bool)
	for _, e := range r.Entries {
		sp := e.Spec()
		if seenSpec[sp] {
			continue
		}
		seenSpec[sp] = true
		if e.Service == "ssh" {
			sshSpecs = append(sshSpecs, sp)
		} else {
			otherSpecs = append(otherSpecs, sp)
		}
	}
	if len(sshSpecs) == 0 {
		return nil, fmt.Errorf("no SSH ports registered; aborting firewall sync to prevent lockout")
	}
	var cmds [][]string
	switch backend {
	case "ufw":
		for _, sp := range sshSpecs {
			cmds = append(cmds, []string{"ufw", "allow", sp})
		}
		for _, sp := range otherSpecs {
			cmds = append(cmds, []string{"ufw", "allow", sp})
		}
	case "firewalld":
		for _, sp := range sshSpecs {
			cmds = append(cmds, []string{"firewall-cmd", "--permanent", "--add-port=" + sp})
		}
		for _, sp := range otherSpecs {
			cmds = append(cmds, []string{"firewall-cmd", "--permanent", "--add-port=" + sp})
		}
		cmds = append(cmds, []string{"firewall-cmd", "--reload"})
	default:
		return nil, nil
	}
	return cmds, nil
}

// WriteReservedPorts writes net.ipv4.ip_local_reserved_ports for all non-SSH managed ports.
func (r Registry) WriteReservedPorts(sysctlFile string) (string, error) {
	pMap := make(map[int]bool)
	var nums []int
	for _, e := range r.Entries {
		if e.Service == "ssh" || pMap[e.Port] {
			continue
		}
		pMap[e.Port] = true
		nums = append(nums, e.Port)
	}
	sort.Ints(nums)
	if len(nums) == 0 {
		_ = os.Remove(sysctlFile)
		return "", nil
	}
	parts := make([]string, len(nums))
	for i, n := range nums {
		parts[i] = strconv.Itoa(n)
	}
	csv := strings.Join(parts, ",")
	if err := os.MkdirAll(filepath.Dir(sysctlFile), 0o755); err != nil {
		return "", err
	}
	body := fmt.Sprintf("# Managed by adam-core Unified Port Registry\nnet.ipv4.ip_local_reserved_ports = %s\n", csv)
	return csv, os.WriteFile(sysctlFile, []byte(body), 0o644)
}
