package ports

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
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
	NowhereRole  string
	NowhereUnit  string
	SnellConf    string
	SnellPortDir string
	XrayNodes    string
	XrayForwards string
	RealmRules   string
	CaddySites   string
	ACMERenewal  string
	SSHPorts     []int
}

// Collect reads reservations from the manager's persisted configuration.
func Collect(p Paths) Registry {
	return collect(p, false)
}

// CollectListeners excludes certificate challenge ports that are only reserved temporarily.
func CollectListeners(p Paths) Registry {
	return collect(p, true)
}

func collect(p Paths, listenerOnly bool) Registry {
	seen := make(map[Reservation]bool)
	var list []Reservation
	add := func(svc string, port int, proto string) {
		if port < 1 || port > 65535 {
			return
		}
		entry := Reservation{Service: svc, Port: port, Proto: proto}
		if !seen[entry] {
			seen[entry] = true
			list = append(list, entry)
		}
	}
	sshPorts := p.SSHPorts
	if len(sshPorts) == 0 {
		sshPorts = []int{22}
	}
	for _, sp := range sshPorts {
		add("ssh", sp, "tcp")
	}
	collectNowhere(p, add, listenerOnly)
	main, extra := SnellPorts(p)
	add("snell", main, "tcp")
	for _, port := range extra {
		add("snell", port, "tcp")
	}
	if listenerOnly {
		p.ACMERenewal = ""
	}
	collectXray(p, add)
	collectForwardRules(p.RealmRules, "realm", "RULE_", add)
	collectCaddy(p.CaddySites, add)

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

// SnellPorts identifies the primary listener and instantiated systemd listeners.
func SnellPorts(p Paths) (int, []int) {
	main := parseSnellListenPort(p.SnellConf)
	var extra []int
	for _, entry := range configFiles(p.SnellPortDir, ".conf") {
		port := portNumber(strings.TrimSuffix(filepath.Base(entry), ".conf"))
		if port == 0 {
			port = parseSnellListenPort(entry)
		}
		if port != 0 {
			extra = append(extra, port)
		}
	}
	return main, extra
}

func parseSnellListenPort(path string) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != "listen" {
			continue
		}
		idx := strings.LastIndexByte(value, ':')
		if idx < 0 {
			continue
		}
		if p, err := strconv.Atoi(strings.TrimSpace(value[idx+1:])); err == nil && p >= 1 && p <= 65535 {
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

// ConfirmOccupied grants an interactive, per-listener exception to the live socket check.
// Duplicate rules, inactive reservations and daemon activation retain their own validation.
type ConfirmOccupied func(port int, protocol string) error

func (confirm ConfirmOccupied) Check(port int, protocol string) error {
	if confirm == nil {
		return fmt.Errorf("port %d/%s is already listening", port, protocol)
	}
	return confirm(port, protocol)
}

// BuildSyncCommands returns ordered firewall commands for ufw or firewalld, always placing SSH ports FIRST.
func (r Registry) BuildSyncCommands(backend string) ([][]string, error) {
	var sshSpecs, otherSpecs []string
	seenSpec := make(map[string]bool)
	for _, e := range r.Entries {
		if e.Service == "ssh" && e.Proto == "tcp" && !seenSpec[e.Spec()] {
			sshSpecs = append(sshSpecs, e.Spec())
			seenSpec[e.Spec()] = true
		}
	}
	if len(sshSpecs) == 0 {
		return nil, fmt.Errorf("no SSH ports registered; aborting firewall sync to prevent lockout")
	}
	for _, e := range r.Entries {
		if e.Service != "ssh" && !seenSpec[e.Spec()] {
			otherSpecs = append(otherSpecs, e.Spec())
			seenSpec[e.Spec()] = true
		}
	}
	specs := append(sshSpecs, otherSpecs...)
	var cmds [][]string
	switch backend {
	case "ufw":
		for _, sp := range specs {
			cmds = append(cmds, []string{"ufw", "allow", sp})
		}
	case "firewalld":
		for _, sp := range specs {
			cmds = append(cmds, []string{"firewall-cmd", "--permanent", "--add-port=" + sp})
		}
		cmds = append(cmds, []string{"firewall-cmd", "--reload"})
	default:
		return nil, fmt.Errorf("firewall synchronization requires UFW or firewalld")
	}
	return cmds, nil
}
