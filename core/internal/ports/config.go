package ports

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
)

// Discover locates installed services and their state under root. An empty root selects the live host.
func Discover(ctx context.Context, root string) Paths {
	p := Paths{SSHPorts: SSHPorts(ctx, root), ACMERenewal: rooted(root, "/etc/letsencrypt/renewal")}
	if installed(root, "/usr/local/bin/nowhere", "nowhere") {
		p.NowhereEnv = rooted(root, "/etc/nowhere/nowhere.env")
		p.NowhereRole = rooted(root, "/etc/nowhere/role")
		p.NowhereUnit = rooted(root, "/etc/systemd/system/nowhere.service")
	}
	if installed(root, "/usr/local/bin/snell-server", "snell") {
		p.SnellConf = rooted(root, "/etc/snell/snell-server.conf")
		p.SnellPortDir = rooted(root, "/etc/snell/ports")
	}
	if installed(root, "/opt/adam-xray/xray", "adam-xray") {
		p.XrayNodes = rooted(root, "/etc/adam-xray/nodes")
		p.XrayForwards = rooted(root, "/etc/adam-xray/forward")
	}
	if installed(root, "/usr/local/bin/realm", "adam-realm") {
		p.RealmRules = rooted(root, "/etc/adam-realm/rules")
	}
	if installed(root, "/usr/local/bin/caddy", "adam-caddy") {
		p.CaddySites = rooted(root, "/etc/adam-caddy/sites")
	}
	return p
}

func rooted(root, name string) string {
	if root == "" {
		return name
	}
	return filepath.Join(root, name)
}

func installed(root, binary, name string) bool {
	if info, err := os.Stat(rooted(root, binary)); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
		return true
	}
	for _, path := range []string{"/etc/systemd/system/" + name + ".service", "/etc/init.d/" + name} {
		if info, err := os.Stat(rooted(root, path)); err == nil && info.Mode().IsRegular() {
			return true
		}
	}
	return false
}

func configFiles(dir, suffix string) []string {
	if dir == "" {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var paths []string
	for _, entry := range entries {
		if entry.Type().IsRegular() && strings.HasSuffix(entry.Name(), suffix) {
			paths = append(paths, filepath.Join(dir, entry.Name()))
		}
	}
	return paths
}

type addReservation func(string, int, string)

func collectNowhere(p Paths, add addReservation, listenerOnly bool) {
	if p.NowhereEnv == "" {
		return
	}
	rolePath := p.NowhereRole
	if rolePath == "" {
		rolePath = filepath.Join(filepath.Dir(p.NowhereEnv), "role")
	}
	roleData, _ := os.ReadFile(rolePath)
	role := strings.TrimSpace(string(roleData))
	if role == "egress" {
		return
	}
	if role != "portal" && p.NowhereUnit != "" {
		if unit, err := os.ReadFile(p.NowhereUnit); err == nil && strings.Contains(string(unit), "NOWHERE_EGRESS") {
			return
		}
	}
	kv, err := config.ParseSafeEnvFile(p.NowhereEnv, nil)
	if err != nil {
		return
	}
	port := portNumber(kv["PORT_VALUE"])
	tcp, udp := port, port
	if kv["PORT_MODE_VALUE"] == "split" {
		kv["NET_VALUE"] = "mix"
		if kv["TCP_PORT_VALUE"] != "" {
			tcp = portNumber(kv["TCP_PORT_VALUE"])
		}
		if kv["UDP_PORT_VALUE"] != "" {
			udp = portNumber(kv["UDP_PORT_VALUE"])
		}
	}
	switch kv["NET_VALUE"] {
	case "", "mix":
		add("nowhere", tcp, "tcp")
		add("nowhere", udp, "udp")
	case "tcp":
		add("nowhere", tcp, "tcp")
	case "udp":
		add("nowhere", udp, "udp")
	}
	if !listenerOnly && kv["CERT_METHOD_VALUE"] == "letsencrypt-http" && (port != 0 || tcp != 0 || udp != 0) {
		add("nowhere", 80, "tcp")
	}
}

func collectXray(p Paths, add addReservation) {
	for _, path := range configFiles(p.XrayNodes, ".env") {
		kv, err := config.ParseSafeEnvFile(path, nil)
		if err != nil {
			continue
		}
		port := portNumber(kv["N_PORT"])
		add("xray", port, "tcp")
		if kv["N_TYPE"] == "ss2022" {
			add("xray", port, "udp")
		}
		certPath, ok := strings.CutPrefix(kv["N_CERT_SRC"], "/etc/letsencrypt/live/")
		lineage, _, found := strings.Cut(certPath, "/")
		if ok && found && config.IsSafeHost(lineage) && p.ACMERenewal != "" {
			if data, err := os.ReadFile(filepath.Join(p.ACMERenewal, lineage+".conf")); err == nil {
				for line := range strings.SplitSeq(string(data), "\n") {
					key, value, _ := strings.Cut(line, "=")
					if strings.TrimSpace(key) == "authenticator" && strings.TrimSpace(value) == "standalone" {
						add("xray", 80, "tcp")
						break
					}
				}
			}
		}
	}
	collectForwardRules(p.XrayForwards, "xray", "FWD_", add)
}

func collectForwardRules(dir, service, prefix string, add addReservation) {
	for _, path := range configFiles(dir, ".env") {
		kv, err := config.ParseSafeEnvFile(path, nil)
		if err != nil || kv[prefix+"ENABLED"] != "1" {
			continue
		}
		port := portNumber(kv[prefix+"LPORT"])
		switch kv[prefix+"PROTO"] {
		case "", "both":
			add(service, port, "tcp")
			add(service, port, "udp")
		case "tcp":
			add(service, port, "tcp")
		case "udp":
			add(service, port, "udp")
		}
	}
}

func collectCaddy(dir string, add addReservation) {
	for _, path := range configFiles(dir, ".env") {
		kv, err := config.ParseSafeEnvFile(path, nil)
		if err != nil || kv["SITE_ENABLED"] != "1" {
			continue
		}
		switch kv["SITE_MODE"] {
		case "http":
			port := kv["SITE_PORT"]
			if port == "" {
				port = "80"
			}
			add("caddy", portNumber(port), "tcp")
		case "", "https", "remote":
			add("caddy", 80, "tcp")
			add("caddy", 443, "tcp")
			add("caddy", 443, "udp")
		}
	}
}

func portNumber(raw string) int {
	if raw == "" || strings.Trim(raw, "0123456789") != "" {
		return 0
	}
	value, err := strconv.ParseUint(raw, 10, 16)
	if err != nil {
		return 0
	}
	return int(value)
}
