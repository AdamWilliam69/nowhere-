package xray

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/ports"
)

const (
	configDir   = "/etc/adam-xray"
	binaryDir   = "/opt/adam-xray"
	binary      = binaryDir + "/xray"
	fragmentDir = configDir + "/conf.d"
	nodeDir     = configDir + "/nodes"
	forwardDir  = configDir + "/forward"
	certDir     = configDir + "/certs"
	StatePath   = configDir + "/adam-xray.env"
	unit        = "adam-xray"
)

var tagPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

type node struct {
	tag      string
	settings map[string]string
}

func loadNodes() ([]node, error) {
	var nodes []node
	err := readStates(nodeDir, func(tag string, settings map[string]string) {
		nodes = append(nodes, node{tag, settings})
	})
	return nodes, err
}

func readStates(dir string, accept func(string, map[string]string)) error {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		tag, ok := strings.CutSuffix(entry.Name(), ".env")
		if !ok || !entry.Type().IsRegular() || !tagPattern.MatchString(tag) || tag == "." || tag == ".." {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		kv, err := config.ParseSafeEnvFile(path, nil)
		if err == nil {
			accept(tag, kv)
		}
	}
	return nil
}

type inbound struct {
	Tag      string          `json:"tag"`
	Listen   string          `json:"listen"`
	Port     int             `json:"port"`
	Protocol string          `json:"protocol"`
	Settings forwardSettings `json:"settings"`
}

type forwardSettings struct {
	Address  string `json:"address"`
	Port     int    `json:"port"`
	Network  string `json:"network"`
	Redirect bool   `json:"followRedirect"`
}

func parsePort(raw string) int {
	if raw == "" || strings.Trim(raw, "0123456789") != "" {
		return 0
	}
	n, err := strconv.ParseUint(raw, 10, 16)
	if err != nil {
		return 0
	}
	return int(n)
}

func forwardRules() ([]inbound, error) {
	var inbounds []inbound
	seen := make(map[string]bool)
	err := readStates(forwardDir, func(_ string, kv map[string]string) {
		id := kv["FWD_ID"]
		if kv["FWD_ENABLED"] != "1" || !tagPattern.MatchString(id) || seen[id] {
			return
		}
		listen, err := netip.ParseAddr(kv["FWD_LIP"])
		lport, rport := parsePort(kv["FWD_LPORT"]), parsePort(kv["FWD_RPORT"])
		host := kv["FWD_RHOST"]
		if err != nil || listen.Zone() != "" || lport == 0 || rport == 0 || !config.IsSafeHost(host) {
			return
		}
		network := kv["FWD_PROTO"]
		if network != "tcp" && network != "udp" {
			network = "tcp,udp"
		}
		seen[id] = true
		inbounds = append(inbounds, inbound{
			Tag: "fwd-" + id, Listen: listen.String(), Port: lport, Protocol: "dokodemo-door",
			Settings: forwardSettings{strings.Trim(host, "[]"), rport, network, kv["FWD_FOLLOW"] == "1"},
		})
	})
	return inbounds, err
}

func renderBase(forwards []inbound, blockChina, geoIP, geoSite bool) ([]byte, error) {
	type route struct {
		Type     string   `json:"type"`
		Inbound  []string `json:"inboundTag,omitempty"`
		IP       []string `json:"ip,omitempty"`
		Domain   []string `json:"domain,omitempty"`
		Outbound string   `json:"outboundTag"`
	}
	var rules []route
	if len(forwards) > 0 {
		tags := make([]string, 0, len(forwards))
		for _, in := range forwards {
			tags = append(tags, in.Tag)
		}
		rules = append(rules, route{Type: "field", Inbound: tags, Outbound: "direct"})
	}
	private := []string{"127.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10", "::ffff:0:0/96"}
	if geoIP {
		private = []string{"geoip:private", "100.64.0.0/10", "::ffff:0:0/96"}
	}
	rules = append(rules, route{Type: "field", IP: private, Outbound: "block"})
	if blockChina && geoIP && geoSite {
		rules = append(rules, route{Type: "field", IP: []string{"geoip:cn"}, Outbound: "block"},
			route{Type: "field", Domain: []string{"geosite:cn"}, Outbound: "block"})
	}
	return formatted(map[string]any{
		"log":       map[string]string{"loglevel": "warning"},
		"outbounds": []map[string]string{{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}},
		"routing":   map[string]any{"domainStrategy": "IPIfNonMatch", "rules": rules},
	})
}

func formatted(data any) ([]byte, error) {
	raw, err := json.MarshalIndent(data, "", "  ")
	return append(raw, '\n'), err
}

func reconcileReality(n node, raw []byte) ([]byte, error) {
	if n.settings["N_TYPE"] != "vision" && n.settings["N_TYPE"] != "xhttp-reality" {
		return raw, nil
	}
	sni := n.settings["N_SNI"]
	if !config.IsValidDomain(sni) {
		return nil, fmt.Errorf("Xray node %s has an invalid REALITY server name", n.tag)
	}
	var record map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if !json.Valid(raw) {
		return nil, fmt.Errorf("Xray node %s contains invalid JSON", n.tag)
	}
	if err := decoder.Decode(&record); err != nil {
		return nil, err
	}
	inbounds, _ := record["inbounds"].([]any)
	changed := false
	for _, entry := range inbounds {
		in, _ := entry.(map[string]any)
		stream, _ := in["streamSettings"].(map[string]any)
		reality, ok := stream["realitySettings"].(map[string]any)
		if !ok {
			continue
		}
		names, _ := reality["serverNames"].([]any)
		if len(names) != 1 || names[0] != sni {
			reality["serverNames"] = []string{sni}
			changed = true
		}
	}
	if !changed {
		return raw, nil
	}
	return formatted(record)
}

func listeners(nodes []node, forwards []inbound) []ports.Reservation {
	var result []ports.Reservation
	for _, n := range nodes {
		p := parsePort(n.settings["N_PORT"])
		if p == 0 {
			continue
		}
		result = append(result, ports.Reservation{Port: p, Proto: "tcp"})
		if n.settings["N_TYPE"] == "ss2022" {
			result = append(result, ports.Reservation{Port: p, Proto: "udp"})
		}
	}
	for _, f := range forwards {
		for proto := range strings.SplitSeq(f.Settings.Network, ",") {
			result = append(result, ports.Reservation{Port: f.Port, Proto: proto})
		}
	}
	return result
}
