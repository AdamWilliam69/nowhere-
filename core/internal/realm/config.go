package realm

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
)

const baseConfig = `[log]
level = "warn"
output = "stdout"

[dns]
mode = "ipv4_and_ipv6"
protocol = "tcp_and_udp"
min_ttl = 600
max_ttl = 3600
cache_size = 256

[network]
no_tcp = false
use_udp = true
tcp_timeout = 5
udp_timeout = 30
tcp_keepalive = 15
tcp_keepalive_probe = 3
`

var ruleID = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
var emptyEndpoints = regexp.MustCompile(`(?m)^[ \t]*endpoints[ \t]*=[ \t]*\[\][ \t]*\r?$`)

type rule struct {
	name, fragment string
	port           int
	tcp, udp       bool
}

func loadRules(dir string, warnings io.Writer) ([]rule, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var result []rule
	for _, file := range entries {
		name, ok := strings.CutSuffix(file.Name(), ".env")
		if !ok || !file.Type().IsRegular() || !ruleID.MatchString(name) {
			continue
		}
		props, err := config.ParseSafeEnvFile(filepath.Join(dir, file.Name()), nil)
		if err != nil {
			fmt.Fprintf(warnings, "Realm rule %s: %v\n", name, err)
			continue
		}
		if props["RULE_ENABLED"] != "1" {
			continue
		}
		r, err := renderRule(name, props)
		if err != nil {
			fmt.Fprintf(warnings, "Realm rule %s: %v\n", name, err)
			continue
		}
		result = append(result, r)
	}
	return result, nil
}

func renderRule(id string, props map[string]string) (rule, error) {
	local, err := netip.ParseAddr(strings.Trim(props["RULE_LIP"], "[]"))
	lport := port(props["RULE_LPORT"])
	remote, rport := props["RULE_RHOST"], port(props["RULE_RPORT"])
	if err != nil || local.Zone() != "" || lport == 0 || rport == 0 || !config.IsSafeHost(remote) {
		return rule{}, fmt.Errorf("invalid listener or remote address")
	}
	tcp, udp := true, true
	switch props["RULE_PROTO"] {
	case "tcp":
		udp = false
	case "udp":
		tcp = false
	}
	var text strings.Builder
	fmt.Fprintf(&text, "# id=%s\n[[endpoints]]\nlisten = %s\nremote = %s\n", id,
		tomlString(net.JoinHostPort(local.String(), strconv.Itoa(lport))),
		tomlString(net.JoinHostPort(strings.Trim(remote, "[]"), strconv.Itoa(rport))))
	keys := []struct{ key, name string }{
		{"RULE_THROUGH", "through"}, {"RULE_OUT_IF", "interface"}, {"RULE_IN_IF", "listen_interface"},
		{"RULE_LTRANS", "listen_transport"}, {"RULE_RTRANS", "remote_transport"},
	}
	var extras []string
	for item := range strings.SplitSeq(props["RULE_EXTRA_REMOTES"], ",") {
		item = strings.Join(strings.Fields(item), "")
		host, raw, err := net.SplitHostPort(item)
		if err != nil {
			index := strings.LastIndexByte(item, ':')
			if index > 0 {
				host, raw = item[:index], item[index+1:]
			}
		}
		if config.IsSafeHost(host) && port(raw) != 0 {
			extras = append(extras, tomlString(net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port(raw)))))
		}
	}
	if len(extras) > 0 {
		fmt.Fprintf(&text, "extra_remotes = [%s]\n", strings.Join(extras, ", "))
		keys = append(keys, struct{ key, name string }{"RULE_BALANCE", "balance"})
	}
	for _, k := range keys {
		if !tcp && (k.key == "RULE_LTRANS" || k.key == "RULE_RTRANS") {
			continue
		}
		if value := props[k.key]; value != "" {
			if strings.ContainsAny(value, "\x00\r\n\t") {
				return rule{}, fmt.Errorf("invalid %s", k.key)
			}
			fmt.Fprintf(&text, "%s = %s\n", k.name, tomlString(value))
		}
	}
	fmt.Fprintf(&text, "network = { no_tcp = %t, use_udp = %t", !tcp, udp)
	for _, flag := range []struct{ key, content string }{
		{"RULE_SEND_PROXY", ", send_proxy = true, send_proxy_version = 2"},
		{"RULE_ACCEPT_PROXY", ", accept_proxy = true"}, {"RULE_SEND_MPTCP", ", send_mptcp = true"}, {"RULE_ACCEPT_MPTCP", ", accept_mptcp = true"},
	} {
		if props[flag.key] == "1" {
			text.WriteString(flag.content)
		}
	}
	text.WriteString(" }\n")
	return rule{id, text.String(), lport, tcp, udp}, nil
}

func port(raw string) int {
	n, err := strconv.ParseUint(raw, 10, 16)
	if err != nil {
		return 0
	}
	return int(n)
}

func tomlString(raw string) string {
	quoted, _ := json.Marshal(raw)
	return string(quoted)
}
