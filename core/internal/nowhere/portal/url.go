// Package portal handles the persisted Nowhere Portal configuration.
package portal

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
)

type Listener struct {
	Protocol string
	Port     int
}

func BuildURL(values map[string]string) (string, []Listener, error) {
	key := values["SHARED_KEY_VALUE"]
	if !config.IsValidKey(key) {
		return "", nil, fmt.Errorf("saved Nowhere shared key must be 32 lowercase hexadecimal characters")
	}
	host := strings.Trim(values["LISTEN_HOST_VALUE"], "[]")
	switch host {
	case "", "*":
		host = "*"
	default:
		if address, err := netip.ParseAddr(host); err == nil && address.Zone() == "" {
			host = address.String()
			if address.Is6() {
				host = "[" + host + "]"
			}
		} else {
			return "", nil, fmt.Errorf("invalid Nowhere listener address")
		}
	}
	primary := intPort(values["PORT_VALUE"])
	tcp, udp := primary, primary
	mode := first(values["NET_VALUE"], "mix")
	if values["PORT_MODE_VALUE"] == "split" {
		mode = "mix"
		tcp = intPort(first(values["TCP_PORT_VALUE"], values["PORT_VALUE"]))
		udp = intPort(first(values["UDP_PORT_VALUE"], values["PORT_VALUE"]))
	}
	type family struct {
		name    string
		port    int
		version string
	}
	var listeners []Listener
	configs := []family{{"tcp", tcp, values["TCP_FAMILY_VALUE"]}, {"udp", udp, values["UDP_FAMILY_VALUE"]}}
	var spec []string
	for _, l := range configs {
		if mode != "mix" && mode != l.name {
			continue
		}
		if l.port == 0 {
			return "", nil, fmt.Errorf("invalid Nowhere %s port", l.name)
		}
		version := l.version
		if version != "4" && version != "6" {
			version = ""
		}
		spec = append(spec, fmt.Sprintf("%s%s:%d", l.name, version, l.port))
		listeners = append(listeners, Listener{l.name, l.port})
	}
	if len(spec) == 0 {
		return "", nil, fmt.Errorf("invalid Nowhere transport %q", mode)
	}
	endpoint := host + "/" + strings.Join(spec, "/")
	if mode == "mix" && values["PORT_MODE_VALUE"] != "split" && values["TCP_FAMILY_VALUE"] == "" && values["UDP_FAMILY_VALUE"] == "" {
		endpoint = fmt.Sprintf("%s:%d", host, primary)
	}
	tlsMode := first(values["TLS_MODE_VALUE"], "1")
	query := []string{"tls=" + tlsMode}
	switch tlsMode {
	case "1":
	case "2":
		crt, key := values["CRT_RUNTIME_VALUE"], values["KEY_PEM_RUNTIME_VALUE"]
		if crt == "" || key == "" {
			return "", nil, fmt.Errorf("Nowhere TLS runtime paths are not configured")
		}
		query = append(query, "crt="+encodePath(crt), "key="+encodePath(key))
	default:
		return "", nil, fmt.Errorf("invalid Nowhere TLS mode")
	}
	morph := values["MORPH_VALUE"] != "0"
	if morph {
		query = append(query, "morph=1")
		if values["MORPH_GRADE_VALUE"] == "core" {
			query = append(query, "grade=core")
		}
		if values["MORPH_CIPHER_VALUE"] == "aes" {
			query = append(query, "cipher=aes")
		}
	} else {
		query = append(query, "morph=0")
	}
	outlet := values["OUT_TYPE_VALUE"]
	if outlet == "" && values["SOCKS_VALUE"] != "" && values["SOCKS_VALUE"] != "none" {
		outlet = "socks"
	}
	switch outlet {
	case "", "direct":
	case "egress":
		query = append(query, "out=egress")
	case "socks":
		socks, err := encodeSocks(values["SOCKS_VALUE"])
		if err != nil {
			return "", nil, err
		}
		query = append(query, "out="+socks)
	default:
		return "", nil, fmt.Errorf("invalid Nowhere outlet")
	}
	if outlet != "egress" {
		for _, name := range []string{"dial", "dial4", "dial6"} {
			dual := values["DIAL_MODE_VALUE"] == "dual"
			if (name == "dial") == dual {
				continue
			}
			value := values[strings.ToUpper(name)+"_VALUE"]
			if value != "" && value != "auto" {
				query = append(query, name+"="+escape(value))
			}
		}
	}
	for _, name := range []string{"rate", "etar"} {
		if value := values[strings.ToUpper(name)+"_VALUE"]; value != "" && value != "0" {
			query = append(query, name+"="+escape(value))
		}
	}
	return "portal://" + key + "@" + endpoint + "?" + strings.Join(query, "&"), listeners, nil
}

func encodeSocks(raw string) (string, error) {
	auth, endpoint, matched := strings.Cut(raw, "@")
	if matched {
		if index := strings.LastIndexByte(raw, '@'); index >= 0 {
			auth, endpoint = raw[:index], raw[index+1:]
		}
	} else {
		endpoint = raw
	}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil || !config.IsSafeHost(host) || intPort(port) == 0 {
		return "", fmt.Errorf("invalid Nowhere SOCKS address")
	}
	if matched {
		name, password, ok := strings.Cut(auth, ":")
		if !ok {
			return "", fmt.Errorf("invalid Nowhere SOCKS credentials")
		}
		endpoint = escape(name) + ":" + escape(password) + "@" + endpoint
	}
	return endpoint, nil
}

func intPort(raw string) int {
	n, err := strconv.ParseUint(raw, 10, 16)
	if err != nil {
		return 0
	}
	return int(n)
}

func escape(raw string) string {
	return strings.ReplaceAll(url.QueryEscape(raw), "+", "%20")
}
func encodePath(raw string) string {
	return strings.ReplaceAll(escape(raw), "%2F", "/")
}
func first(value, fallback string) string {
	if value != "" {
		return value
	}
	return fallback
}
