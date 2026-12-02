// Package egress handles the persisted Nowhere Egress connection URL.
package egress

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
)

type Connection struct {
	Host    string
	Port    int
	Carrier string
	Family  string
	Morph   bool
	Grade   string
	Cipher  string
}

var transport = regexp.MustCompile(`^(tcp|udp)([46]?):([0-9]+)$`)
var queryChars = regexp.MustCompile(`^[A-Za-z0-9=&%._:~-]*$`)

func Parse(raw string) (Connection, error) {
	invalid := fmt.Errorf("invalid saved Nowhere Egress URL")
	rest, ok := strings.CutPrefix(raw, "egress://")
	if !ok {
		return Connection{}, invalid
	}
	key, rest, ok := strings.Cut(rest, "@")
	if !ok || !config.IsValidKey(key) {
		return Connection{}, invalid
	}
	endpoint, query, _ := strings.Cut(rest, "?")
	if !queryChars.MatchString(query) {
		return Connection{}, invalid
	}
	result := Connection{Carrier: "udp", Morph: true, Grade: "full", Cipher: "chacha"}
	var port string
	if host, tag, found := strings.Cut(endpoint, "/"); found {
		match := transport.FindStringSubmatch(tag)
		if match == nil {
			return Connection{}, invalid
		}
		result.Host, result.Carrier, result.Family, port = host, match[1], match[2], match[3]
	} else {
		var err error
		result.Host, port, err = net.SplitHostPort(endpoint)
		if err != nil {
			return Connection{}, invalid
		}
	}
	if !config.IsSafeHost(result.Host) || strings.Trim(port, "0123456789") != "" {
		return Connection{}, invalid
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return Connection{}, invalid
	}
	result.Port = int(n)
	parts, err := url.ParseQuery(query)
	if err != nil {
		return Connection{}, invalid
	}
	last := func(name string) string {
		values := parts[name]
		if len(values) == 0 {
			return ""
		}
		return values[len(values)-1]
	}
	if parts.Has("morph") {
		switch last("morph") {
		case "0":
			result.Morph = false
		case "1":
		default:
			return Connection{}, invalid
		}
	}
	if grade := last("grade"); grade != "" && result.Morph {
		if grade != "full" && grade != "core" {
			return Connection{}, invalid
		}
		result.Grade = grade
	}
	if cipher := last("cipher"); cipher != "" && result.Morph {
		if cipher != "chacha" && cipher != "aes" {
			return Connection{}, invalid
		}
		result.Cipher = cipher
	}
	return result, nil
}
