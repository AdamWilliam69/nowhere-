// Package sharelink renders client connection URLs for a Nowhere Portal.
package sharelink

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/nowhere/portal"
)

type Links struct {
	TCP, UDP, ImportTCP, ImportUDP, Vector, Egress string
}

var pinPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

func Render(values map[string]string, host, pin string) (Links, error) {
	if err := validate(values, host); err != nil {
		return Links{}, err
	}
	_, listeners, err := portal.BuildURL(values)
	if err != nil {
		return Links{}, err
	}
	query, err := trust(values, host, pin)
	if err != nil {
		return Links{}, err
	}
	var out Links
	name := "Nowhere-" + values["DOMAIN_VALUE"]
	if values["DOMAIN_VALUE"] == "" {
		name = "Nowhere-" + host
	}
	for _, listener := range listeners {
		raw := "nowhere://" + values["SHARED_KEY_VALUE"] + "@" + net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(listener.Port)) + "?"
		if listener.Protocol == "udp" {
			out.UDP = raw + "net=udp&" + query + "#" + escape(name)
			out.ImportUDP = "anywhere://add-proxy?link=" + escape(out.UDP)
		} else {
			out.TCP = raw + query + "#" + escape(name)
			out.ImportTCP = "anywhere://add-proxy?link=" + escape(out.TCP)
		}
	}
	rates := ""
	for _, name := range []string{"rate", "etar"} {
		value := values[strings.ToUpper(name)+"_VALUE"]
		if value != "" && value != "0" {
			rates += "&" + name + "=" + escape(value)
		}
	}
	if values["GENERATE_VECTOR_VALUE"] == "1" {
		socks, err := portal.EncodeSocks(values["VECTOR_SOCKS_VALUE"])
		if err != nil {
			return Links{}, err
		}
		listener := pick(listeners, values["VECTOR_CARRIER_VALUE"], "tcp")
		out.Vector = endpoint("vector", values, host, listener) + "?in=" + socks + "&" + query + rates
	}
	if values["GENERATE_EGRESS_VALUE"] == "1" {
		listener := pick(listeners, values["EGRESS_CARRIER_VALUE"], "udp")
		dial := ""
		for _, name := range []string{"dial", "dial4", "dial6"} {
			if (name == "dial") == (values["EGRESS_DIAL_MODE_VALUE"] == "dual") {
				continue
			}
			value := values["EGRESS_"+strings.ToUpper(name)+"_VALUE"]
			if value != "" && value != "auto" {
				dial += "&" + name + "=" + escape(value)
			}
		}
		out.Egress = endpoint("egress", values, host, listener) + "?" + query + dial + rates
	}
	return out, nil
}

func ProbeURL(values map[string]string, host, pin string, local bool) (string, error) {
	_, listeners, err := portal.BuildURL(values)
	if err != nil {
		return "", err
	}
	listener := pick(listeners, values["VECTOR_CARRIER_VALUE"], "tcp")
	if local {
		host = strings.Trim(values["LISTEN_HOST_VALUE"], "[]")
		if host == "" || host == "*" || host == "0.0.0.0" || host == "::" {
			host = "127.0.0.1"
			if family(values, listener) == "6" {
				host = "::1"
			}
		}
	}
	if err := validate(values, host); err != nil {
		return "", err
	}
	query, err := trust(values, host, pin)
	if err != nil {
		return "", err
	}
	return endpoint("vector", values, host, listener) + "?" + query, nil
}

func validate(values map[string]string, host string) error {
	if !config.IsSafeHost(host) || !config.IsValidKey(values["SHARED_KEY_VALUE"]) {
		return fmt.Errorf("a valid Nowhere public host and shared key are required")
	}
	return nil
}

func trust(values map[string]string, host, pin string) (string, error) {
	query := portal.MorphQuery(values)
	if values["TLS_MODE_VALUE"] == "2" {
		domain := values["DOMAIN_VALUE"]
		if domain != "" && domain != host {
			query += "&sni=" + escape(domain)
		}
		return query, nil
	}
	if !pinPattern.MatchString(pin) {
		return "", fmt.Errorf("the current Nowhere self-signed TLS fingerprint is unavailable")
	}
	return query + "&pin=" + pin, nil
}

func pick(listeners []portal.Listener, preferred, fallback string) portal.Listener {
	if preferred == "" {
		preferred = fallback
	}
	for _, listener := range listeners {
		if listener.Protocol == preferred {
			return listener
		}
	}
	return listeners[0]
}

func family(values map[string]string, listener portal.Listener) string {
	return values[strings.ToUpper(listener.Protocol)+"_FAMILY_VALUE"]
}

func endpoint(scheme string, values map[string]string, host string, listener portal.Listener) string {
	host = strings.Trim(host, "[]")
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("%s://%s@%s/%s%s:%d", scheme, values["SHARED_KEY_VALUE"], host,
		listener.Protocol, family(values, listener), listener.Port)
}

func escape(raw string) string {
	return strings.ReplaceAll(url.QueryEscape(raw), "+", "%20")
}
