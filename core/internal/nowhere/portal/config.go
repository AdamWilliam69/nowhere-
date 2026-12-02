package portal

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
)

var duration = regexp.MustCompile(`^[1-9][0-9]*(ms|s|m|h)$`)

func Key() string {
	var bytes [16]byte
	rand.Read(bytes[:])
	return hex.EncodeToString(bytes[:])
}

func ValidTimeout(value string) bool {
	return value == "" || value == "auto" || duration.MatchString(value)
}

func Prelude(value string) string {
	if value == "full8" || value == "low7" {
		return value
	}
	return "fade"
}

// Prepare validates persisted options before any certificate or service work.
func Prepare(values map[string]string) error {
	defaults := map[string]string{
		"TLS_MODE_VALUE": "1", "PORT_MODE_VALUE": "same", "PORT_VALUE": "443", "NET_VALUE": "mix",
		"OUT_TYPE_VALUE": "direct", "MORPH_VALUE": "1", "MORPH_GRADE_VALUE": "full",
		"MORPH_CIPHER_VALUE": "chacha", "MORPH_TCP_PRELUDE_VALUE": "fade", "MORPH_UDP_PRELUDE_VALUE": "fade",
		"HANDSHAKE_TIMEOUT_VALUE": "auto", "RATE_VALUE": "0", "ETAR_VALUE": "0",
		"GENERATE_VECTOR_VALUE": "1", "VECTOR_CARRIER_VALUE": "tcp", "VECTOR_SOCKS_VALUE": "127.0.0.1:1080",
		"EGRESS_CARRIER_VALUE": "udp",
	}
	for key, value := range defaults {
		if values[key] == "" {
			values[key] = value
		}
	}
	if values["GENERATE_EGRESS_VALUE"] == "" && values["OUT_TYPE_VALUE"] == "egress" {
		values["GENERATE_EGRESS_VALUE"] = "1"
	}
	if values["SHARED_KEY_VALUE"] == "" {
		values["SHARED_KEY_VALUE"] = Key()
	}
	values["DOMAIN_VALUE"] = strings.ToLower(values["DOMAIN_VALUE"])
	values["PUBLIC_HOST_VALUE"] = strings.ToLower(first(values["PUBLIC_HOST_VALUE"], values["DOMAIN_VALUE"]))
	if !config.IsSafeHost(values["PUBLIC_HOST_VALUE"]) {
		return fmt.Errorf("a valid Nowhere public host is required")
	}
	if values["TLS_MODE_VALUE"] == "2" && !config.IsValidDomain(values["DOMAIN_VALUE"]) {
		return fmt.Errorf("a valid certificate domain is required")
	}
	for name, allowed := range map[string][]string{
		"PORT_MODE_VALUE": {"same", "split"}, "NET_VALUE": {"mix", "tcp", "udp"}, "TLS_MODE_VALUE": {"1", "2"},
		"MORPH_VALUE": {"0", "1"}, "MORPH_GRADE_VALUE": {"full", "core"}, "MORPH_CIPHER_VALUE": {"chacha", "aes"},
		"TCP_FAMILY_VALUE": {"", "4", "6"}, "UDP_FAMILY_VALUE": {"", "4", "6"},
		"MORPH_TCP_PRELUDE_VALUE": {"fade", "full8", "low7"}, "MORPH_UDP_PRELUDE_VALUE": {"fade", "full8", "low7"},
		"EGRESS_CARRIER_VALUE": {"tcp", "udp"}, "VECTOR_CARRIER_VALUE": {"tcp", "udp"},
		"DIAL_MODE_VALUE": {"", "single", "dual"}, "EGRESS_DIAL_MODE_VALUE": {"", "single", "dual"},
		"GENERATE_VECTOR_VALUE": {"0", "1"}, "GENERATE_EGRESS_VALUE": {"", "0", "1"},
	} {
		if !slices.Contains(allowed, values[name]) {
			return fmt.Errorf("invalid Nowhere option %s", strings.TrimSuffix(name, "_VALUE"))
		}
	}
	for _, name := range []string{"RATE_VALUE", "ETAR_VALUE"} {
		if _, err := strconv.ParseUint(values[name], 10, 31); err != nil {
			return fmt.Errorf("invalid Nowhere rate %s", strings.TrimSuffix(name, "_VALUE"))
		}
	}
	for _, prefix := range []string{"", "EGRESS_"} {
		for _, name := range []string{"DIAL", "DIAL4", "DIAL6"} {
			value := values[prefix+name+"_VALUE"]
			if value == "" || value == "auto" {
				continue
			}
			ip, err := netip.ParseAddr(value)
			if err != nil || ip.Zone() != "" || ip.Is4In6() || name == "DIAL4" && !ip.Is4() || name == "DIAL6" && !ip.Is6() {
				return fmt.Errorf("invalid Nowhere source address for %s%s", prefix, name)
			}
		}
	}
	if !ValidTimeout(values["HANDSHAKE_TIMEOUT_VALUE"]) {
		return fmt.Errorf("invalid Nowhere handshake timeout")
	}
	if values["GENERATE_VECTOR_VALUE"] == "1" {
		if _, err := EncodeSocks(values["VECTOR_SOCKS_VALUE"]); err != nil {
			return err
		}
	}
	return nil
}

func MorphQuery(values map[string]string) string {
	if values["MORPH_VALUE"] == "0" {
		return "morph=0"
	}
	q := "morph=1"
	if values["MORPH_GRADE_VALUE"] == "core" {
		q += "&grade=core"
	}
	if values["MORPH_CIPHER_VALUE"] == "aes" {
		q += "&cipher=aes"
	}
	return q
}
