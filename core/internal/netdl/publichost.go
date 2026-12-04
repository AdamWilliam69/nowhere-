package netdl

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001:db8::/32"),
}

// IsPublicIP reports whether an address can be used as a public endpoint.
func IsPublicIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, space := range nonPublic {
		if space.Contains(addr) {
			return false
		}
	}
	return true
}

// PublicHost discovers an externally visible IP or a directly assigned public address.
func PublicHost(ctx context.Context) string {
	client := New()
	for _, endpoint := range []string{
		"https://api.ipify.org", "https://ipv4.icanhazip.com", "https://ifconfig.me/ip", "https://api64.ipify.org",
	} {
		try, cancel := context.WithTimeout(ctx, 4*time.Second)
		body, err := client.Read(try, endpoint, 128)
		cancel()
		if err != nil {
			continue
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(string(body)))
		if err == nil && addr.Zone() == "" && IsPublicIP(addr) {
			return addr.Unmap().String()
		}
	}
	addresses, _ := net.InterfaceAddrs()
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err == nil && IsPublicIP(prefix.Addr()) {
			return prefix.Addr().Unmap().String()
		}
	}
	return ""
}

// PublicIPs discovers both public address families and directly assigned public IPs.
func PublicIPs(ctx context.Context) []netip.Addr {
	client := New()
	found := make(chan netip.Addr, 2)
	for _, endpoint := range []string{"https://api.ipify.org", "https://api6.ipify.org"} {
		go func(endpoint string) {
			body, err := client.Read(ctx, endpoint, 128)
			if err != nil {
				found <- netip.Addr{}
				return
			}
			ip, _ := netip.ParseAddr(strings.TrimSpace(string(body)))
			found <- ip.Unmap()
		}(endpoint)
	}
	var result []netip.Addr
	add := func(ip netip.Addr) {
		if ip.Zone() == "" && IsPublicIP(ip) && !slices.Contains(result, ip) {
			result = append(result, ip)
		}
	}
	for range 2 {
		add(<-found)
	}
	addresses, _ := net.InterfaceAddrs()
	for _, address := range addresses {
		if prefix, err := netip.ParsePrefix(address.String()); err == nil {
			add(prefix.Addr().Unmap())
		}
	}
	slices.SortFunc(result, netip.Addr.Compare)
	return result
}
