package nowhere

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

func TestPortalIPv6ConnectivityAdvice(t *testing.T) {
	for _, tc := range []struct {
		name, address string
		connectError  error
		want          string
	}{
		{name: "IPv4 only", address: "192.0.2.1/24"},
		{name: "IPv6 link-local only", address: "fe80::1/64"},
		{name: "IPv6 works", address: "2001:db8::1/64", want: "IPv6 连通性正常"},
		{name: "IPv6 fails", address: "2001:db8::1/64", connectError: errors.New("unreachable"), want: "adam tune prefer ipv4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ip, prefix, err := net.ParseCIDR(tc.address)
			if err != nil {
				t.Fatal(err)
			}
			prefix.IP = ip
			var messages []string
			calls := 0
			reportIPv6Connectivity(t.Context(), []net.Addr{prefix}, func(context.Context) error {
				calls++
				return tc.connectError
			}, func(message string) { messages = append(messages, message) })
			if tc.want == "" {
				if calls != 0 || len(messages) != 0 {
					t.Fatalf("unexpected probe: %d %q", calls, messages)
				}
			} else if calls != 1 || !strings.Contains(strings.Join(messages, "\n"), tc.want) {
				t.Fatalf("probe output %d %q must include %q", calls, messages, tc.want)
			}
		})
	}
}
