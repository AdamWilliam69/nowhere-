package xray

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"math/big"
	"net"
	"time"
)

var realitySites = []string{
	"www.amazon.com", "aws.amazon.com", "www.nvidia.com", "developer.nvidia.com",
	"www.intel.com", "www.cisco.com", "www.oracle.com", "www.mozilla.org",
	"www.logitech.com", "www.asus.com", "www.ibm.com", "www.dell.com",
}

func RealitySites() []string {
	return append([]string(nil), realitySites...)
}

func selectRealitySite(ctx context.Context) string {
	host, _ := SelectRealitySite(ctx, nil)
	return host
}

// SelectRealitySite measures the existing sample and reports each completed probe.
func SelectRealitySite(ctx context.Context, report func(string, time.Duration)) (host string, measured bool) {
	sites := RealitySites()
	for i := len(sites) - 1; i > 0; i-- {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		j := int(n.Int64())
		sites[i], sites[j] = sites[j], sites[i]
	}
	type result struct {
		host string
		rtt  time.Duration
	}
	results := make(chan result, 5)
	for _, host := range sites[:5] {
		go func() { results <- result{host, ProbeRealitySite(ctx, host)} }()
	}
	best := result{sites[0], 0}
	for range 5 {
		candidate := <-results
		if report != nil {
			report(candidate.host, candidate.rtt)
		}
		if candidate.rtt > 0 && (best.rtt == 0 || candidate.rtt < best.rtt) {
			best = candidate
		}
	}
	return best.host, best.rtt > 0
}

// ProbeRealitySite checks the candidate’s TLS 1.3 and HTTP/2 negotiation.
func ProbeRealitySite(ctx context.Context, host string) time.Duration {
	dialer := tls.Dialer{Config: &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: host,
		NextProtos: []string{"h2"},
	}}
	for _, network := range []string{"tcp", "tcp4"} {
		try, cancel := context.WithTimeout(ctx, 8*time.Second)
		begin := time.Now()
		conn, err := dialer.DialContext(try, network, net.JoinHostPort(host, "443"))
		cancel()
		if err != nil {
			continue
		}
		state := conn.(*tls.Conn).ConnectionState()
		_ = conn.Close()
		if state.NegotiatedProtocol == "h2" {
			return time.Since(begin)
		}
	}
	return 0
}

func defaultFingerprint(reality bool) string {
	n, _ := rand.Int(rand.Reader, big.NewInt(100))
	p := n.Int64()
	if reality {
		switch {
		case p < 60:
			return "chrome"
		case p < 85:
			return "firefox"
		default:
			return "safari"
		}
	}
	switch {
	case p < 45:
		return "chrome"
	case p < 65:
		return "safari"
	case p < 80:
		return "firefox"
	case p < 90:
		return "edge"
	default:
		return "ios"
	}
}
