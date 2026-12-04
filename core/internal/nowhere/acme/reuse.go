package acme

import (
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/config"
)

const MinimumReuseValidity = 15 * 24 * time.Hour

// ManagedCertificate returns the issuer's source paths for a domain.
func ManagedCertificate(method, domain string) Certificate {
	if !config.IsValidDomain(domain) {
		return Certificate{}
	}
	var dir string
	switch method {
	case "letsencrypt-http", "cloudflare-dns":
		dir = "/etc/letsencrypt/live/" + domain
	case "letsencrypt-dns", "acmesh-dns":
		dir = nowDir + "/certs/" + domain
	default:
		return Certificate{}
	}
	return Certificate{Chain: dir + "/fullchain.pem", Key: dir + "/privkey.pem"}
}

// RemainingValidity requires a matching SAN, private key and start time.
// A matching expired certificate has a negative remaining lifetime.
func (c Certificate) RemainingValidity(domain string, now time.Time) (time.Duration, bool) {
	leaf, err := cert.ParseLeafCert(c.Chain)
	if err != nil || leaf.NotBefore.After(now) || leaf.VerifyHostname(domain) != nil || cert.KeyMatches(c.Chain, c.Key) != nil {
		return 0, false
	}
	return leaf.NotAfter.Sub(now), true
}

// CertbotMethod returns the configured authenticator if Adam supports it.
func CertbotMethod(domain string) string {
	if !config.IsValidDomain(domain) {
		return ""
	}
	settings, _ := config.ReadINI("/etc/letsencrypt/renewal/" + domain + ".conf")
	switch settings["authenticator"] {
	case "standalone":
		return "letsencrypt-http"
	case "dns-cloudflare":
		return "cloudflare-dns"
	default:
		return ""
	}
}
