package acme

import (
	"context"
	"fmt"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/service"
)

type Certificate struct {
	Chain string
	Key   string
}

// Issue obtains and verifies a certificate through the preconfigured external issuer.
func Issue(ctx context.Context, control service.Controller, method, domain, email string) (Certificate, error) {
	if !config.IsValidDomain(domain) || !config.IsValidEmail(email) {
		return Certificate{}, fmt.Errorf("a valid certificate domain and email are required")
	}
	dir := "/etc/letsencrypt/live/" + domain
	result := Certificate{Chain: dir + "/fullchain.pem", Key: dir + "/privkey.pem"}
	args := []string{"certonly", "--non-interactive", "--agree-tos", "--email", email, "--cert-name", domain, "-d", domain}
	var err error
	switch method {
	case "letsencrypt-http":
		args = append(args, "--standalone", "--preferred-challenges", "http")
		err = withHTTPPort(ctx, control, func() error { return control.Runner.Run(ctx, "certbot", args...) })
	case "cloudflare-dns":
		args = append(args, "--dns-cloudflare", "--dns-cloudflare-credentials", "/etc/cloudflare/credentials.ini", "--dns-cloudflare-propagation-seconds", "30")
		err = control.Runner.Run(ctx, "certbot", args...)
	case "letsencrypt-dns", "acmesh-dns":
		dir = nowDir + "/certs/" + domain
		result = Certificate{Chain: dir + "/fullchain.pem", Key: dir + "/privkey.pem"}
		err = renewDNS(ctx, control.Runner, domain, result.Chain, result.Key)
	default:
		return Certificate{}, fmt.Errorf("unknown certificate method %q", method)
	}
	if err != nil {
		return Certificate{}, err
	}
	info, err := cert.ParseLeafCert(result.Chain)
	if err != nil {
		return Certificate{}, err
	}
	now := time.Now()
	if err := info.VerifyHostname(domain); err != nil || now.Before(info.NotBefore) || !now.Before(info.NotAfter) {
		return Certificate{}, fmt.Errorf("issued certificate cannot verify the domain or is outside its validity period")
	}
	if err := cert.KeyMatches(result.Chain, result.Key); err != nil {
		return Certificate{}, err
	}
	return result, nil
}
