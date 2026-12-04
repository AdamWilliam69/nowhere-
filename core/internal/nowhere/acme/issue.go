package acme

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/service"
)

type Certificate struct {
	Chain string
	Key   string
}

// Issue obtains and verifies a certificate through the preconfigured external issuer.
func Issue(ctx context.Context, control service.Controller, method, domain, email string) (Certificate, error) {
	return IssueWithDNS(ctx, control, method, domain, email, DNSOptions{})
}

var dnsPlugin = regexp.MustCompile(`^dns_[a-zA-Z0-9_]+$`)

// IssueWithDNS can commission a new acme.sh DNS certificate using the configured plugin.
func IssueWithDNS(ctx context.Context, control service.Controller, method, domain, email string, dns DNSOptions) (Certificate, error) {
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
		args = append(args, "--dns-cloudflare", "--dns-cloudflare-credentials", CloudflareCredentialsPath, "--dns-cloudflare-propagation-seconds", "30")
		err = dns.withCloudflare(ctx, func() error { return control.Runner.Run(ctx, "certbot", args...) })
	case "letsencrypt-dns", "acmesh-dns":
		dir = nowDir + "/certs/" + domain
		result = Certificate{Chain: dir + "/fullchain.pem", Key: dir + "/privkey.pem"}
		if dns.Plugin == "" {
			err = renewDNS(ctx, control.Runner, domain, result.Chain, result.Key)
		} else {
			runner := control.Runner
			runner.Env = append(append([]string(nil), runner.Env...), dns.Environment...)
			err = issueDNS(ctx, runner, domain, email, dns.Plugin, result)
		}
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
	if now.Before(info.NotBefore) {
		return Certificate{}, fmt.Errorf("issued certificate is not valid yet (notBefore %s); check the system clock", info.NotBefore.Format(time.RFC3339))
	}
	if err := info.VerifyHostname(domain); err != nil || !now.Before(info.NotAfter) {
		return Certificate{}, fmt.Errorf("issued certificate cannot verify the domain or is outside its validity period")
	}
	if err := cert.KeyMatches(result.Chain, result.Key); err != nil {
		return Certificate{}, err
	}
	return result, nil
}

func issueDNS(ctx context.Context, runner execx.Runner, domain, email, plugin string, cert Certificate) error {
	if !dnsPlugin.MatchString(plugin) {
		return fmt.Errorf("invalid acme.sh DNS plugin")
	}
	home, err := acmeHome()
	if err != nil {
		return err
	}
	program := filepath.Join(home, "acme.sh")
	if err := runner.Run(ctx, program, "--home", home, "--issue", "--server", "letsencrypt",
		"--accountemail", email, "--dns", plugin, "--keylength", "ec-256", "-d", domain); err != nil {
		if code, ok := execx.ExitCode(err); !ok || code != 2 {
			return err
		}
	}
	_, err = os.Stat(filepath.Join(home, domain+"_ecc"))
	return installDNS(ctx, runner, home, domain, cert.Chain, cert.Key, err == nil)
}
