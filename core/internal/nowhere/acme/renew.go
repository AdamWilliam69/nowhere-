// Package acme coordinates external ACME clients for Nowhere.
package acme

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/service"
)

const nowDir = "/etc/nowhere"

// Renew runs the configured issuer for an existing Portal certificate.
func Renew(ctx context.Context, control service.Controller) error {
	values, err := config.ParseSafeEnvFile(nowDir+"/nowhere.env", nil)
	if err != nil {
		return err
	}
	domain := values["DOMAIN_VALUE"]
	if values["TLS_MODE_VALUE"] != "2" || !config.IsValidDomain(domain) {
		return fmt.Errorf("Nowhere Portal requires a configured TLS certificate and domain")
	}
	if role, err := os.ReadFile(nowDir + "/role"); err == nil && strings.TrimSpace(string(role)) != "portal" {
		return fmt.Errorf("certificate renewal requires a Nowhere Portal")
	}
	return RenewDomain(ctx, control, values["CERT_METHOD_VALUE"], domain, values["CRT_VALUE"], values["KEY_PEM_VALUE"])
}

// RenewDomain renews a managed certificate using its configured issuer.
func RenewDomain(ctx context.Context, control service.Controller, method, domain, chain, key string) error {
	if !config.IsValidDomain(domain) {
		return fmt.Errorf("invalid ACME renewal domain")
	}
	switch method {
	case "letsencrypt-http", "cloudflare-dns":
		return renewCertbot(ctx, control, method, domain, false)
	case "letsencrypt-dns", "acmesh-dns":
		return renewDNS(ctx, control.Runner, domain, chain, key, false)
	default:
		return fmt.Errorf("the configured certificate has no managed renewal method")
	}
}

func UsesCertbot(method string) bool {
	return method == "letsencrypt-http" || method == "cloudflare-dns"
}

// DryRunCertbot tests renewal against Certbot's staging server.
func DryRunCertbot(ctx context.Context, control service.Controller, method, domain string) error {
	if !UsesCertbot(method) || !config.IsValidDomain(domain) {
		return fmt.Errorf("Certbot staging renewal requires a managed domain")
	}
	return renewCertbot(ctx, control, method, domain, true)
}

func renewCertbot(ctx context.Context, control service.Controller, method, domain string, dryRun bool) error {
	args := []string{"renew", "--cert-name", domain, "--non-interactive"}
	if dryRun {
		args = append(args, "--dry-run")
	}
	action := func() error { return control.Runner.Run(ctx, "certbot", args...) }
	if method == "letsencrypt-http" {
		return withHTTPPort(ctx, control, action)
	}
	return (DNSOptions{}).withCloudflare(ctx, action)
}

// Due reports when a managed source is missing, invalid or approaching expiry.
func Due(chain string, now time.Time) bool {
	leaf, err := cert.ParseLeafCert(chain)
	return err != nil || leaf.NotBefore.After(now) || leaf.NotAfter.Sub(now) < 30*24*time.Hour
}

func RenewPortalIfDue(ctx context.Context, ctl service.Controller) error {
	report, values, found := cert.NowhereStatus(nowDir, time.Now())
	if !found || report.TLSMode != "2" {
		return nil
	}
	switch values["CERT_METHOD_VALUE"] {
	case "letsencrypt-http", "cloudflare-dns", "letsencrypt-dns", "acmesh-dns":
		if Due(values["CRT_VALUE"], time.Now()) {
			return Renew(ctx, ctl)
		}
	}
	return nil
}

func renewDNS(ctx context.Context, runner execx.Runner, domain, crt, key string, force bool) error {
	home, err := acmeHome()
	if err != nil {
		return err
	}
	source := nowDir + "/certs/" + domain
	if (crt != source+"/fullchain.pem" || key != source+"/privkey.pem") &&
		(crt != nowDir+"/certs/fullchain.pem" || key != nowDir+"/certs/privkey.pem") {
		return fmt.Errorf("invalid managed acme.sh certificate destinations")
	}
	program := filepath.Join(home, "acme.sh")
	args := []string{"--home", home, "--renew", "-d", domain}
	if force {
		args = append(args, "--force")
	}
	ecc := false
	if info, err := os.Stat(filepath.Join(home, domain+"_ecc")); err == nil && info.IsDir() {
		args = append(args, "--ecc")
		ecc = true
	}
	if err := runner.Run(ctx, program, args...); err != nil {
		if code, ok := execx.ExitCode(err); !ok || code != 2 {
			return fmt.Errorf("renew acme.sh certificate: %w", err)
		}
	}
	return installDNS(ctx, runner, home, domain, crt, key, ecc)
}

func acmeHome() (string, error) {
	home := os.Getenv("ACME_HOME")
	if home == "" {
		home = "/root/.acme.sh"
	}
	if !filepath.IsAbs(home) {
		return "", fmt.Errorf("acme.sh home must be an absolute path")
	}
	return home, nil
}

func installDNS(ctx context.Context, runner execx.Runner, home, domain, crt, key string, ecc bool) error {
	if err := os.MkdirAll(filepath.Dir(crt), 0o750); err != nil {
		return err
	}
	args := []string{"--home", home, "--install-cert", "-d", domain, "--fullchain-file", crt, "--key-file", key}
	if ecc {
		args = append(args, "--ecc")
	}
	install, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return runner.Run(install, filepath.Join(home, "acme.sh"), args...)
}
