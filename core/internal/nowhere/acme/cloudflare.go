package acme

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/lock"
)

const CloudflareCredentialsPath = "/etc/cloudflare/credentials.ini"

type DNSOptions struct {
	Plugin                        string
	Environment                   []string
	CFToken, CFEmail, CFGlobalKey string
}

var credential = regexp.MustCompile(`^[A-Za-z0-9_-]{12,256}$`)

// SaveCloudflareCredentials updates renewal credentials when no issuance is needed.
func (d DNSOptions) SaveCloudflareCredentials(ctx context.Context) error {
	return d.withCloudflare(ctx, func() error { return nil })
}

func (d DNSOptions) withCloudflare(ctx context.Context, run func() error) (result error) {
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	lease, err := lock.Acquire(wait, "/run/adam-cloudflare-credentials.lock")
	if err != nil {
		return err
	}
	defer lease.Close()
	if d.CFToken == "" && d.CFEmail == "" && d.CFGlobalKey == "" {
		return run()
	}
	var content string
	if d.CFToken != "" && d.CFEmail == "" && d.CFGlobalKey == "" && credential.MatchString(d.CFToken) {
		content = "dns_cloudflare_api_token = " + d.CFToken + "\n"
	} else if d.CFToken == "" && config.IsValidEmail(d.CFEmail) && credential.MatchString(d.CFGlobalKey) {
		content = "dns_cloudflare_email = " + d.CFEmail + "\ndns_cloudflare_api_key = " + d.CFGlobalKey + "\n"
	} else {
		return fmt.Errorf("supply a valid Cloudflare API token or email and global key")
	}
	dir := filepath.Dir(CloudflareCredentialsPath)
	if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) {
		return err
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return fmt.Errorf("invalid Cloudflare credentials directory")
	}
	previous, err := readPrivateCloudflare()
	if err != nil {
		return err
	}
	if err := config.WriteAtomic(CloudflareCredentialsPath, []byte(content), 0o600); err != nil {
		return err
	}
	defer func() {
		if result == nil {
			return
		}
		if previous == nil {
			result = errors.Join(result, os.Remove(CloudflareCredentialsPath))
		} else {
			result = errors.Join(result, config.WriteAtomic(CloudflareCredentialsPath, previous, 0o600))
		}
	}()
	return run()
}

func readPrivateCloudflare() ([]byte, error) {
	info, err := os.Lstat(CloudflareCredentialsPath)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 16384 {
		return nil, fmt.Errorf("invalid Cloudflare credentials file")
	}
	return os.ReadFile(CloudflareCredentialsPath)
}

// CloudflarePlugin passes Cloudflare credentials directly to the acme.sh plugin.
func (d *DNSOptions) CloudflarePlugin() {
	if d.CFToken != "" {
		d.Environment = append(d.Environment, "CF_Token="+d.CFToken)
	} else if d.CFGlobalKey != "" {
		d.Environment = append(d.Environment, "CF_Email="+d.CFEmail, "CF_Key="+d.CFGlobalKey)
	}
}
