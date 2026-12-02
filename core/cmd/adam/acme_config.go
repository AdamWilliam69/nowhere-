package main

import (
	"flag"
	"os"

	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/nowhere/acme"
	"github.com/siyep/nowhere-/core/internal/prompt"
)

type dnsFiles struct {
	tokenFile, email, keyFile string
}

func (d *dnsFiles) flags(fs *flag.FlagSet) {
	fs.StringVar(&d.tokenFile, "cloudflare-token-file", "", "file containing a Cloudflare API token")
	fs.StringVar(&d.keyFile, "cloudflare-key-file", "", "file containing a Cloudflare global API key")
	fs.StringVar(&d.email, "cloudflare-email", "", "Cloudflare account email for a global API key")
}

func (d dnsFiles) options(plugin string) (acme.DNSOptions, error) {
	result := acme.DNSOptions{Plugin: plugin, CFEmail: d.email}
	for file, destination := range map[*string]string{&result.CFToken: d.tokenFile, &result.CFGlobalKey: d.keyFile} {
		if destination != "" {
			value, err := prompt.SecretFile(destination, 4096)
			if err != nil {
				return acme.DNSOptions{}, err
			}
			*file = value
		}
	}
	if plugin == "dns_cf" {
		result.CloudflarePlugin()
	}
	return result, nil
}

func promptDNS(ui *prompt.Prompter, loc i18n.Localizer, method string, result *acme.DNSOptions) error {
	if method == "cloudflare-dns" {
		if info, err := os.Lstat(acme.CloudflareCredentialsPath); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
			return nil
		}
		var err error
		result.CFToken, err = ui.Secret(loc.T("Cloudflare API Token（输入不回显）: "))
		return err
	}
	if method != "letsencrypt-dns" && method != "acmesh-dns" {
		return nil
	}
	switch result.Plugin {
	case "dns_cf":
		if os.Getenv("CF_Token") != "" || os.Getenv("CF_Key") != "" || len(result.Environment) > 0 {
			return nil
		}
		token, err := ui.Secret(loc.T("Cloudflare API Token（输入不回显）: "))
		if err != nil {
			return err
		}
		if token != "" {
			result.Environment = append(result.Environment, "CF_Token="+token)
		}
	case "dns_dp", "dns_ali":
		idName, keyName := "DP_Id", "DP_Key"
		if result.Plugin == "dns_ali" {
			idName, keyName = "Ali_Key", "Ali_Secret"
		}
		if os.Getenv(idName) != "" && os.Getenv(keyName) != "" {
			return nil
		}
		id, err := ui.Line(idName + ": ")
		if err != nil {
			return err
		}
		key, err := ui.Secret(keyName + ": ")
		if err != nil {
			return err
		}
		if id != "" && key != "" {
			result.Environment = append(result.Environment, idName+"="+id, keyName+"="+key)
		}
	}
	return nil
}
