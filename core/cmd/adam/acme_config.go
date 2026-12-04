package main

import (
	"flag"
	"os"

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

func promptDNS(g guide, method string, result *acme.DNSOptions) error {
	if method == "cloudflare-dns" {
		if info, err := os.Lstat(acme.CloudflareCredentialsPath); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
			use, err := g.confirm("检测到已有 Cloudflare 凭证文件（/etc/cloudflare/credentials.ini），是否直接复用？", true)
			if err != nil || use {
				return err
			}
		}
		return promptCloudflare(g, result)
	}
	if method != "letsencrypt-dns" && method != "acmesh-dns" {
		return nil
	}
	switch result.Plugin {
	case "dns_cf":
		if os.Getenv("CF_Token") != "" || os.Getenv("CF_Key") != "" || len(result.Environment) > 0 {
			return nil
		}
		if err := promptCloudflare(g, result); err != nil {
			return err
		}
		result.CloudflarePlugin()
	case "dns_dp", "dns_ali":
		idName, keyName, idLabel, keyLabel := "DP_Id", "DP_Key", "DNSPod ID", "DNSPod Token（输入不回显）:"
		if result.Plugin == "dns_ali" {
			idName, keyName = "Ali_Key", "Ali_Secret"
			idLabel, keyLabel = "阿里云 AccessKey ID", "阿里云 AccessKey Secret（输入不回显）:"
		}
		if os.Getenv(idName) != "" && os.Getenv(keyName) != "" {
			return nil
		}
		id, err := g.field(idLabel, "", nonempty, "DNS 凭证不能为空")
		if err != nil {
			return err
		}
		key, err := requiredSecret(g, keyLabel, false)
		if err != nil {
			return err
		}
		result.Environment = append(result.Environment, idName+"="+id, keyName+"="+key)
	}
	return nil
}

func promptCloudflare(g guide, result *acme.DNSOptions) error {
	auth, err := g.choose("Cloudflare 认证方式", "token",
		choice{"key", "Global API Key（需邮箱）"},
		choice{"token", "API Token（建议，只需 Token，需 Zone:DNS:Edit 权限）"})
	if err != nil {
		return err
	}
	if auth == "key" {
		label := g.loc.T("Cloudflare 邮箱") + " (" + g.loc.T("输入 q 取消") + ")"
		email, err := g.field(label, "", nonempty, "Cloudflare 邮箱不能为空")
		if err != nil {
			return err
		}
		if email == "q" {
			return errWizardCanceled
		}
		result.CFGlobalKey, err = requiredSecret(g, "Cloudflare Global API Key（输入不回显）:", true)
		if err == nil {
			result.CFEmail = email
		}
		return err
	}
	result.CFToken, err = requiredSecret(g, "Cloudflare API Token（输入不回显）:", true)
	return err
}

func requiredSecret(g guide, label string, canCancel bool) (string, error) {
	message := g.loc.T(label)
	if canCancel {
		message += " (" + g.loc.T("输入 q 取消") + ")"
	}
	for {
		secret, err := g.ui.Secret(message + " ")
		if err == nil && canCancel && secret == "q" {
			return "", errWizardCanceled
		}
		if err != nil || secret != "" {
			return secret, err
		}
		if canCancel {
			g.print("Cloudflare 凭证不能为空")
		} else {
			g.print("DNS 凭证不能为空")
		}
	}
}
