package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/nowhere"
	"github.com/siyep/nowhere-/core/internal/nowhere/acme"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/proxy"
	"github.com/siyep/nowhere-/core/internal/realm"
	"github.com/siyep/nowhere-/core/internal/selfupdate"
	"github.com/siyep/nowhere-/core/internal/service"
)

func (n nowhereCLI) uninstall(ctx context.Context, adam string, purge bool) error {
	g := guide{n.out, n.ui, n.loc}
	g.heading("卸载 Nowhere")
	ok, err := n.opts.confirmUninstall(n.ui, n.loc, n.out, n.loc.T("确认卸载")+" [y/N]: ")
	if err != nil || !ok {
		return err
	}

	before := ports.Collect(ports.Discover(ctx, ""))
	hadRenewal := exists("/etc/letsencrypt/renewal-hooks/deploy/adam-sync-nowhere.sh") ||
		exists("/etc/letsencrypt/renewal-hooks/deploy/restart-nowhere.sh")
	values, _ := nowhere.Settings("portal")
	if err := nowhere.Uninstall(ctx, n.control, purge); err != nil {
		return err
	}
	xrayACME, xrayCF := xrayRenewalUsers(n.control.Init)
	if err := n.removeRenewalCron(ctx, renewalCronCleanup{
		removeCertbot: (hadRenewal || values["CERT_METHOD_VALUE"] == "letsencrypt-http" ||
			values["CERT_METHOD_VALUE"] == "cloudflare-dns") && !xrayCF && !hasXrayHTTPPort(before),
		removeACME: !xrayACME, keepForXray: xrayACME,
	}); err != nil {
		return err
	}
	if err := g.removeFirewall(ctx, n.control, before, "nowhere", "同时删除防火墙里 Nowhere 端口的放行规则（"); err != nil {
		return err
	}
	if exists(acme.CloudflareCredentialsPath) {
		if xrayCF {
			g.print("Cloudflare 凭证仍被 Xray 域名证书节点使用（xhttp-tls，续期也依赖它），未删除；如 Xray 已卸载或不再用该凭证，请手动删除")
		} else {
			remove, err := g.confirmRemoval("删除保存的 Cloudflare API 凭证（/etc/cloudflare/credentials.ini）？", false)
			if err != nil {
				return err
			}
			if remove {
				if err := os.Remove(acme.CloudflareCredentialsPath); err != nil && !os.IsNotExist(err) {
					return err
				}
				g.print("已删除 Cloudflare 凭证")
			}
		}
	}

	if componentPresent(n.control.Init, "adam-realm", "/usr/local/bin/realm", "/etc/adam-realm") {
		remove, err := g.confirmRemoval("是否同时卸载 Realm 端口转发？", false)
		if err != nil {
			return err
		}
		if remove {
			r := realmCLI{control: n.control, ui: n.ui, opts: n.opts, loc: n.loc, output: n.out}
			if err := r.uninstall(ctx); err != nil {
				return err
			}
		}
	}
	caddy := componentPresent(n.control.Init, "adam-caddy", "/usr/local/bin/caddy", "/etc/adam-caddy")
	tunnel := componentPresent(n.control.Init, "adam-cloudflared", "/usr/local/bin/cloudflared", "/etc/adam-cloudflared")
	if caddy || tunnel {
		remove, err := g.confirmRemoval("是否同时卸载域名反代（Caddy / Cloudflare Tunnel）？", false)
		if err != nil {
			return err
		}
		if remove {
			for _, component := range []struct{ present, tunnel bool }{{caddy, false}, {tunnel, true}} {
				if component.present {
					p := proxyCLI{tunnel: component.tunnel, control: n.control, ui: n.ui, opts: n.opts, loc: n.loc, output: n.out}
					if err := p.uninstall(ctx); err != nil {
						return err
					}
				}
			}
		}
	}
	remove, err := g.confirmRemoval("是否同时删除快捷命令 adam/zt/pz/cxpz/cq？", false)
	if err != nil {
		return err
	}
	if remove {
		if err := selfupdate.RemoveShortcuts("/usr/local/bin"); err != nil {
			return err
		}
		if exists("/usr/local/bin/snell-server") || exists("/opt/adam-xray/xray") || ports.UFWInstalled() || exists("/usr/bin/fail2ban-client") {
			fmt.Fprintln(n.out, n.loc.T("删除后 Snell / Xray / 防火墙 / Fail2ban 的管理入口需改用"), adam, n.loc.T("直接运行（Snell 自动更新不受影响）"))
		}
		fmt.Fprintf(n.out, "%s %s %s\n", n.loc.T("快捷命令已删除（管理脚本副本"), adam, n.loc.T("已保留，如需清除请手动删除）"))
	}
	if !purge && exists("/etc/nowhere") {
		fmt.Fprintf(n.out, "%s /etc/nowhere%s /etc/nowhere\n", n.loc.T("已保留"), n.loc.T("（含密钥配置与证书文件），如需彻底清除请手动: rm -rf"))
	}
	g.print("Nowhere 已卸载")
	return nil
}

func (r realmCLI) uninstall(ctx context.Context) error {
	g := guide{r.output, r.ui, r.loc}
	const dir = "/etc/adam-realm"
	purge, err := g.confirmRemoval(r.loc.T("同时删除规则配置目录")+" "+dir+r.loc.T("？"), false)
	if err != nil {
		return err
	}
	before := ports.Collect(ports.Discover(ctx, ""))
	if err := realm.Uninstall(ctx, r.control, purge); err != nil {
		return err
	}
	if !purge && exists(dir) {
		fmt.Fprintln(r.output, r.loc.T("已保留规则目录"), dir)
	}
	if err := g.removeFirewall(ctx, r.control, before, "realm", "同时删除防火墙中 Realm 端口的放行规则（"); err != nil {
		return err
	}
	g.print("Realm 已卸载")
	return nil
}

func (p proxyCLI) uninstall(ctx context.Context) error {
	g := guide{p.output, p.ui, p.loc}
	dir, done := "/etc/adam-caddy", "Caddy 已卸载"
	if p.tunnel {
		dir, done = "/etc/adam-cloudflared", "cloudflared 已卸载"
	}
	purge, err := g.confirmRemoval(p.loc.T("同时删除配置目录")+" "+dir+p.loc.T("？"), false)
	if err != nil {
		return err
	}
	before := ports.Collect(ports.Discover(ctx, ""))
	if err := proxy.Uninstall(ctx, p.control, p.tunnel, purge); err != nil {
		return err
	}
	if !p.tunnel {
		if err := g.removeFirewall(ctx, p.control, before, "caddy", "同时删除防火墙中 Caddy 端口的放行规则（"); err != nil {
			return err
		}
	}
	g.print(done)
	return nil
}

func (g guide) removeFirewall(ctx context.Context, ctl service.Controller, before ports.Registry, owner, question string) error {
	if !ports.UFWInstalled() {
		return nil
	}
	var specs []string
	for _, item := range before.Entries {
		if item.Service == owner {
			specs = append(specs, item.Spec())
		}
	}
	if len(specs) == 0 {
		return nil
	}
	remove, err := g.confirmRemoval(g.loc.T(question)+strings.Join(specs, " ")+g.loc.T("）？"), true)
	if err != nil || !remove {
		return err
	}
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	lease, err := lock.Acquire(wait, "/run/adam-maintain.lock")
	cancel()
	if err != nil {
		return err
	}
	defer lease.Close()
	paths := ports.Discover(ctx, "")
	remaining := ports.Collect(paths)
	var ranges []ports.PortRange
	for _, item := range before.Entries {
		if item.Service == owner {
			if _, shared := remaining.CheckConflict(item.Port, item.Proto, owner); !shared {
				ranges = append(ranges, ports.PortRange{First: item.Port, Last: item.Port, Protocol: item.Proto})
			} else {
				fmt.Fprintln(g.out, g.loc.T("端口"), item.Spec(), g.loc.T("仍被其他服务使用，保留防火墙规则"))
			}
		}
	}
	firewall := ports.Firewall{Runner: ctl.Runner, Output: g.out}
	return firewall.Close(ctx, ranges, paths.SSHPorts, func(string) bool { return false })
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func componentPresent(init, unit, binary, dir string) bool {
	path := "/etc/adam/services/" + unit + ".env"
	switch init {
	case "systemd":
		path = "/etc/systemd/system/" + unit + ".service"
	case "openrc":
		path = "/etc/init.d/" + unit
	}
	return exists(binary) || exists(dir) || exists(path)
}

func xrayRenewalUsers(init string) (acmesh, cloudflare bool) {
	if !componentPresent(init, "adam-xray", "/opt/adam-xray/xray", "/etc/systemd/system/adam-xray.service") {
		return false, false
	}
	entries, _ := os.ReadDir("/etc/adam-xray/nodes")
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".env") {
			continue
		}
		values, err := config.ParseSafeEnvFile(filepath.Join("/etc/adam-xray/nodes", entry.Name()), nil)
		if err != nil {
			continue
		}
		source := values["N_CERT_SRC"]
		acmesh = acmesh || strings.Contains(source, "acme.sh")
		cloudflare = cloudflare || values["N_TYPE"] == "xhttp-tls"
		if rest, ok := strings.CutPrefix(source, "/etc/letsencrypt/live/"); ok {
			domain, _, _ := strings.Cut(rest, "/")
			if config.IsValidDomain(domain) {
				data, _ := os.ReadFile(filepath.Join("/etc/letsencrypt/renewal", domain+".conf"))
				for line := range strings.SplitSeq(string(data), "\n") {
					name, value, _ := strings.Cut(line, "=")
					cloudflare = cloudflare || (strings.TrimSpace(name) == "authenticator" && strings.TrimSpace(value) == "dns-cloudflare")
				}
			}
		}
	}
	return acmesh, cloudflare
}

func hasXrayHTTPPort(registry ports.Registry) bool {
	for _, entry := range registry.Entries {
		if entry.Service == "xray" && entry.Port == 80 && entry.Proto == "tcp" {
			return true
		}
	}
	return false
}

// EOF leaves optional cleanup unselected after the service has already been removed.
func (g guide) confirmRemoval(label string, defaultYes bool) (bool, error) {
	remove, err := g.confirm(label, defaultYes)
	if err == io.EOF {
		return false, nil
	}
	return remove, err
}

type renewalCronCleanup struct {
	removeCertbot, removeACME, keepForXray, removeScheduledAdam bool
}

func (n nowhereCLI) removeRenewalCron(ctx context.Context, cleanup renewalCronCleanup) error {
	g := guide{n.out, n.ui, n.loc}
	home := firstValue(os.Getenv("ACME_HOME"), "/root/.acme.sh")
	if exists(home) {
		g.print("acme.sh 目录仍保留，如确认不再需要请手动删除：rm -rf ~/.acme.sh")
	}
	if _, err := exec.LookPath("crontab"); err != nil {
		return nil
	}
	runner := n.control.Runner
	runner.Env = append(runner.Env, "LC_ALL=C")
	data, err := runner.CombinedOutput(ctx, "crontab", "-l")
	if err != nil {
		if strings.Contains(string(data), "no crontab") {
			return nil
		}
		return err
	}
	var lines []string
	var removedCertbot, removedACME, removedAdam bool
	for line := range strings.SplitSeq(string(data), "\n") {
		if cleanup.removeScheduledAdam && legacyAdamSchedule(line) {
			removedAdam = true
			continue
		}
		if strings.Contains(line, "certbot renew") &&
			(strings.Contains(line, "--deploy-hook") && strings.Contains(line, "restart-nowhere.sh") ||
				cleanup.removeCertbot && strings.HasSuffix(line, "# Adam ACME")) {
			removedCertbot = true
			continue
		}
		if strings.Contains(line, filepath.Join(home, "acme.sh")) && strings.Contains(line, "--cron") {
			if cleanup.removeACME {
				removedACME = true
				continue
			}
			if cleanup.keepForXray {
				g.print("Xray 仍在使用 acme.sh 续期，已保留 acme.sh 的 cron 任务")
			}
		}
		lines = append(lines, line)
	}
	if !removedCertbot && !removedACME && !removedAdam {
		return nil
	}
	runner.In = strings.NewReader(strings.Join(lines, "\n"))
	if err := runner.Run(ctx, "crontab", "-"); err != nil {
		return errors.Join(fmt.Errorf("update ACME renewal crontab"), err)
	}
	if removedCertbot {
		g.print("已移除 certbot 续期的 cron 兜底任务")
	}
	if removedACME {
		g.print("已移除 acme.sh 的 cron 续期任务")
	}
	return nil
}

// legacyAdamSchedule recognizes only root cron commands that invoke Adam's
// installed entrypoints with a scheduled management action.
func legacyAdamSchedule(line string) bool {
	fields := strings.Fields(line)
	if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
		return false
	}
	offset := 5
	if strings.HasPrefix(fields[0], "@") {
		offset = 1
	}
	if len(fields) < offset+2 {
		return false
	}
	program := strings.Trim(fields[offset], "'\"")
	switch program {
	case "/usr/local/bin/adam", "/usr/local/bin/adam-core", "/usr/local/bin/adam-nowhere-manager.sh", "/usr/local/bin/nowhere-install.sh":
		switch fields[offset+1] {
		case "maintain", "watchdog", "update-script", "snell-autoupdate":
			return true
		}
	}
	return false
}
