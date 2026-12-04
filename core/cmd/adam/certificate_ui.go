package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/maintenance"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/nowhere"
	"github.com/siyep/nowhere-/core/internal/nowhere/acme"
)

func (g guide) domainPrecheck(ctx context.Context, domain string) bool {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	resolved, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", domain)
	if len(resolved) == 0 {
		return g.reportDomainDNS(domain, nil, nil)
	}
	return g.reportDomainDNS(domain, resolved, netdl.PublicIPs(ctx))
}

func formatIPList(ips []netip.Addr) string {
	parts := make([]string, 0, len(ips))
	for _, address := range ips {
		parts = append(parts, address.Unmap().String())
	}
	return strings.Join(parts, " ")
}

func (g guide) reportDomainDNS(domain string, resolved, public []netip.Addr) bool {
	label := g.loc.T("域名") + " " + domain
	switch {
	case len(resolved) == 0:
		fmt.Fprintln(g.out, label, g.loc.T("当前解析不到任何 A/AAAA 记录（DNS 未生效或拼写错误），HTTP-01 很可能失败"))
	case len(public) == 0:
		fmt.Fprintln(g.out, g.loc.T("未能探测到本机公网 IP，无法确认域名"), domain, "("+formatIPList(resolved)+")", g.loc.T("是否指向本机"))
	default:
		var mismatches []netip.Addr
		for _, ip := range resolved {
			match := slices.ContainsFunc(public, func(local netip.Addr) bool { return local.Unmap() == ip.Unmap() })
			if !match {
				mismatches = append(mismatches, ip)
			}
		}
		switch len(mismatches) {
		case 0:
			fmt.Fprintln(g.out, g.loc.T("DNS 预检通过："), domain, "->", formatIPList(resolved))
			return true
		case len(resolved):
			fmt.Fprintf(g.out, "%s %s %s%s %s%s\n", label, g.loc.T("解析到"), formatIPList(resolved),
				g.loc.T("，但本机公网 IP 为"), formatIPList(public), g.loc.T("：两者不一致时 HTTP-01 会失败"))
			fmt.Fprintln(g.out, g.loc.T("若刚修改 DNS，请确认已传播：dig +short"), domain, g.loc.T("（或等待 10-30 分钟后重试）"))
		default:
			fmt.Fprintln(g.out, label, g.loc.T("存在指向其他地址的 A/AAAA 记录（如残留旧 AAAA 或多 A 记录）："),
				formatIPList(mismatches), g.loc.T(" — ACME CA 优先访问 IPv6，可能导致 HTTP-01 验证失败"))
		}
	}
	return false
}

func (n nowhereCLI) renewalDryRun(ctx context.Context) {
	values, err := nowhere.Settings("portal")
	if err != nil || values["TLS_MODE_VALUE"] != "2" || !acme.UsesCertbot(values["CERT_METHOD_VALUE"]) {
		return
	}
	g := guide{n.out, n.ui, n.loc}
	n.reportRenewalChain(ctx, g, values["CERT_METHOD_VALUE"], "")
	run, err := g.confirm("是否立即做一次续期演练（certbot renew --dry-run，不消耗 LE 配额）？", true)
	if err != nil || !run {
		g.print("已跳过续期演练，可用 Nowhere 菜单 11 检查证书状态与续期")
		return
	}
	g.print("演练中（约需 30-90 秒）...")
	dryRun, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	if err := acme.DryRunCertbot(dryRun, n.control, values["CERT_METHOD_VALUE"], values["DOMAIN_VALUE"]); err != nil {
		fmt.Fprintln(n.out, err)
		g.print("续期演练未通过：请根据上方报错排查（如 80 端口被占、DNS 凭证失效），否则证书到期后服务会中断")
		return
	}
	g.print("续期演练通过，自动续期链路可信")
}

func (n nowhereCLI) certificateStatus(ctx context.Context) error {
	g := guide{n.out, n.ui, n.loc}
	g.heading("证书状态与续期")
	if nowhere.Role() == "egress" {
		g.print("本机是 Egress 角色，不持有监听证书，无需续期")
		return nil
	}
	const dir = "/etc/nowhere"
	st, values, ok := cert.NowhereStatus(dir, time.Now())
	if !ok {
		return fmt.Errorf("%s", g.loc.T("未找到配置文件，请先执行安装"))
	}
	if st.TLSMode != "2" {
		g.print("当前为自签模式（tls=1），证书只存在内存中、无需续期")
		return nil
	}
	fmt.Fprintln(g.out, g.loc.T("域名       :"), st.Domain)
	fmt.Fprintln(g.out, g.loc.T("证书路径   :"), st.SourceCert)
	if st.RuntimeCert != "" && st.RuntimeCert != st.SourceCert {
		fmt.Fprintln(g.out, g.loc.T("运行副本   :"), st.RuntimeCert)
	}
	fmt.Fprintln(g.out, g.loc.T("申请方式   :"), st.Method)
	if _, err := cert.ParseLeafCert(st.SourceCert); err != nil {
		g.print("无法读取证书有效期（文件缺失或损坏），建议重新签发")
	} else {
		switch {
		case st.SourceDaysLeft < 0:
			fmt.Fprintln(g.out, g.loc.T("证书已过期"), -st.SourceDaysLeft, g.loc.T("天！请立即手动续期"))
		case st.SourceDaysLeft <= 30:
			fmt.Fprintln(g.out, g.loc.T("证书剩余"), st.SourceDaysLeft, g.loc.T("天（30 天内到期），建议立即手动续期"))
		default:
			fmt.Fprintln(g.out, g.loc.T("证书有效，剩余约"), st.SourceDaysLeft, g.loc.T("天"))
		}
	}
	if st.RuntimeCert != "" && st.RuntimeCert != st.SourceCert {
		switch st.SyncState {
		case "runtime-missing":
			fmt.Fprintln(g.out, g.loc.T("运行证书副本缺失："), st.RuntimeCert, g.loc.T("（请执行 adam repair 或下方续期同步）"))
		case "drift":
			g.print("运行证书副本与源证书不一致，将尝试同步...")
			syncCertificates(dir, "", true, n.control.Runner.Err)
		}
		if days, err := cert.ExpiryDays(st.RuntimeCert, time.Now()); err != nil {
			if st.SyncState != "runtime-missing" {
				fmt.Fprintln(g.out, g.loc.T("运行证书副本无法读取："), st.RuntimeCert)
			}
		} else if days < 0 {
			fmt.Fprintln(g.out, g.loc.T("运行证书副本已过期"), -days, g.loc.T("天"))
		} else {
			fmt.Fprintln(g.out, g.loc.T("运行证书副本剩余约"), days, g.loc.T("天"))
		}
	}
	g.print("自动续期链路检查：")
	switch st.Method {
	case "manual", "":
		g.print("手动提供的证书需要自行续期")
		return nil
	}
	if refreshed, _, ok := cert.NowhereStatus(dir, time.Now()); ok {
		st = refreshed
	}
	n.reportRenewalChain(ctx, g, st.Method, st.SyncState)
	if os.Geteuid() != 0 {
		return nil
	}
	renew, err := g.confirm("是否立即手动触发一次续期检查？（仅当证书满足续期条件时才会真的续签）", false)
	if err != nil || !renew {
		return err
	}
	before, _ := os.ReadFile(values["CRT_VALUE"])
	if err := acme.Renew(ctx, n.control); err != nil {
		fmt.Fprintln(n.control.Runner.Err, err)
		g.print("续期失败，请看上方报错")
		return err
	}
	if err := syncCertificates(dir, "", true, n.control.Runner.Err); err != nil {
		return err
	}
	after, _ := os.ReadFile(values["CRT_VALUE"])
	if bytes.Equal(before, after) {
		g.print("续期检查完成（证书尚未到期，无需重启）")
	} else if n.control.Init == "none" {
		g.print("证书已更新")
	} else {
		g.print("证书已更新并重启 Nowhere")
	}
	return nil
}

func (n nowhereCLI) reportRenewalChain(ctx context.Context, g guide, method, syncState string) {
	cron := hasScheduledRenewal()
	switch {
	case n.control.Init == "systemd":
		unit := "adam-maintain.timer"
		if n.control.Control(ctx, "is-active", unit) == nil {
			g.print("自动续期已就绪：Adam 每日维护定时器运行中")
		} else {
			fmt.Fprintln(g.out, g.loc.T("未发现有效的自动续期任务！"), "systemctl status", unit)
		}
	case cron != "":
		fmt.Fprintln(g.out, g.loc.T("cron 兜底续期任务存在"), cron)
	default:
		g.print("未发现有效的自动续期任务！")
	}
	if acme.UsesCertbot(method) {
		path, _ := exec.LookPath("certbot")
		fmt.Fprintln(g.out, g.loc.T("续期客户端："), "Certbot", firstValue(path, g.loc.T("未安装")))
	} else {
		home := firstValue(os.Getenv("ACME_HOME"), "/root/.acme.sh")
		path := filepath.Join(home, "acme.sh")
		if info, err := os.Stat(path); err != nil || info.Mode().Perm()&0o111 == 0 {
			fmt.Fprintln(g.out, g.loc.T("续期客户端："), "acme.sh", g.loc.T("未安装"), path)
		} else {
			fmt.Fprintln(g.out, g.loc.T("续期客户端："), "acme.sh", path)
		}
	}
	switch syncState {
	case "ok":
		g.print("证书同步：运行副本与源证书一致")
	case "drift", "runtime-missing", "source-missing":
		g.print("证书同步：需要处理，请检查源证书和运行副本")
	}
	if n.control.Init == "none" {
		g.print("每日维护会同步证书，请手动重启 Nowhere 服务")
	} else {
		g.print("每日维护会同步更新的证书并重启 Nowhere")
	}
	if lines, err := maintenance.Tail(maintenance.LogPath, 100); err == nil {
		for _, line := range slices.Backward(lines) {
			if strings.Contains(line, "Nowhere certificate renewal:") || strings.Contains(line, "Nowhere certificate sync:") {
				fmt.Fprintln(g.out, g.loc.T("最近的证书维护事件："), line)
				break
			}
		}
	}
}

func hasScheduledRenewal() string {
	for _, path := range []string{"/etc/cron.d/adam-maintain", "/etc/crontabs/root"} {
		data, _ := os.ReadFile(path)
		for line := range strings.SplitSeq(string(data), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasSuffix(line, " maintain --scheduled") && !strings.HasPrefix(line, "#") {
				return path
			}
		}
	}
	return ""
}
