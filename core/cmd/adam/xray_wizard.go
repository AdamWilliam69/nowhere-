package main

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/nowhere/acme"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/xray"
)

var xrayReleaseTag = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+){1,3}$`)

func (x xrayCLI) guideInstall(ctx context.Context, options *xray.InstallOptions) error {
	g := guide{x.out, x.ui, x.loc}
	g.heading("安装 Xray（SS / VLESS）")
	if err := g.preflight("Xray-core", "/opt/adam-xray/xray", "/etc/adam-xray", x.opts.AssumeYes); err != nil {
		return err
	}
	if xray.Installed() {
		g.print("已安装 Xray，将按所选通道重装或切换版本，节点配置保留。")
	}
	g.print("如果主机还运行 xray.service 或 3x-ui，Adam 的 Xray 实例独立管理，请为节点选择不同的端口。",
		"跟随最新版本前请了解：",
		"· 官方最新版本通常标记为预发布。",
		"· 较新的 REALITY 服务端要求客户端握手支持 X25519MLKEM768。请更新 Xray 或 Mihomo 并重新导入链接，部分旧客户端（如旧版 sing-box）无法连接。",
		"· 自动更新先校验现有配置，校验失败时保留当前内核，启动失败时回滚。",
		"· 客户端暂无法升级时，可固定到兼容版本，例如 v26.3.27。")
	var err error
	options.Channel, err = g.choose("版本通道：", "prerelease",
		choice{"prerelease", "prerelease - 跟随官方最新版（含预发布，默认）"},
		choice{"stable", "stable     - 只跟官方标记为正式版的发布（官方近期没有这样的发布时会提示）"},
		choice{"pin", "pin - 指定一个版本并固定，不自动更新"})
	if err != nil {
		return err
	}
	if options.Channel == "pin" {
		options.Tag, err = g.field("输入版本号（如 v26.3.27，回车或 q 取消）", "", func(s string) bool {
			return s == "" || s == "q" || xrayReleaseTag.MatchString(s)
		}, "版本号格式不正确")
		if err != nil {
			return err
		}
		if options.Tag == "" || options.Tag == "q" {
			return errWizardCanceled
		}
	}
	settings, err := xray.Settings()
	if err != nil {
		return err
	}
	host := settings["XRAY_PUBLIC_HOST"]
	if host == "" {
		host = netdl.PublicHost(ctx)
	}
	if host == "" {
		g.print("未探测到，请手动输入")
	}
	for {
		options.Host, err = g.field("生成分享链接用的公网地址（域名或 IP）", host, config.IsSafeHost, "地址格式不合法，请输入有效的域名或 IP")
		if err != nil {
			return err
		}
		ok, err := g.confirmPublicHost(ctx, options.Host)
		if err != nil {
			return err
		}
		if ok {
			break
		}
	}
	if options.Channel != "pin" {
		auto, err := g.confirm("开启自动更新？（每日检查官方发布；先校验配置，启动失败自动回滚）", true)
		if err != nil {
			return err
		}
		options.Auto = &auto
		options.ConfirmPrerelease = func(tag string) (bool, error) {
			fmt.Fprintf(x.out, x.loc.T("没有找到正式版，是否改为跟随最新预发布版 %s？")+"\n", tag)
			return g.confirm("确认继续", true)
		}
	}
	options.Resolved = func(tag, asset string) {
		fmt.Fprintf(x.out, "%s %s (%s)\n", x.loc.T("将安装:"), tag, asset)
	}
	g.print("正在查询官方发布 ...")
	return nil
}

func (x xrayCLI) nodeWizard(ctx context.Context, n *xray.NodeOptions) error {
	g := guide{x.out, x.ui, x.loc}
	g.heading("添加 Xray 节点")
	var err error
	n.Type, err = g.choose("节点类型", "",
		choice{"vision", "VLESS + REALITY + Vision（TCP 直连，最常用）"},
		choice{"xhttp-reality", "VLESS + XHTTP + REALITY（直连，可叠加 VLESS Encryption）"},
		choice{"xhttp-cdn", "VLESS + XHTTP + TLS / 明文回源（套 CDN，需要域名）"},
		choice{"venc", "VLESS Encryption + XHTTP（ML-KEM-768 抗量子，不依赖 TLS）"},
		choice{"ss2022", "Shadowsocks 2022（TCP + UDP）"},
		choice{"xhttp-tls", "VLESS + XHTTP + TLS（直连域名证书，证书自动申请，IP 照常用）"},
		choice{"0", "返回"})
	if err != nil || n.Type == "0" {
		n.Type = ""
		return err
	}
	defaultPort := map[string]string{"vision": "443", "xhttp-reality": "8443", "xhttp-tls": "443", "xhttp-cdn": "2053", "venc": "8880", "ss2022": "8388"}[n.Type]
	switch n.Type {
	case "vision", "xhttp-reality":
		n.SNI, err = x.realitySNI(ctx)
	case "xhttp-tls":
		g.print("直连域名证书节点：客户端连域名或本机 IP 均可（SNI 始终为域名，证书只验证域名）")
		n.Domain, err = g.field("域名（须已解析到本机，证书将签发给它）", "", config.IsValidDomain, "域名格式不正确")
	case "xhttp-cdn":
		g.print("本节点用于套 CDN（如 Cloudflare）：客户端连 CDN 的域名，CDN 再回源到本机。")
		n.Domain, err = g.field("已接入 CDN 的域名（如 cdn.example.com）", "", config.IsValidDomain, "域名格式不正确")
	case "venc":
		g.print("VLESS Encryption + XHTTP 由 VLESS 自身加密，适合直连或 CDN 明文回源。")
	}
	if err != nil {
		return err
	}
	manual := false
	switch n.Type {
	case "xhttp-cdn":
		origin, err := g.choose("CDN 回源方式：", "tls",
			choice{"tls", "TLS 回源 + 自签证书（Cloudflare SSL/TLS 模式选 Full）"},
			choice{"manual", "TLS 回源 + 已有证书（Cloudflare Full (strict) 可用，续期后自动同步）"},
			choice{"plain", "明文 HTTP 回源（Cloudflare 选 Flexible，支持 80/8080/8880/2052/2082/2086/2095）"})
		if err != nil {
			return err
		}
		n.Origin = origin
		manual = origin == "manual"
		if manual {
			n.Origin = "tls"
		}
		if n.Origin == "plain" {
			defaultPort = "8080"
		} else {
			g.print("Cloudflare HTTPS 回源支持 443/2053/2083/2087/2096/8443。")
		}
		clientPort, err := g.port("客户端连接 CDN 的端口", "443")
		if err != nil {
			return err
		}
		n.ClientPort, _ = strconv.Atoi(clientPort)
	case "xhttp-tls":
		if err := x.nodeCertificate(ctx, n); err != nil || n.Type == "" {
			return err
		}
	}
	if manual {
		n.Certificate, err = g.field("证书文件路径（fullchain.pem）", "", nonempty, "请输入证书文件路径")
		if err == nil {
			n.Key, err = g.field("私钥文件路径（privkey.pem）", "", nonempty, "请输入私钥文件路径")
		}
		if err != nil {
			return err
		}
	}
	preferred, _ := strconv.Atoi(defaultPort)
	if suggested, err := xray.SuggestNodePort(ctx, n.Type, preferred); err == nil && suggested != preferred {
		defaultPort = strconv.Itoa(suggested)
	}
	for {
		port, err := g.port("本机监听端口（1–65535）", defaultPort)
		if err != nil {
			return err
		}
		n.Port, _ = strconv.Atoi(port)
		if err := xray.CheckNodePort(ctx, n.Type, n.Port); err == nil {
			break
		} else if ctx.Err() != nil {
			return ctx.Err()
		} else {
			fmt.Fprintln(g.out, err)
			g.print("请重新选择 Xray 监听端口")
		}
	}
	switch n.Type {
	case "ss2022":
		n.Method, err = g.choose("Shadowsocks 2022 加密方式：", "2022-blake3-aes-128-gcm",
			choice{"2022-blake3-aes-128-gcm", "2022-blake3-aes-128-gcm"},
			choice{"2022-blake3-aes-256-gcm", "2022-blake3-aes-256-gcm"},
			choice{"2022-blake3-chacha20-poly1305", "2022-blake3-chacha20-poly1305"})
	default:
		fingerprintDefault := "按主流占比随机（chrome 45% / safari 20% / firefox 15% / edge 10% / ios 10%，默认）"
		if n.Type == "vision" || n.Type == "xhttp-reality" {
			fingerprintDefault = "按主流占比随机（chrome 60% / firefox 25% / safari 15%，默认）"
		}
		n.Fingerprint, err = g.choose("客户端 uTLS 指纹（写入分享链接 fp=，模拟主流浏览器 ClientHello）：", "auto",
			choice{"auto", fingerprintDefault}, choice{"chrome", "chrome"}, choice{"firefox", "firefox"},
			choice{"safari", "safari"}, choice{"edge", "edge"}, choice{"ios", "ios"}, choice{"randomized", "randomized"})
		if err == nil && (n.Type == "vision" || n.Type == "xhttp-reality") {
			n.Fingerprint, err = g.reviewRealityFingerprint(n.Fingerprint)
		}
		if n.Fingerprint == "auto" {
			n.Fingerprint = ""
		}
	}
	if err != nil {
		return err
	}
	if n.Type != "vision" && n.Type != "ss2022" {
		encrypt := n.Type == "venc"
		if !encrypt {
			encrypt, err = g.confirm("叠加 VLESS Encryption（抗量子密钥交换，客户端需较新的 Xray 内核）？", false)
			if err != nil {
				return err
			}
		}
		if encrypt {
			n.Encryption, err = g.choose("认证方式：", "pq",
				choice{"pq", "ML-KEM-768（抗量子，默认）"}, choice{"x25519", "X25519（密钥更短）"})
			if err != nil {
				return err
			}
		} else {
			n.Encryption = "none"
		}
	}
	n.Name, err = g.field("节点名称（可选，用于分享链接）", "", nil, "")
	return err
}

func (g guide) reviewRealityFingerprint(fp string) (string, error) {
	switch fp {
	case "edge", "ios":
		fmt.Fprintln(g.out, g.loc.T("Xray ≥ v26.9.8 的 REALITY 服务端会拒绝不带 X25519MLKEM768 的 ClientHello，"), fp, g.loc.T("指纹必然握手失败"))
		ok, err := g.confirm("仍要使用该指纹？（否则改用 chrome）", false)
		if err != nil {
			return "", err
		}
		if !ok {
			fp = "chrome"
		}
	case "randomized":
		g.print("randomized 需较新的 Xray 客户端（只从带 X25519MLKEM768 的指纹中随机），旧客户端可能偶发握手失败")
	}
	if fp != "chrome" {
		g.print("提示：Mihomo / Clash Meta 客户端连 REALITY 只有 chrome 指纹可用，用这类客户端请改 fp=chrome")
	}
	if fp != "auto" {
		fmt.Fprintln(g.out, g.loc.T("已选 uTLS 指纹:"), fp)
	}
	return fp, nil
}

func (x xrayCLI) nodeCertificate(ctx context.Context, n *xray.NodeOptions) error {
	g := guide{x.out, x.ui, x.loc}
	n.DNS = acme.DNSOptions{}
	n.Certificate, n.Key = "", ""
	n.ReuseCertificate = false
	domain := strings.ToLower(n.Domain)
	for _, method := range []string{"letsencrypt-http", "letsencrypt-dns"} {
		existing := acme.ManagedCertificate(method, domain)
		if remaining, matches := existing.RemainingValidity(domain, time.Now()); matches && remaining >= acme.MinimumReuseValidity {
			reuse, err := g.confirm("检测到匹配域名且至少剩余 15 天的证书，是否复用？", true)
			if err != nil {
				return err
			}
			if reuse {
				n.Certificate, n.Key, n.ReuseCertificate = existing.Chain, existing.Key, true
				n.Issuer = ""
				return nil
			}
			break
		}
	}
	var err error
	for {
		n.Issuer, err = g.choose("TLS 证书方式：", "letsencrypt-http", append(append([]choice(nil), certificateChoices...), choice{"0", "取消"})...)
		if err != nil {
			return err
		}
		if n.Issuer == "0" {
			n.Type = ""
			return nil
		}
		checked := g.domainPrecheck(ctx, n.Domain)
		if n.Issuer != "letsencrypt-http" {
			break
		}
		if !checked {
			proceed, err := g.confirm("域名解析未通过，HTTP-01 很可能失败，仍要继续申请？", false)
			if err != nil {
				return err
			}
			if !proceed {
				continue
			}
		}
		busy, err := ports.Listening(ctx, "", 80, "tcp")
		if err == nil && busy {
			g.print("当前 80 端口已被占用，HTTP-01 签发可能失败：")
			proceed, err := g.confirm("仍要继续？", false)
			if err != nil {
				return err
			}
			if !proceed {
				continue
			}
		}
		break
	}
	if n.Issuer == "manual" {
		n.Certificate, err = g.field("证书文件路径（fullchain.pem）", "", nonempty, "请输入证书文件路径")
		if err != nil {
			return err
		}
		n.Key, err = g.field("私钥文件路径（privkey.pem）", "", nonempty, "请输入私钥文件路径")
		return err
	}
	n.Email, err = g.field("ACME 邮箱（证书账户用）", n.Email, config.IsValidEmail, "邮箱格式不正确")
	if err != nil {
		return err
	}
	if n.Issuer == "letsencrypt-dns" {
		n.DNS.Plugin, err = g.choose("DNS 服务商：", "dns_cf",
			choice{"dns_cf", "Cloudflare"}, choice{"dns_dp", "DNSPod"}, choice{"dns_ali", "阿里云"},
			choice{"custom", "其他 DNS 服务商（输入 acme.sh 插件名，凭证通过环境变量提供）"})
		if err == nil && n.DNS.Plugin == "custom" {
			n.DNS.Plugin, err = g.field("acme.sh DNS plugin", "", nonempty, "请输入 DNS 插件名")
		}
		if err != nil {
			return err
		}
	}
	if err := promptDNS(g, n.Issuer, &n.DNS); err != errWizardCanceled {
		return err
	}
	g.print("已取消")
	n.Type = ""
	return nil
}

func (x xrayCLI) realitySNI(ctx context.Context) (string, error) {
	g := guide{x.out, x.ui, x.loc}
	method, err := g.choose("REALITY 伪装站点（须支持 TLS 1.3 + HTTP/2，握手转发到站点的 443 端口）：", "auto",
		choice{"auto", "从候选池随机抽取并实测择优（推荐，默认）"},
		choice{"list", "从候选池手动选择"}, choice{"custom", "自定义"})
	if err != nil {
		return "", err
	}
	if method == "auto" {
		g.print("正在实测候选伪装站点（TLS 1.3 + HTTP/2 + 延迟择优）...")
		host, measured := xray.SelectRealitySite(ctx, func(host string, elapsed time.Duration) {
			if elapsed == 0 {
				fmt.Fprintln(x.out, " ", host+":", x.loc.T("不通过，换下一个"))
			} else {
				fmt.Fprintf(x.out, "  %s: OK (%s)\n", host, elapsed.Round(time.Millisecond))
			}
		})
		if measured {
			fmt.Fprintln(x.out, x.loc.T("已选定最低延迟伪装站点:"), host)
		} else {
			fmt.Fprintln(x.out, x.loc.T("候选站点均未通过本机实测（可能是本机出网受限），暂用"), host)
		}
		return host, ctx.Err()
	}
	var host string
	if method == "custom" {
		for {
			host, err = g.field("输入域名（不带 https:// 和端口）", "", config.IsValidDomain, "域名格式不正确")
			if err != nil {
				return "", err
			}
			host = strings.ToLower(host)
			if !realityCaution(host) {
				break
			}
			g.print("该域名含 apple/icloud/microsoft 或属 .cn/.ru/.ir：Xray 会提示易被封 IP，不建议作 REALITY 伪装站点")
			ok, err := g.confirm("仍要使用？", false)
			if err != nil {
				return "", err
			}
			if ok {
				break
			}
		}
	} else {
		var sites []choice
		for _, host := range xray.RealitySites() {
			sites = append(sites, choice{host, host})
		}
		host, err = g.choose("选择站点", "", sites...)
		if err != nil {
			return "", err
		}
	}
	if elapsed := xray.ProbeRealitySite(ctx, host); elapsed > 0 {
		fmt.Fprintf(x.out, "  %s: OK (%s) · %s\n", host, elapsed.Round(time.Millisecond), x.loc.T("支持 TLS 1.3 + HTTP/2，可用"))
	} else {
		fmt.Fprintln(x.out, x.loc.T("从本机未能确认"), host,
			x.loc.T("支持 TLS 1.3 + HTTP/2（也可能只是本机到它的网络不通），如连不上请换一个站点"))
	}
	return host, ctx.Err()
}

func realityCaution(host string) bool {
	return strings.Contains(host, "apple") || strings.Contains(host, "icloud") || strings.Contains(host, "microsoft") ||
		strings.HasSuffix(host, ".cn") || strings.HasSuffix(host, ".ru") || strings.HasSuffix(host, ".ir")
}

func (x xrayCLI) printNode(ctx context.Context, tag string, n xray.NodeOptions) {
	g := guide{x.out, x.ui, x.loc}
	values, _ := xray.NodeSettings(tag)
	fmt.Fprintf(x.out, "[%s] %s · %s %s\n", tag, x.nodeType(n.Type), x.loc.T("端口"), firstValue(values["N_PORT"], strconv.Itoa(n.Port)))
	x.nodeFields(values)
	if n.Type == "xhttp-cdn" {
		g.print("在 CDN 侧配置域名的回源端口，并开启 gRPC / HTTP/2 回源。")
	}
	links, err := xray.Links(tag, "")
	if err != nil {
		g.print("未能确定公网地址，分享链接暂不可用，请用 Xray 菜单 13 设置公网地址")
		return
	}
	if n.Type == "xhttp-tls" && len(links) > 0 {
		domain := firstValue(n.Domain, values["N_DOMAIN"])
		if alternates, err := xray.Links(tag, domain); err == nil && len(alternates) == 1 {
			if alternates[0] == links[0] {
				alternates, _ = xray.Links(tag, netdl.PublicHost(ctx))
			}
			if len(alternates) == 1 && alternates[0] != links[0] {
				links = append(links, alternates[0])
			}
		}
	}
	encoder := ""
	for i, link := range links {
		label := "分享链接:"
		if i > 0 {
			label = "备用链接（另一地址，SNI 仍为域名）:"
		}
		g.print(label)
		fmt.Fprintln(x.out, link)
		if i > 0 {
			continue
		}
		if len(link) > 1200 {
			g.print("分享链接较长，已跳过二维码展示，请直接复制上方文本链接导入")
			continue
		}
		if encoder == "" {
			encoder = g.qrEncoder(ctx)
		}
		g.printQR(ctx, encoder, "扫码导入 Xray 节点", link, "-m", "1")
	}
}
