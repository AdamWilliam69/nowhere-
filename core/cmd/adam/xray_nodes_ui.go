package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/xray"
)

func (x xrayCLI) nodeType(kind string) string {
	switch kind {
	case "vision":
		return "VLESS + REALITY + Vision"
	case "xhttp-reality":
		return "VLESS + XHTTP + REALITY"
	case "xhttp-cdn":
		return "VLESS + XHTTP " + x.loc.T("（CDN）")
	case "xhttp-tls":
		return "VLESS + XHTTP + TLS " + x.loc.T("（直连域名证书）")
	case "venc":
		return "VLESS Encryption + XHTTP"
	case "ss2022":
		return "Shadowsocks 2022"
	}
	return kind
}

func (x xrayCLI) listNodes(ctx context.Context, nodes []xray.NodeInfo) {
	g := guide{x.out, x.ui, x.loc}
	g.heading("Xray 节点列表")
	if len(nodes) == 0 {
		g.print("（还没有节点，用「2) 添加节点」创建）")
	}
	for i, node := range nodes {
		tcp, _ := ports.Listening(ctx, "", node.Port, "tcp")
		udp := true
		if node.Type == "ss2022" {
			udp, _ = ports.Listening(ctx, "", node.Port, "udp")
		}
		state := "未监听"
		if tcp && udp {
			state = "监听中"
		}
		fmt.Fprintf(x.out, "  %d) %s    %s    %s %d    %s\n", i+1, node.Tag, x.nodeType(node.Type),
			x.loc.T("端口"), node.Port, x.loc.T(state))
	}
}

func (x xrayCLI) showNodeLinks(ctx context.Context) error {
	nodes, err := xray.Nodes()
	if err != nil {
		return err
	}
	g := guide{x.out, x.ui, x.loc}
	g.heading("Xray 节点配置与分享链接")
	if len(nodes) == 0 {
		g.print("（还没有节点）")
		return nil
	}
	for _, node := range nodes {
		x.printNode(ctx, node.Tag, xray.NodeOptions{Type: node.Type, Port: node.Port})
		fmt.Fprintln(x.out)
	}
	g.print("说明：", "· REALITY 节点：较新的 Xray 服务端（社区反馈自 v26.9.8 起）要求客户端握手带 X25519MLKEM768，",
		"旧客户端会表现为超时 / reality verification failed；请使用新版 Xray 内核客户端，mihomo 内核需较新版本",
		"并重新导入本链接（链接已带 support-x25519mlkem768=true，不认识该参数的客户端会忽略它）",
		"· CDN 节点：连不通时把客户端的 XHTTP mode 从 auto 改成 packet-up 再试",
		"· VLESS Encryption 的 encryption= 参数很长，属正常现象；客户端内核需支持该特性")
	return nil
}

func (x xrayCLI) nodeFields(values map[string]string) {
	if sni := values["N_SNI"]; sni != "" {
		fmt.Fprintln(x.out, x.loc.T("伪装站点:"), sni, "uTLS(fp):", firstValue(values["N_FP"], "chrome"),
			x.loc.T("公钥")+"(pbk):", values["N_PBK"])
		fmt.Fprintln(x.out, "shortIds:", firstValue(values["N_SIDS"], values["N_SID"]), "  spiderX:", values["N_SPX"])
		if pq := values["N_PQV"]; len(pq) > 32 {
			fmt.Fprintf(x.out, "ML-DSA-65(pqv): %s...%s (%dB)\n", pq[:12], pq[len(pq)-8:], len(pq))
		} else if pq != "" {
			fmt.Fprintln(x.out, "ML-DSA-65(pqv):", pq)
		}
	} else if fp := values["N_FP"]; fp != "" {
		fmt.Fprintln(x.out, "uTLS(fp):", fp)
	}
	if path := values["N_PATH"]; path != "" {
		enabled := values["N_ENC"] != "" && values["N_ENC"] != "none"
		fmt.Fprintln(x.out, x.loc.T("XHTTP 路径:"), path, "  xPaddingBytes:", values["N_XPAD"],
			"  VLESS Encryption:", x.loc.T(map[bool]string{true: "已启用", false: "未启用"}[enabled]))
	}
	switch values["N_TYPE"] {
	case "xhttp-cdn":
		fmt.Fprintln(x.out, x.loc.T("CDN 域名:"), values["N_DOMAIN"], "("+values["N_CPORT"]+")", x.loc.T("回源:"), firstValue(map[string]string{"plain": x.loc.T("明文 HTTP"), "tls": "TLS"}[values["N_ORIGIN"]], values["N_ORIGIN"]))
	case "xhttp-tls":
		fmt.Fprint(x.out, x.loc.T("域名:"), " ", values["N_DOMAIN"])
		path := filepath.Join("/etc/adam-xray/certs", values["N_TAG"], "fullchain.pem")
		if days, err := cert.ExpiryDays(path, time.Now()); err == nil {
			fmt.Fprintln(x.out, " ", x.loc.T("证书剩余约"), days, x.loc.T("天"))
		} else {
			fmt.Fprintln(x.out)
		}
	case "ss2022":
		fmt.Fprintln(x.out, x.loc.T("加密:"), values["N_METHOD"], x.loc.T("密码:"), values["N_PASS"])
	}
}

func (x xrayCLI) changePublicHost(ctx context.Context) error {
	g := guide{x.out, x.ui, x.loc}
	values, err := xray.Settings()
	if err != nil {
		return err
	}
	current := firstValue(values["XRAY_PUBLIC_HOST"], g.loc.T("未设置"))
	host, err := g.line(g.loc.T("分享链接用的公网地址（当前") + " " + current + g.loc.T("）:"))
	if err != nil {
		return err
	}
	host = strings.ToLower(host)
	if !config.IsSafeHost(host) {
		g.print("未修改（为空或格式不合法）")
		return nil
	}
	ok, err := g.confirmPublicHost(ctx, host)
	if err != nil {
		return err
	}
	if !ok {
		g.print("未修改")
		return nil
	}
	if err := xray.SetHost(ctx, host); err != nil {
		return err
	}
	g.print("已更新")
	return nil
}

func (g guide) confirmPublicHost(ctx context.Context, host string) (bool, error) {
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		if netdl.IsPublicIP(ip) {
			return true, nil
		}
		fmt.Fprintln(g.out, g.loc.T("该地址不是公网 IP（内网/保留地址），客户端连不上："), host)
		return g.confirm("仍要使用这个地址？", false)
	}
	check, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	resolved, _ := net.DefaultResolver.LookupNetIP(check, "ip", host)
	if len(resolved) == 0 {
		fmt.Fprintln(g.out, g.loc.T("该域名解析不到任何 IP，请检查域名/DNS："), host)
		return g.confirm("仍要使用这个地址？", false)
	}
	public := netdl.PublicIPs(check)
	if len(public) == 0 || slices.ContainsFunc(resolved, func(ip netip.Addr) bool {
		return slices.Contains(public, ip.Unmap())
	}) {
		return true, nil
	}
	fmt.Fprintln(g.out, g.loc.T("该域名解析到的 IP 与本机公网 IP 不一致（可能是 CDN/多线，也可能是填错）："),
		formatIPList(resolved), g.loc.T("本机公网 IP："), formatIPList(public))
	return g.confirm("仍要使用这个地址？", false)
}

func (x xrayCLI) editNodeWizard(ctx context.Context, tag string) error {
	if !x.ui.IsTerminal() || x.opts.NonInteractive {
		return fmt.Errorf("supply the required Xray arguments for non-interactive use")
	}
	g := guide{x.out, x.ui, x.loc}
	values, err := xray.NodeSettings(tag)
	if err != nil {
		return fmt.Errorf("%s %s: %w", x.loc.T("找不到节点"), tag, err)
	}
	kind := values["N_TYPE"]
	g.heading(x.loc.T("热更新 / 编辑 Xray 节点") + " [" + tag + "]")
	fmt.Fprintln(x.out, x.loc.T("类型:"), x.nodeType(kind), x.loc.T("端口:"), values["N_PORT"])
	x.nodeFields(values)
	selection, err := g.choose("请选择修改项", "0",
		choice{"sni", "更换 REALITY 伪装站点 (SNI)"}, choice{"short", "一键轮换 REALITY shortIds + spiderX"},
		choice{"fp", "更换客户端 uTLS 指纹 (fp)"}, choice{"port", "修改监听端口"},
		choice{"xhttp", "一键轮换 XHTTP 路径 + xPaddingBytes"}, choice{"pq", "生成 / 轮换 REALITY ML-DSA-65 后量子签名"},
		choice{"0", "取消"})
	if err != nil {
		return err
	}
	var edit xray.NodeEdit
	reality := kind == "vision" || kind == "xhttp-reality"
	switch selection {
	case "0":
		g.print("已取消")
		return nil
	case "sni":
		if !reality {
			return fmt.Errorf("%s", x.loc.T("仅 REALITY 节点支持更换 SNI"))
		}
		edit.SNI, err = x.realitySNI(ctx)
	case "short":
		if !reality {
			return fmt.Errorf("%s", x.loc.T("仅 REALITY 节点支持轮换 shortIds"))
		}
		edit.RotateShortIDs = true
	case "fp":
		if kind == "ss2022" || kind == "venc" {
			return fmt.Errorf("%s", x.loc.T("该节点类型不使用 uTLS 指纹"))
		}
		edit.Fingerprint, err = g.choose("更换客户端 uTLS 指纹 (fp)", firstValue(values["N_FP"], "chrome"),
			choice{"chrome", "chrome"}, choice{"firefox", "firefox"}, choice{"safari", "safari"},
			choice{"edge", "edge"}, choice{"ios", "ios"}, choice{"randomized", "randomized"})
		if err == nil && reality {
			edit.Fingerprint, err = g.reviewRealityFingerprint(edit.Fingerprint)
		}
	case "port":
		var port string
		port, err = g.port("本机监听端口（1–65535）", values["N_PORT"])
		edit.Port, _ = strconv.Atoi(port)
	case "xhttp":
		if kind != "venc" && !strings.HasPrefix(kind, "xhttp-") {
			return fmt.Errorf("%s", x.loc.T("仅 XHTTP 节点支持轮换路径与填充"))
		}
		edit.RotateXHTTP = true
	case "pq":
		if !reality {
			return fmt.Errorf("%s", x.loc.T("仅 REALITY 节点支持 ML-DSA-65 后量子签名"))
		}
		edit.RotatePQ = true
	}
	if err != nil {
		return err
	}
	if err := xray.EditNode(ctx, x.control, tag, edit); err != nil {
		return g.serviceFailure(err, x.control, "adam-xray", "Xray 节点变更失败")
	}
	g.print("节点已热更新，请重新导入下方最新分享链接：")
	x.printNode(ctx, tag, xray.NodeOptions{Type: kind, Domain: values["N_DOMAIN"]})
	return nil
}
