package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/nowhere"
	"github.com/siyep/nowhere-/core/internal/nowhere/acme"
	"github.com/siyep/nowhere-/core/internal/nowhere/portal"
)

var errWizardCanceled = errors.New("installation canceled")

type portalWizard struct {
	guide
	ctx context.Context
	v   map[string]string
	dns *acme.DNSOptions
	err error
}

func (w *portalWizard) field(key, label, fallback string, valid func(string) bool, invalid string) {
	if w.err == nil {
		w.v[key], w.err = w.guide.field(label, firstValue(w.v[key], fallback), valid, invalid)
	}
}

func (w *portalWizard) choose(key, label, fallback string, choices ...choice) {
	if w.err == nil {
		w.v[key], w.err = w.guide.choose(label, firstValue(w.v[key], fallback), choices...)
	}
}

func (w *portalWizard) confirm(label string, fallback bool) bool {
	if w.err != nil {
		return false
	}
	var accepted bool
	accepted, w.err = w.guide.confirm(label, fallback)
	return accepted
}

func (w *portalWizard) secret(key, label string, valid func(string) bool, invalid string) {
	for w.err == nil {
		var answer string
		answer, w.err = w.ui.Secret(w.loc.T(label) + " ")
		if w.err != nil || answer == "" && (w.v[key] != "" || valid("")) {
			return
		}
		if valid(answer) {
			w.v[key] = answer
			return
		}
		w.print(invalid)
	}
}

func firstValue(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

var certificateChoices = []choice{
	{"letsencrypt-http", "Let's Encrypt HTTP-01 — 需要开放 80 端口（自动续期）"},
	{"letsencrypt-dns", "Let's Encrypt DNS-01 通用 — 支持多种 DNS 服务商（自动续期）"},
	{"cloudflare-dns", "Cloudflare DNS-01 — 需要 Cloudflare API 凭证（自动续期，推荐）"},
	{"manual", "使用已有的证书和私钥文件"},
}

func (w *portalWizard) certificate() {
	w.heading("第 1 步：选择证书获取方式")
	choices := append([]choice{{"self-signed", "自签证书 tls=1  - 无需域名，快速测试（Vector/Egress 必须用 pin= 锁定指纹，指纹随重启变化）"}}, certificateChoices...)
	if w.v["TLS_MODE_VALUE"] == "1" {
		w.v["CERT_METHOD_VALUE"] = "self-signed"
	}
	w.choose("CERT_METHOD_VALUE", "TLS 证书方式：", "cloudflare-dns", choices...)
	method := w.v["CERT_METHOD_VALUE"]
	if method == "self-signed" {
		w.v["TLS_MODE_VALUE"] = "1"
		w.print("提醒（v3 官方说明）：Vector/Egress 默认校验系统 CA + 主机名，自签证书必须改用 pin= 指纹锁定",
			"自签证书仅建议测试用，生产环境请用真实域名 + CA 签发证书（选 2/3/4）")
	} else {
		w.v["TLS_MODE_VALUE"] = "2"
	}
	w.heading("第 2 步：基础网络信息")
	if method == "self-signed" {
		w.print("自签模式无需域名，将自动探测公网 IP 作为客户端连接地址")
		host := w.v["PUBLIC_HOST_VALUE"]
		if host == "" && w.err == nil {
			host = netdl.PublicHost(w.ctx)
		}
		w.field("PUBLIC_HOST_VALUE", "公网 IP/域名（用于 Anywhere/Vector/Egress 连接）", host, config.IsSafeHost, "地址格式不合法，请输入有效的域名或 IP")
		w.v["DOMAIN_VALUE"] = w.v["PUBLIC_HOST_VALUE"]
	} else {
		w.field("DOMAIN_VALUE", "请输入域名（如 nhk.example.com）", "", func(s string) bool {
			return config.IsValidDomain(strings.ToLower(s))
		}, "域名格式不正确")
		w.v["PUBLIC_HOST_VALUE"] = w.v["DOMAIN_VALUE"]
		if method == "manual" {
			w.field("CRT_VALUE", "证书文件路径（fullchain.pem）", "", nonempty, "请输入证书文件路径")
			w.field("KEY_PEM_VALUE", "私钥文件路径（privkey.pem）", "", nonempty, "请输入私钥文件路径")
		} else {
			w.field("CERT_EMAIL_VALUE", "请输入邮箱（用于证书申请/找回）", "", config.IsValidEmail, "邮箱格式不正确")
			w.v["CRT_VALUE"], w.v["KEY_PEM_VALUE"] = "", ""
		}
	}
	if method == "letsencrypt-dns" {
		w.choose("DNS_API_VALUE", "DNS 服务商：", "dns_cf",
			choice{"dns_cf", "Cloudflare"}, choice{"dns_dp", "DNSPod"}, choice{"dns_ali", "阿里云"},
			choice{"custom", "其他 DNS 服务商（输入 acme.sh 插件名，凭证通过环境变量提供）"})
		if w.v["DNS_API_VALUE"] == "custom" {
			w.v["DNS_API_VALUE"] = ""
			w.field("DNS_API_VALUE", "acme.sh DNS plugin", "", nonempty, "请输入 DNS 插件名")
		}
	}
	if w.err == nil {
		*w.dns = acme.DNSOptions{Plugin: w.v["DNS_API_VALUE"]}
		w.err = promptDNS(w.guide, method, w.dns)
	}
}

func (w *portalWizard) listeners() {
	w.heading("第 3 步：监听参数")
	w.choose("PORT_MODE_VALUE", "端口模式（v3 端点路径语法）：", "same",
		choice{"same", "TLS 与 QUIC 共用同一端口，如 *:443（推荐）"},
		choice{"split", "TLS 与 QUIC 分开端口，如 */tcp:2000/udp:2001"})
	if w.v["PORT_MODE_VALUE"] == "split" {
		w.v["NET_VALUE"] = "mix"
		w.field("TCP_PORT_VALUE", "TLS/TCP 端口", "2000", validPort, "端口不合法（1-65535）")
		w.field("UDP_PORT_VALUE", "QUIC/UDP 端口", "2001", func(s string) bool {
			port, err := strconv.ParseUint(s, 10, 16)
			tcp, _ := strconv.ParseUint(w.v["TCP_PORT_VALUE"], 10, 16)
			return err == nil && port > 0 && port != tcp
		}, "分端口模式下请输入 1–65535 内且不同于 TCP 的 UDP 端口")
		w.v["PORT_VALUE"] = w.v["TCP_PORT_VALUE"]
	} else {
		w.field("PORT_VALUE", "监听端口", "443", validPort, "端口不合法（1-65535）")
		w.choose("NET_VALUE", "传输模式（决定端点路径，TCP 与 UDP 都能承载 TCP/UDP 业务流）：", "mix",
			choice{"mix", "mix - TLS/TCP + QUIC/UDP 双栈（HOST:PORT，推荐）"},
			choice{"tcp", "tcp - 仅 TLS/TCP（HOST/tcp:PORT）"},
			choice{"udp", "udp - 仅 QUIC/UDP（HOST/udp:PORT）"})
	}
	if w.confirm("是否限制监听地址族？（默认不限；IPv6 未真正开通的 VPS 可选仅 IPv4）", w.v["TCP_FAMILY_VALUE"]+w.v["UDP_FAMILY_VALUE"] != "") {
		for _, item := range []struct{ transport, key, label string }{
			{"tcp", "TCP_FAMILY_VALUE", "TCP 地址族（4=仅 IPv4 / 6=仅 IPv6 / auto=不限）"},
			{"udp", "UDP_FAMILY_VALUE", "UDP 地址族（4=仅 IPv4 / 6=仅 IPv6 / auto=不限）"},
		} {
			if w.v["NET_VALUE"] != "mix" && w.v["NET_VALUE"] != item.transport {
				continue
			}
			w.field(item.key, item.label, "auto", func(s string) bool { return s == "4" || s == "6" || s == "auto" }, "无效选择")
			if w.v[item.key] == "auto" {
				w.v[item.key] = ""
			}
		}
	} else {
		w.v["TCP_FAMILY_VALUE"], w.v["UDP_FAMILY_VALUE"] = "", ""
	}
	w.field("LISTEN_HOST_VALUE", "监听地址（*=通配，全监听；也可填具体 IP）", "*", func(s string) bool {
		ip, err := netip.ParseAddr(strings.Trim(s, "[]"))
		return s == "*" || err == nil && ip.Zone() == ""
	}, "地址格式不合法，请输入有效的 IP")
}

const preludeInfo = "Morph Prelude 策略（只在发起端 Vector / Egress 生效，写入启动命令。Portal 接收三种策略，两端可分别设置，此值不写入分享链接）："
const timeoutInfo = "握手超时（NOW_HANDSHAKE_TIMEOUT；auto 按 Shared Key 派生 3s–30s。也可填 10s / 500ms / 1m / 1h）"
const egressTLSCarrier = "tcp / TLS - UDP 受限时可用。每条 Flow 独占一条 TLS 连接，出口机维护预建连接池（需要 ≥ v3.3.0）"

var preludeChoices = []choice{
	{"fade", "fade - ASCII → 低 7 位 → 全 8 位渐变（默认，推荐）"},
	{"full8", "full8 - 全程全 8 位随机"},
	{"low7", "low7 - 全程低 7 位随机"},
}

func (w *portalWizard) security() {
	w.heading("第 4 步：协议与安全参数")
	w.secret("SHARED_KEY_VALUE", "共享密钥 Shared Key（输入不回显，回车自动生成或保留 32 位十六进制密钥）:",
		func(s string) bool { return s == "" || config.IsValidKey(s) },
		"该密钥不符合 v3 规范：必须是恰好 32 位小写十六进制字符（0-9a-f）。旧版任意字符串或 Base64 密钥会被拒绝。")
	if w.v["SHARED_KEY_VALUE"] == "" && w.err == nil {
		w.v["SHARED_KEY_VALUE"] = portal.Key()
	}
	w.print("Morph 流量乱形（v3 默认开启，只改变流量形态。两端必须一致，无协商或回退，也不增加加密）：")
	if w.confirm("是否开启 Morph？", w.v["MORPH_VALUE"] != "0") {
		w.v["MORPH_VALUE"] = "1"
		w.morph()
		w.choose("MORPH_TCP_PRELUDE_VALUE", preludeInfo, "fade", preludeChoices...)
		w.v["MORPH_UDP_PRELUDE_VALUE"] = w.v["MORPH_TCP_PRELUDE_VALUE"]
	} else {
		w.v["MORPH_VALUE"] = "0"
	}
	w.field("HANDSHAKE_TIMEOUT_VALUE", timeoutInfo, "auto", portal.ValidTimeout, "格式不合法（须为 auto 或正数加单位，如 10s）")
}

func (w *portalWizard) morph() {
	w.choose("MORPH_GRADE_VALUE", "Morph 档位 grade=（两端必须一致，无协商或回退）：", "full",
		choice{"full", "full - 全量乱形（默认，兼容 v3.3.0 / v3.4.0）"},
		choice{"core", "core - Core Morph 核心乱形（降低高负载开销，两端均须 ≥ v3.5.0）"})
	w.choose("MORPH_CIPHER_VALUE", "Morph 掩码算法 cipher=（两端必须一致，无协商或回退）：", "chacha",
		choice{"chacha", "chacha - ChaCha20-IETF（默认，兼容 v3.3.0 及以上）"},
		choice{"aes", "aes - AES-128-CTR（支持 AES-NI / ARMv8 硬件加速，两端均须 ≥ v3.4.0）"})
}

func (w *portalWizard) outbound() {
	w.choose("OUT_TYPE_VALUE", "Portal 出口 out=（Portal 固定出口，运行期间不可变）：", "direct",
		choice{"direct", "direct - Portal 直接访问目标（默认）"},
		choice{"socks", "SOCKS5 上游 - 经一层 SOCKS5 代理出站（链式代理）"},
		choice{"egress", "egress - 目标解析/拨号在主动回连的远程出口机上，出口机无需开放入站端口，可接多台"})
	switch w.v["OUT_TYPE_VALUE"] {
	case "socks":
		w.outboundSOCKS()
	case "egress":
		w.print("out=egress 时 Portal 不能再设置 dial/dial4/dial6（与官方约束一致），目标源地址请在 Egress 端配置")
	}
	if w.v["OUT_TYPE_VALUE"] != "egress" {
		w.dial("", "出站源 IP dial（auto 由系统选址；指定 IP 会限定地址族，绑定失败不回退）")
	}
	w.rates()
}

func (w *portalWizard) outboundSOCKS() {
	for w.err == nil {
		var answer string
		answer, w.err = w.ui.Secret(w.loc.T("SOCKS5 地址，格式 user:pass@host:port（输入不回显）:") + " ")
		if w.err != nil {
			return
		}
		if answer == "" && validSOCKS(w.v["SOCKS_VALUE"]) {
			return
		}
		if validSOCKS(answer) {
			w.v["SOCKS_VALUE"] = answer
			return
		}
		w.v["SOCKS_VALUE"] = "none"
		if answer == "" {
			break
		}
		w.print("SOCKS5 格式不合法，已重置为 none 并改回 direct")
		if !w.confirm("是否重新输入 SOCKS5 地址？", true) {
			break
		}
	}
	w.v["OUT_TYPE_VALUE"] = "direct"
}

func (w *portalWizard) dial(prefix, label string) {
	if w.confirm("是否改用 dial4/dial6 分别绑定 IPv4/IPv6 源地址？", w.v[prefix+"DIAL_MODE_VALUE"] == "dual") {
		w.v[prefix+"DIAL_MODE_VALUE"] = "dual"
		w.field(prefix+"DIAL4_VALUE", "dial4（IPv4 源地址）", "auto", validDial(4), "请输入 auto 或有效的 IPv4 地址")
		w.field(prefix+"DIAL6_VALUE", "dial6（IPv6 源地址）", "auto", validDial(6), "请输入 auto 或有效的 IPv6 地址")
	} else {
		w.v[prefix+"DIAL_MODE_VALUE"] = "single"
		w.field(prefix+"DIAL_VALUE", label, "auto", validDial(0), "请输入 auto 或有效的 IP 地址")
	}
}

func (w *portalWizard) rates() {
	valid := func(value string) bool {
		_, err := strconv.ParseUint(value, 10, 31)
		return err == nil
	}
	w.print("限速设置（Portal/Vector/Egress 通用语义，0=不限速）：")
	w.field("RATE_VALUE", "上行限速 Mbps，Vector → 目标（0=不限速）", "0", valid, "请输入 0 到 2147483647 的整数")
	w.field("ETAR_VALUE", "下行限速 Mbps，目标 → Vector（0=不限速）", "0", valid, "请输入 0 到 2147483647 的整数")
}

func (w *portalWizard) clients() {
	w.print("本地 Vector 客户端连接信息（可选，在电脑/路由器上跑本地 SOCKS5 入口用 in=）：")
	if w.confirm("是否生成 Vector 连接信息？", w.v["GENERATE_VECTOR_VALUE"] != "0") {
		w.v["GENERATE_VECTOR_VALUE"] = "1"
		w.carrier("VECTOR", "Vector 载体（二选一，v3 一条连接只用一种载体）", "tcp")
		w.v["VECTOR_SOCKS_VALUE"] = firstValue(w.v["VECTOR_SOCKS_VALUE"], "127.0.0.1:1080")
		w.secret("VECTOR_SOCKS_VALUE", "本地 SOCKS5 监听 in=（回车默认 127.0.0.1:1080，可带 user:pass@，输入不回显）:", validSOCKS, "SOCKS5 格式不合法")
	} else {
		w.v["GENERATE_VECTOR_VALUE"] = "0"
	}
	w.v["GENERATE_EGRESS_VALUE"] = firstValue(w.v["GENERATE_EGRESS_VALUE"], "1")
	if w.v["OUT_TYPE_VALUE"] == "egress" {
		w.print("远程 Egress 出口机连接信息（在出口机上运行 egress:// 主动回连本 Portal）：")
		if w.confirm("是否生成 Egress 连接信息？", w.v["GENERATE_EGRESS_VALUE"] != "0") {
			w.v["GENERATE_EGRESS_VALUE"] = "1"
			w.carrier("EGRESS", "Egress 回连载体（一个连接串选一种，多台出口机可混用）", "udp")
			w.dial("EGRESS_", "Egress 端出站源 IP dial（绑定出口机到目标的连接源地址）")
			return
		}
	}
	w.v["GENERATE_EGRESS_VALUE"] = "0"
}

func (w *portalWizard) carrier(prefix, label, fallback string) {
	key := prefix + "_CARRIER_VALUE"
	if mode := w.v["NET_VALUE"]; mode == "tcp" || mode == "udp" {
		w.v[key] = mode
		fmt.Fprintf(w.out, w.loc.T("Portal 仅开启 %s，已自动选用该载体")+"\n", mode)
		return
	}
	if prefix == "VECTOR" {
		w.choose(key, label, fallback, choice{"tcp", "TCP / TLS"}, choice{"udp", "UDP / QUIC"})
		return
	}
	w.choose(key, label, fallback, choice{"udp", "udp / QUIC - 一条连接承载多条 Flow（推荐）"},
		choice{"tcp", egressTLSCarrier})
}

func nonempty(s string) bool { return s != "" }

func validSOCKS(s string) bool {
	_, err := portal.EncodeSocks(s)
	return s != "" && err == nil
}

func validDial(family int) func(string) bool {
	return func(s string) bool {
		if s == "auto" {
			return true
		}
		ip, err := netip.ParseAddr(s)
		return err == nil && ip.Zone() == "" && !ip.Is4In6() &&
			(family == 0 || family == 4 && ip.Is4() || family == 6 && ip.Is6())
	}
}

func (w *portalWizard) summary() {
	w.heading("配置确认：")
	v := w.v
	preview := maps.Clone(v)
	preview["CRT_RUNTIME_VALUE"], preview["KEY_PEM_RUNTIME_VALUE"] = "/etc/nowhere/certs/active/fullchain.pem", "/etc/nowhere/certs/active/privkey.pem"
	_, listeners, _ := portal.BuildURL(preview)
	var endpoints []string
	for _, listener := range listeners {
		endpoints = append(endpoints, fmt.Sprintf("%s%s:%d", listener.Protocol, v[strings.ToUpper(listener.Protocol)+"_FAMILY_VALUE"], listener.Port))
	}
	for _, row := range []struct{ label, value string }{
		{"域名/公网地址", v["PUBLIC_HOST_VALUE"]}, {"ACME 邮箱", v["CERT_EMAIL_VALUE"]},
		{"证书方式", v["CERT_METHOD_VALUE"]}, {"端口模式", v["PORT_MODE_VALUE"]},
		{"传输模式", v["NET_VALUE"]}, {"Portal 端点", v["LISTEN_HOST_VALUE"] + "/" + strings.Join(endpoints, "/")},
		{"共享密钥", "********************************"}, {"Morph 乱形", "morph=" + v["MORPH_VALUE"]},
		{"Morph 档位/算法", v["MORPH_GRADE_VALUE"] + " / " + v["MORPH_CIPHER_VALUE"]},
		{"Prelude 策略", v["MORPH_TCP_PRELUDE_VALUE"] + " / " + v["MORPH_UDP_PRELUDE_VALUE"]},
		{"握手超时", v["HANDSHAKE_TIMEOUT_VALUE"]}, {"Portal 出口", v["OUT_TYPE_VALUE"]},
		{"出站源 IP", dialSummary(v, "")}, {"上/下行限速", v["RATE_VALUE"] + " / " + v["ETAR_VALUE"] + " Mbps"},
		{"Vector 客户端", clientSummary(v, "VECTOR")}, {"Egress 出口机", clientSummary(v, "EGRESS")},
	} {
		if row.value != "" {
			fmt.Fprintf(w.out, "  %s : %s\n", w.loc.T(row.label), row.value)
		}
	}
}

func dialSummary(values map[string]string, prefix string) string {
	if values[prefix+"DIAL_MODE_VALUE"] == "dual" {
		return "dial4=" + values[prefix+"DIAL4_VALUE"] + " dial6=" + values[prefix+"DIAL6_VALUE"]
	}
	if value := values[prefix+"DIAL_VALUE"]; value != "" {
		return "dial=" + value
	}
	return ""
}

func clientSummary(values map[string]string, client string) string {
	if values["GENERATE_"+client+"_VALUE"] != "1" {
		return ""
	}
	return strings.TrimSpace(values[client+"_CARRIER_VALUE"] + " " + dialSummary(values, client+"_"))
}

func (n nowhereCLI) guidedPortal(ctx context.Context, action string, values map[string]string, dns *acme.DNSOptions, resumed bool) error {
	old, _ := nowhere.Settings("portal")
	for key, value := range old {
		if _, exists := values[key]; !exists {
			values[key] = value
		}
	}
	w := portalWizard{guide: guide{n.out, n.ui, n.loc}, ctx: ctx, v: values, dns: dns}
	if err := w.preflight("Nowhere Portal", "/usr/local/bin/nowhere", "/etc/nowhere", n.opts.AssumeYes); err != nil {
		return err
	}
	if !resumed || action != "install" {
		w.certificate()
		if w.err == nil {
			w.listeners()
			w.security()
			w.outbound()
			w.clients()
		}
	} else {
		w.print("已载入上次安装草稿（可直接确认或局部修改）")
		dns.Plugin = values["DNS_API_VALUE"]
		if method := values["CERT_METHOD_VALUE"]; method == "cloudflare-dns" || method == "letsencrypt-dns" {
			w.print("草稿续装需要重新输入 DNS-01 API 凭证（草稿不保存明文密钥）：")
		}
		w.err = promptDNS(w.guide, values["CERT_METHOD_VALUE"], dns)
	}
	if err := w.checkpoint(action); err != nil {
		return err
	}
	for {
		w.summary()
		if n.opts.AssumeYes {
			return nil
		}
		w.print("操作选项：",
			"  y) 确认并开始安装",
			"  1) 修改 证书方式 / 域名 / 邮箱 / DNS 凭证",
			"  2) 修改 端口模式 / 监听端口 / 传输模式 / 监听地址",
			"  3) 修改 共享密钥 / Morph / Prelude / 握手超时",
			"  4) 修改 Portal 出口 / 出站源 IP / 限速",
			"  5) 修改 Vector / Egress 客户端连接信息选项",
			"  n) 取消退出（可选择保留草稿以便下次继续）")
		answer, err := w.line("请选择 [y/1-5/n]:")
		if err != nil {
			return err
		}
		if yes(answer) {
			return nil
		}
		switch strings.ToLower(answer) {
		case "n", "no", "0", "q":
			if action == "install" {
				keep, err := w.guide.confirm("是否保留已填写的配置草稿以便下次直接继续？", true)
				if err != nil {
					return err
				}
				if keep {
					fmt.Fprintln(w.out, w.loc.T("草稿已保留："), portal.DraftPath)
					return errWizardCanceled
				}
				if err := portal.ClearDraft(); err != nil {
					return err
				}
				w.print("草稿已清除")
			}
			return errWizardCanceled
		}
		index, err := strconv.Atoi(answer)
		steps := []func(){w.certificate, w.listeners, w.security, w.outbound, w.clients}
		if err != nil || index < 1 || index > len(steps) {
			w.print("无效选择")
			continue
		}
		steps[index-1]()
		if err := w.checkpoint(action); err != nil {
			return err
		}
		w.print("已更新安装配置，请再次核对")
	}
}

func (w *portalWizard) checkpoint(action string) error {
	if w.err != nil || action != "install" {
		return w.err
	}
	return portal.SaveDraft(w.v)
}

func (n nowhereCLI) guidedTLSMigration(options *nowhere.InstallOptions) error {
	g := guide{n.out, n.ui, n.loc}
	g.print("迁移后 Portal 改用域名 + CA 证书（tls=2），Vector/Egress 不再需要 pin=；",
		"旧的 pin= 连接串随即失效，需用新生成的连接串同步所有对端。",
		"（通用 DNS-01 / acme.sh 请用 Nowhere 菜单 3 重新配置）")
	method, err := g.choose("TLS 证书方式：", "0", certificateChoices[0], certificateChoices[2], choice{"0", "取消"})
	if err != nil {
		return err
	}
	if method == "0" {
		return errWizardCanceled
	}
	domain, err := g.field("域名（须已解析到本机）", "", config.IsValidDomain, "域名格式不正确")
	if err != nil {
		return err
	}
	email, err := g.field("ACME 邮箱（证书账户用）", "", config.IsValidEmail, "邮箱格式不正确")
	if err != nil {
		return err
	}
	v := options.Values
	v["DOMAIN_VALUE"], v["PUBLIC_HOST_VALUE"], v["CERT_EMAIL_VALUE"] = strings.ToLower(domain), strings.ToLower(domain), email
	v["CERT_METHOD_VALUE"] = method
	v["CRT_VALUE"], v["KEY_PEM_VALUE"] = "", ""
	if err := promptDNS(g, method, &options.DNS); err != nil {
		return err
	}
	if !n.opts.AssumeYes {
		label := n.loc.T("确认把") + " " + domain + " " + n.loc.T("的证书装到本 Portal 并重启服务？")
		ok, err := g.confirm(label, false)
		if err != nil {
			return err
		}
		if !ok {
			return errWizardCanceled
		}
	}
	return nil
}

func (n nowhereCLI) installGuidedPortal(ctx context.Context, action string, options *nowhere.InstallOptions, install func() (string, error)) (string, error) {
	g := guide{n.out, n.ui, n.loc}
	for {
		version, err := g.retryDownloads(ctx, install)
		var field *nowhere.InstallFieldError
		if ctx.Err() != nil || !errors.As(err, &field) || (field.Step != "listeners" && field.Step != "certificate") {
			return version, err
		}
		fmt.Fprintln(n.control.Runner.Err, err)
		if field.Step == "certificate" {
			switch options.Values["CERT_METHOD_VALUE"] {
			case "cloudflare-dns":
				g.print("签发失败，请检查 Cloudflare 凭证、域名归属和 Token 的 Zone:DNS:Edit 权限")
			case "letsencrypt-dns":
				g.print("证书签发失败：请检查 DNS API 凭证是否正确、域名 DNS 是否由所选服务商托管")
			}
		}
		w := portalWizard{guide: g, ctx: ctx, v: options.Values, dns: &options.DNS}
		var next string
		var promptErr error
		stop := choice{"0", "取消"}
		stopWithDraft := stop
		if action == "install" {
			stop = choice{"0", "暂停并保留安装草稿"}
			stopWithDraft = choice{"0", "暂停并保留安装草稿（修好 DNS/80端口 后重新运行安装即可继续）"}
		}
		if action == "migrate-tls2" {
			if field.Step != "certificate" {
				return version, err
			}
			retry, promptErr := g.confirm("证书获取失败，是否重试或更换证书方式？", true)
			if promptErr != nil {
				return "", promptErr
			}
			if !retry {
				return "", errWizardCanceled
			}
			current := w.v["CERT_METHOD_VALUE"]
			method, promptErr := g.choose("TLS 证书方式：", "retry",
				choice{"retry", g.loc.T("重试当前方式") + " (" + current + ")"},
				choice{"cloudflare-dns", "切换为 Cloudflare DNS-01"}, choice{"letsencrypt-http", "切换为 HTTP-01"})
			if promptErr != nil {
				return "", promptErr
			}
			w.v["CERT_METHOD_VALUE"] = firstValue(map[string]string{"retry": current}[method], method)
			options.DNS = acme.DNSOptions{}
			if err := promptDNS(g, w.v["CERT_METHOD_VALUE"], &options.DNS); err != nil {
				return "", err
			}
			continue
		}
		if field.Step == "listeners" {
			next, promptErr = g.choose("目标端口被占用，请选择处理方式（无需从头填写）：", "edit",
				choice{"edit", "立即更换监听端口并重新检测（推荐）"},
				choice{"retry", "重新检测当前端口（如果你已停掉占用进程）"},
				choice{"force", "忽略占用强制继续"},
				stop)
			if next == "force" {
				options.IgnoreOccupiedPorts = true
			}
			if next == "edit" {
				options.IgnoreOccupiedPorts = false
				w.listeners()
			}
		} else {
			method := "更换证书方式 / 域名（如改用 DNS-01 或自签 tls=1）"
			next, promptErr = g.choose("证书申请未成功，请选择下一步（无需从头填写配置）：", "retry",
				choice{"retry", "重试当前证书申请"},
				choice{"credentials", "重新输入 Cloudflare / DNS 凭证并重试"},
				choice{"edit", method}, stopWithDraft)
			switch next {
			case "edit":
				w.certificate()
			case "credentials":
				method := w.v["CERT_METHOD_VALUE"]
				if method == "cloudflare-dns" || method == "letsencrypt-dns" {
					*w.dns = acme.DNSOptions{Plugin: w.v["DNS_API_VALUE"]}
					w.err = promptDNS(g, method, w.dns)
				} else {
					g.print("当前证书方式无需 DNS 凭证，请重新选择证书方式")
					next = "edit"
					w.certificate()
				}
			}
		}
		if errors.Is(w.err, errWizardCanceled) {
			g.print("已取消")
			return "", errWizardCanceled
		}
		if promptErr != nil || w.err != nil {
			return "", errors.Join(promptErr, w.err)
		}
		if next == "edit" {
			if err := w.checkpoint(action); err != nil {
				return "", err
			}
		}
		if next == "0" {
			if action != "install" {
				g.print("已取消")
				return "", errWizardCanceled
			}
			if err := portal.SaveDraft(options.Values); err != nil {
				return "", err
			}
			g.print("已暂存安装草稿，网络恢复后重新运行安装可直接继续")
			return "", errWizardCanceled
		}
	}
}

// The Go transaction checks ports and verifies the release before it changes credentials.
func (g guide) portalProgress(stage string) {
	switch stage {
	case "安装前端口占用检测":
		g.heading("第 5 步：安装前端口占用检测")
	case "准备 Nowhere 二进制":
		g.heading("第 6 步：准备 Nowhere 二进制")
	case "准备运行环境与证书依赖":
		g.heading("第 7 步：准备运行环境与证书依赖")
	case "申请 TLS 证书":
		g.heading("第 8 步：申请 TLS 证书")
	case "配置 TLS 证书":
		g.heading("第 8 步：配置 TLS 证书")
	case "保存配置":
		g.heading("第 9 步：保存配置并创建系统服务")
	case "启动系统服务并检查监听端口":
		g.heading("第 10 步：启动系统服务并检查监听端口")
	case "同步防火墙与保留端口":
		g.heading("第 11 步：同步防火墙与保留端口")
	default:
		g.print(stage)
	}
}
