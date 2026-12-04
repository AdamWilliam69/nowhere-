package main

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/nowhere"
	"github.com/siyep/nowhere-/core/internal/nowhere/egress"
	"github.com/siyep/nowhere-/core/internal/nowhere/portal"
)

func (n nowhereCLI) guidedEgress(previous string) (uri, prelude, timeout string, err error) {
	g := guide{n.out, n.ui, n.loc}
	g.heading("本机安装为 Egress 服务")
	if err := g.preflight("Nowhere Egress", "/usr/local/bin/nowhere", "/etc/nowhere", n.opts.AssumeYes); err != nil {
		return "", "", "", err
	}
	g.print("本机将作为出口机（Egress），主动回连 Portal；这会覆盖本机现有的 nowhere.service",
		"Portal 侧必须已设 out=egress，并放行所选载体的端口（QUIC = UDP 端口，TLS = TCP 端口）")
	if nowhere.Role() == "portal" {
		g.print("检测到本机当前是 Portal 角色：继续会把本机切换为 Egress（Portal 配置文件保留，但服务被替换）")
	}
	if !n.opts.AssumeYes {
		ok, err := g.confirm("确认继续", false)
		if err != nil {
			return "", "", "", err
		}
		if !ok {
			return "", "", "", errWizardCanceled
		}
	}
	g.print("可以直接粘贴 Portal 端（Nowhere 菜单 4 / pz）生成的 egress:// 连接串，跳过逐项填写")
	uri, err = g.ui.Secret(n.loc.T("粘贴 egress:// 连接串（输入不回显，回车 = 逐项填写）:") + " ")
	if err != nil {
		return "", "", "", err
	}
	if uri == "" && previous != "" {
		if use, err := g.confirm("使用已保存的 Egress 连接串？", true); err != nil {
			return "", "", "", err
		} else if use {
			uri = previous
		}
	}
	uri = strings.TrimSpace(uri)
	pasted := uri != ""
	uri, parsed, parseErr := g.repairEgressPaste(uri)
	if pasted && parseErr != nil {
		g.print("连接串格式不合法，请逐项填写")
		g.print("连接串格式：", "  egress://KEY@HOST/udp:PORT?PARAMS", "  egress://KEY@HOST/tcp:PORT?PARAMS")
	}
	if parseErr == nil {
		fmt.Fprintf(n.out, "%s %s/%s%s:%d\n", n.loc.T("连接串解析通过："), parsed.Host, parsed.Carrier, parsed.Family, parsed.Port)
	} else {
		uri, err = egressFields(g)
		if err != nil {
			return "", "", "", err
		}
		parsed, err = egress.Parse(uri)
		if err != nil {
			return "", "", "", err
		}
	}
	timeout, err = g.field(timeoutInfo, "auto", portal.ValidTimeout, "格式不合法（须为 auto 或正数加单位，如 10s）")
	if err != nil {
		return "", "", "", err
	}
	if parsed.Morph {
		prelude, err = g.choose("Morph Prelude 策略（Egress 是发起端，本机设置生效，Portal 接收三种策略）：", "fade", preludeChoices...)
		if err != nil {
			return "", "", "", err
		}
	}
	g.heading("配置确认：")
	fmt.Fprintf(n.out, "  Portal : %s/%s%s:%d\n  %s : ********************************\n  Morph : %t (grade=%s, cipher=%s, Prelude=%s)\n",
		parsed.Host, parsed.Carrier, parsed.Family, parsed.Port, n.loc.T("共享密钥"), parsed.Morph, parsed.Grade, parsed.Cipher, prelude)
	if _, endpoint, ok := strings.Cut(uri, "@"); ok {
		fmt.Fprintln(n.out, "  Egress URL : egress://********************************@"+endpoint)
	}
	if !n.opts.AssumeYes {
		ok, err := g.confirm("确认安装为 Egress 服务", false)
		if err != nil {
			return "", "", "", err
		}
		if !ok {
			return "", "", "", errWizardCanceled
		}
	}
	return uri, prelude, timeout, nil
}

func egressFields(g guide) (string, error) {
	w := portalWizard{guide: g, v: make(map[string]string)}
	w.field("host", "Portal 公网地址（域名或 IP，Egress 回连用）", "", config.IsSafeHost, "地址格式不合法，请输入有效的域名或 IP")
	w.choose("carrier", "回连载体（须与 Portal 已开放的监听对应）：", "udp",
		choice{"udp", "udp / QUIC - 一条连接承载多条 Flow（推荐）"},
		choice{"tcp", egressTLSCarrier})
	w.field("port", "Portal 载体监听端口", "443", validPort, "端口不合法（1-65535）")
	w.field("family", "地址族（auto=不限；4=仅 IPv4；6=仅 IPv6）", "auto",
		func(s string) bool { return s == "auto" || s == "4" || s == "6" }, "无效选择")
	w.secret("key", "共享密钥（必须与 Portal 完全一致，32 位小写十六进制，输入不回显）:", config.IsValidKey,
		"密钥不符合 v3 规范：必须是恰好 32 位小写十六进制字符，不能回车自动生成（必须与 Portal 一致）")
	w.v["MORPH_VALUE"] = "0"
	if w.confirm("Morph 是否开启（须与 Portal 一致）", true) {
		w.v["MORPH_VALUE"] = "1"
		w.morph()
	}
	w.choose("trust", "Portal 证书信任方式：", "ca",
		choice{"ca", "tls=2 真实证书：走系统 CA + 主机名校验（默认）"},
		choice{"pin", "tls=1 自签证书：必须用 pin= 锁定 Portal 证书指纹（指纹随 Portal 重启变化）"})
	if w.v["trust"] == "pin" {
		w.secret("pin", "Portal 自签证书指纹 pin（64 位 hex，可从 Portal 机 Nowhere 菜单 10 查看，输入不回显，回车=暂不填）:",
			func(s string) bool { return s == "" || len(s) == 64 && strings.Trim(s, "0123456789abcdefABCDEF") == "" }, "pin 必须是 64 位十六进制字符")
		if w.err == nil && w.v["pin"] == "" {
			w.print("未填 pin：自签证书走系统 CA 校验必然失败，服务会反复重连")
			if !w.confirm("仍要继续（稍后需手动改 egress.env 补 pin）？", false) && w.err == nil {
				return "", errWizardCanceled
			}
		}
	} else {
		w.field("sni", "SNI（证书域名与回连地址不一致时填，回车=用回连地址）", "",
			func(s string) bool { return s == "" || config.IsSafeHost(s) }, "地址格式不合法，请输入有效的域名或 IP")
	}
	w.dial("", "Egress 到目标的出站源 IP dial（只影响目标连接，不影响回连 Portal）")
	w.rates()
	if w.err != nil {
		return "", w.err
	}
	v := w.v
	params, _ := url.ParseQuery(portal.MorphQuery(v))
	for key, value := range map[string]string{"pin": strings.ToLower(v["pin"]), "sni": v["sni"], "rate": v["RATE_VALUE"], "etar": v["ETAR_VALUE"]} {
		if value != "" && value != "0" {
			params.Set(key, value)
		}
	}
	for _, dial := range []string{"dial", "dial4", "dial6"} {
		value := v[strings.ToUpper(dial)+"_VALUE"]
		if value != "" && value != "auto" {
			params.Set(dial, value)
		}
	}
	host := strings.Trim(v["host"], "[]")
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("egress://%s@%s/%s%s:%s?%s", v["key"], host, v["carrier"], strings.TrimSuffix(v["family"], "auto"), v["port"], params.Encode()), nil
}
