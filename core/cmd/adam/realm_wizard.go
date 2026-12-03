package main

import (
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/nowhere/portal"
)

func (r realmCLI) addRuleWizard() ([]string, error) {
	g := guide{r.output, r.ui, r.loc}
	g.heading("添加 Realm 转发规则")
	w := portalWizard{guide: g, v: make(map[string]string)}
	w.field("remark", "规则备注（可选）", "", realmLiteral, "备注含非法字符，请去掉后重试")
	w.choose("protocol", "转发协议：", "both", choice{"both", "TCP + UDP 双栈（默认）"},
		choice{"tcp", "纯 TCP"}, choice{"udp", "纯 UDP（自动跳过 WS/TLS 隧道选项）"})
	w.field("listen", "本机监听 IP", defaultRealmListen(),
		func(s string) bool { return net.ParseIP(strings.Trim(s, "[]")) != nil }, "监听 IP 格式不合法")
	w.field("listen-port", "本机监听端口 (1-65535)", "", validPort, "端口不合法")
	w.field("remote", "目标地址（域名、公网 IP 或同区免费内网 IP）", "", config.IsSafeHost, "目标地址格式不合法")
	w.field("remote-port", "目标端口 (1-65535)", "", validPort, "端口不合法")
	if w.confirm("配置多目标负载均衡（extra_remotes）？", false) {
		w.realmBalance()
	}
	if w.v["protocol"] != "udp" && w.confirm("配置 WS / TLS / WSS 双端加密隧道？", false) {
		w.choose("role", "当前机器角色", "remote",
			choice{"remote", "中转入口机（向外加密 remote_transport）"}, choice{"listen", "落地出口机（入站解密 listen_transport）"})
		w.realmTransport(w.v["role"] == "listen")
	}
	if w.confirm("配置高级选项（指定出口 IP/网卡、Proxy Protocol、MPTCP）？", false) {
		w.field("through", "出站源 IP through（回车默认自动）", "",
			func(s string) bool { return s == "" || net.ParseIP(s) != nil }, "非合法 IP")
		w.field("interface", "出站网卡 interface（如 eth1，回车默认自动）", "", realmLiteral, "网卡名格式不合法")
		w.field("listen-interface", "入站网卡 listen_interface（如 eth0，回车默认自动）", "", realmLiteral, "网卡名格式不合法")
		if w.v["protocol"] != "udp" {
			for _, option := range []choice{
				{"send-proxy", "向目标发送 Proxy Protocol v2（send_proxy）？"},
				{"accept-proxy", "接收来源 Proxy Protocol（accept_proxy）？"},
				{"send-mptcp", "启用出站 MPTCP（send_mptcp）？"},
				{"accept-mptcp", "启用入站 MPTCP（accept_mptcp）？"},
			} {
				if w.confirm(option.label, false) {
					w.v[option.value] = "true"
				}
			}
		}
	}
	if w.err != nil {
		return nil, w.err
	}
	args := []string{"--listen", net.JoinHostPort(strings.Trim(w.v["listen"], "[]"), w.v["listen-port"]),
		"--remote", net.JoinHostPort(strings.Trim(w.v["remote"], "[]"), w.v["remote-port"])}
	for _, field := range realmRuleFlags {
		if value := w.v[field.name]; value != "" {
			args = append(args, "--"+field.name+"="+value)
		}
	}
	return args, nil
}

func realmLiteral(s string) bool {
	return !strings.ContainsAny(s, "\"\\\r\n")
}

func (w *portalWizard) realmBalance() {
	w.field("remotes", "额外目标列表（逗号分隔，格式 host:port,host2:port）", "", nil, "")
	var remotes []string
	for remote := range strings.SplitSeq(w.v["remotes"], ",") {
		remote = strings.TrimSpace(remote)
		if remote == "" {
			continue
		}
		host, port, err := net.SplitHostPort(remote)
		if err != nil || !config.IsSafeHost(host) || !validPort(port) {
			fmt.Fprintln(w.out, w.loc.T("已剔除无效目标："), remote)
			continue
		}
		remotes = append(remotes, net.JoinHostPort(host, port))
	}
	if len(remotes) == 0 || w.err != nil {
		w.print("额外目标全部无效，已跳过负载均衡")
		return
	}
	w.v["extra-remotes"] = strings.Join(remotes, ",")
	w.choose("policy", "负载策略", "roundrobin", choice{"roundrobin", "roundrobin（加权轮询）"}, choice{"iphash", "iphash（源 IP 哈希）"})
	w.field("weights", "各目标权重（逗号分隔，含主目标，如 2,1；回车全部等权 1）", "", nil, "")
	weights := strings.Split(w.v["weights"], ",")
	valid := len(weights) == len(remotes)+1
	for i, item := range weights {
		weights[i] = strings.TrimSpace(item)
		n, err := strconv.Atoi(weights[i])
		valid = valid && err == nil && n > 0
	}
	if !valid {
		if w.v["weights"] != "" {
			w.print("权重数量与目标数不符或含非数字，已按等权生成")
		}
		weights = strings.Split(strings.Repeat("1,", len(remotes))+"1", ",")
	}
	w.v["balance"] = w.v["policy"] + ": " + strings.Join(weights, ", ")
}

func (w *portalWizard) realmTransport(server bool) {
	w.choose("transport", "传输方式", "plain",
		choice{"plain", "无（明文 TCP）"}, choice{"ws", "WebSocket (WS)"},
		choice{"tls", "TLS"}, choice{"wss", "WebSocket over TLS (WSS)"})
	mode := w.v["transport"]
	if mode == "plain" || w.err != nil {
		return
	}
	w.field("servername", "TLS SNI / 域名（如 example.com）", "", config.IsValidDomain, "域名格式不正确")
	host := w.v["servername"]
	var parts []string
	if mode != "tls" {
		w.field("path", "WS Path（回车使用随机路径；对端须填写一致）", "/"+portal.Key()[:12],
			func(s string) bool { return realmLiteral(s) && !strings.ContainsAny(s, ";=") }, "路径含非法字符，已中止以避免明文降级")
		path := "/" + strings.TrimPrefix(w.v["path"], "/")
		parts = append(parts, "ws", "host="+host, "path="+path)
		fmt.Fprintln(w.out, w.loc.T("双端配对参数（请在另一端填写相同 Host 与 Path）："), "Host="+host, "Path="+path)
	}
	if mode != "ws" {
		parts = append(parts, "tls")
		if server {
			validPath := func(s string) bool {
				return s == "" || filepath.IsAbs(s) && realmLiteral(s) && !strings.ContainsAny(s, ";=")
			}
			w.field("cert", "证书文件路径（回车使用 Realm 内置自签）", "", validPath, "路径含非法字符")
			if w.v["cert"] != "" {
				w.field("key", "私钥文件路径", "", validPath, "路径含非法字符")
			}
			if exists(w.v["cert"]) && exists(w.v["key"]) {
				parts = append(parts, "cert="+w.v["cert"], "key="+w.v["key"])
			} else {
				if w.v["cert"] != "" {
					w.print("证书或私钥文件不存在，回退内置自签")
				}
				parts = append(parts, "servername="+host)
			}
		} else {
			parts = append(parts, "sni="+host)
			if !w.confirm("目标证书由 CA 签发（可校验）？", false) {
				parts = append(parts, "insecure")
			}
		}
	}
	w.v[w.v["role"]+"-transport"] = strings.Join(parts, ";")
}
