package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/nowhere"
	"github.com/siyep/nowhere-/core/internal/nowhere/egress"
	"github.com/siyep/nowhere-/core/internal/nowhere/portal"
	"github.com/siyep/nowhere-/core/internal/nowhere/sharelink"
)

const nowhereReportPath = "/etc/nowhere/config.txt"

func (n nowhereCLI) portalReport(ctx context.Context, version string, complete bool) error {
	values, err := nowhere.Settings("portal")
	if err != nil {
		return err
	}
	server, listeners, err := portal.BuildURL(values)
	if err != nil {
		return err
	}
	host := nowhere.PublicHost(ctx, values)
	pin, _ := nowhere.Fingerprint(ctx, n.control.Init)
	linkPin := pin
	if values["TLS_MODE_VALUE"] == "2" {
		linkPin = ""
	}
	links, linkErr := sharelink.Render(values, host, linkPin)
	g := guide{n.out, n.ui, n.loc}
	if complete {
		g.banner("✅  " + n.loc.T("操作完成！"))
	}

	var report strings.Builder
	n.writePortalReport(&report, values, server, version, host, listeners, links)
	if err := config.WriteAtomic(nowhereReportPath, []byte(report.String()), 0o600); err != nil {
		fmt.Fprintln(n.control.Runner.Err, err)
	}
	fmt.Fprint(n.out, report.String())
	if linkErr != nil {
		g.print("生成失败：未能获取到有效的连接参数，可稍后用 pz 重试")
		if pin == "" && values["TLS_MODE_VALUE"] == "1" && (values["GENERATE_VECTOR_VALUE"] == "1" || values["GENERATE_EGRESS_VALUE"] == "1") {
			g.print("缺少自签证书指纹，无法生成可用的 Vector/Egress 连接串。请启动 Portal 后用 Nowhere 菜单 4 或 pz 重试。")
		}
	}
	if !complete {
		return nil
	}

	if links.ImportUDP != "" || links.ImportTCP != "" {
		heading, deepLink := "✅ 最快导入方式（QUIC/UDP）：", links.ImportUDP
		if deepLink == "" {
			heading, deepLink = "✅ 最快导入方式（TLS/TCP）：", links.ImportTCP
		}
		fmt.Fprintln(n.out)
		g.print(heading, "在手机浏览器打开，自动跳转 Anywhere 导入（需 Anywhere 支持 NW3）：")
		fmt.Fprintln(n.out, deepLink)
		encoder := g.qrEncoder(ctx)
		g.printQR(ctx, encoder, "📱 扫码导入 Anywhere（QUIC/UDP）：", links.UDP)
		g.printQR(ctx, encoder, "📱 扫码导入 Anywhere（TLS/TCP）：", links.TCP)
	}
	fmt.Fprintln(n.out)
	switch {
	case pin == "":
		g.print("暂未获取到指纹，可稍后运行: journalctl -u nowhere -n 100 | grep fingerprint")
	case values["TLS_MODE_VALUE"] == "2":
		g.print("当前 tls=2 证书 SHA-256 指纹（续期后会变化）：", "  "+pin)
	default:
		g.print("自签证书 SHA-256 指纹：", "  "+pin,
			"tls=1 证书只存在内存中，Nowhere 每次重启后指纹都会变化，pin= 需同步重新生成（Nowhere 菜单 4 或 pz 命令）")
	}
	fmt.Fprintln(n.out)
	g.print("📋 常用命令：")
	for _, command := range []struct{ label, text string }{
		{"状态", "systemctl status nowhere / nowhere status"},
		{"日志", "journalctl -u nowhere -f"},
		{"配置", "cat " + nowhereReportPath},
		{"重启", "systemctl restart nowhere"},
		{"探测", "adam probe" + n.loc.T("（真实 TCP Flow 连通性测试）")},
	} {
		fmt.Fprintf(n.out, "  %s : %s\n", n.loc.T(command.label), command.text)
	}
	g.print(menuDivider)
	return nil
}

func (n nowhereCLI) writePortalReport(out io.Writer, v map[string]string, server, version, host string, listeners []portal.Listener, links sharelink.Links) {
	t := n.loc.T
	line := func(label, value string) { fmt.Fprintf(out, "  %s : %s\n", t(label), value) }
	section := func(title string) { fmt.Fprintf(out, "\n%s\n", t(title)) }
	note := func(message string) { fmt.Fprintln(out, t(message)) }
	fmt.Fprintln(out, menuDivider)
	fmt.Fprintf(out, "  %s (%s / NW3)\n", t("Nowhere Portal 连接信息"), version)
	line("更新时间", time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintln(out, menuDivider)
	section("【服务端启动参数（Portal URL，用于 systemd ExecStart）】")
	fmt.Fprintln(out, server)
	note("※ NW3 已移除或改名 alpn/net/log/pool/up/down/socks 等旧参数，未知参数会被静默忽略。")

	section("【客户端连接参数】")
	line("域名/公网地址", host)
	var firewall []string
	for _, listener := range listeners {
		protocol := strings.ToUpper(listener.Protocol)
		line(protocol+" "+t("端口"), fmt.Sprint(listener.Port))
		firewall = append(firewall, fmt.Sprintf("%s %d", protocol, listener.Port))
	}
	line("共享密钥", v["SHARED_KEY_VALUE"]+" "+t("（32 位小写十六进制，两端必须完全一致）"))
	line("传输模式", v["NET_VALUE"]+" / "+v["PORT_MODE_VALUE"])
	line("Morph 乱形", "morph="+v["MORPH_VALUE"]+" "+t("（务必和服务端保持一致）"))
	line("Morph 档位/算法", "grade="+v["MORPH_GRADE_VALUE"]+" / cipher="+v["MORPH_CIPHER_VALUE"])
	line("Prelude 策略", v["MORPH_TCP_PRELUDE"]+" / "+v["MORPH_UDP_PRELUDE"])
	note("  Prelude 只在发起端 Vector / Egress 生效，Portal 接收三种策略。")
	timeout := v["HANDSHAKE_TIMEOUT_VALUE"]
	if timeout == "" || timeout == "auto" {
		timeout = "auto (" + t("按密钥派生 3–30s") + ")"
	}
	line("握手超时", timeout)
	if v["TLS_MODE_VALUE"] == "2" {
		line("TLS", t("真实证书(tls=2，系统 CA + 主机名校验)"))
	} else {
		line("TLS", t("自签证书(tls=1，靠 pin= 指纹锁定)"))
	}
	line("监听地址", firstValue(v["LISTEN_HOST_VALUE"], "*"))
	line("Portal 出口", firstValue(v["OUT_TYPE_VALUE"], "direct"))
	line("上/下行限速", firstValue(v["RATE_VALUE"], "0")+" / "+firstValue(v["ETAR_VALUE"], "0")+" Mbps")
	for _, link := range []struct{ title, url, deepLink string }{
		{"【Anywhere 分享链接 —— QUIC/UDP（net=udp）】", links.UDP, links.ImportUDP},
		{"【Anywhere 分享链接 —— TLS/TCP（net=tcp，默认）】", links.TCP, links.ImportTCP},
	} {
		if link.url != "" {
			section(link.title)
			fmt.Fprintln(out, t("链接："))
			fmt.Fprintln(out, link.url)
			fmt.Fprintln(out, t("一键导入深链（手机点击，需 Anywhere 已支持 NW3）："))
			fmt.Fprintln(out, link.deepLink)
		}
	}

	for _, client := range []struct{ kind, title, link, command string }{
		{"VECTOR", "【本地 Vector 客户端 —— 在电脑/路由器上跑本地 SOCKS5 入口】", links.Vector, "启动命令："},
		{"EGRESS", "【远程 Egress 出口机 —— 在出口机上运行，主动回连本 Portal，无需出口机开放入站端口】", links.Egress, "出口机启动命令（也可在出口机上用 Nowhere 菜单 2 粘贴连接串）："},
	} {
		if client.link == "" && v["GENERATE_"+client.kind+"_VALUE"] != "1" {
			continue
		}
		section(client.title)
		if client.link == "" {
			note("生成失败：未能获取到有效的连接参数，可稍后用 pz 重试")
			continue
		}
		if _, endpoint, found := strings.Cut(client.link, "@"); found {
			if _, transport, found := strings.Cut(endpoint, "/"); found {
				carrier, _, _ := strings.Cut(transport, ":")
				line("载体", carrier)
			}
		}
		if client.kind == "VECTOR" {
			line("本地监听 in=", v["VECTOR_SOCKS_VALUE"])
		}
		fmt.Fprintln(out, t("连接串："))
		fmt.Fprintln(out, client.link)
		fmt.Fprintln(out, t(client.command))
		if v["HANDSHAKE_TIMEOUT_VALUE"] != "" && v["HANDSHAKE_TIMEOUT_VALUE"] != "auto" {
			fmt.Fprintf(out, "NOW_HANDSHAKE_TIMEOUT=%s ", v["HANDSHAKE_TIMEOUT_VALUE"])
		}
		fmt.Fprintf(out, "NOW_MORPH_TCP_PRELUDE=%s NOW_MORPH_UDP_PRELUDE=%s nowhere '%s'\n",
			portal.Prelude(v["MORPH_TCP_PRELUDE"]), portal.Prelude(v["MORPH_UDP_PRELUDE"]), client.link)
		if v["TLS_MODE_VALUE"] != "2" {
			note("※ pin= 指纹随 Portal 重启变化，请用 Nowhere 菜单 4 或 pz 重新生成连接串。")
		}
	}
	if v["OUT_TYPE_VALUE"] == "egress" {
		note("※ out=egress：没有可用的出口机时，新 Flow 等待注册（默认 20s），超时失败。v3.3.0 起支持多台 TLS / QUIC 出口机轮转。")
	}

	section("【Anywhere 手动填写】")
	line("服务器", host)
	line("端口", fmt.Sprint(listeners[0].Port))
	line("密钥", v["SHARED_KEY_VALUE"])
	note("  TLS    : 开启")
	note("  ALPN   : nw3（v3 固定，不可改，App 内无需/无法填写 alpn 时忽略此项）")
	line("Morph", v["MORPH_VALUE"]+" "+t("（务必和服务端保持一致）"))
	if v["MORPH_VALUE"] != "0" {
		line("Grade", v["MORPH_GRADE_VALUE"]+" "+t("（务必和服务端保持一致）"))
		line("Cipher", v["MORPH_CIPHER_VALUE"]+" "+t("（务必和服务端保持一致）"))
	}

	section("【防火墙提醒】")
	line("需放行", strings.Join(firewall, " / "))
	if v["TLS_MODE_VALUE"] != "2" {
		section("【TLS 提示】")
		note("tls=1 为临时自签证书，每次重启指纹会变化，仅建议测试用")
		note("v3 客户端默认校验系统 CA 与主机名，自签场景必须用 pin= 锁定指纹")
	}
	section("【版本兼容提醒】")
	note("本配置为 NW3 协议，Portal、Vector、Egress 和 Anywhere 需要同步升级到支持 NW3 的版本。")
	note("v3.2.0 起，启用 morph=1 的 TLS/TCP 对端需要 v3.1.0 或更高版本。")
	note("cipher=aes 需要两端 ≥ v3.4.0，grade=core 需要两端 ≥ v3.5.0，Morph、grade、cipher 必须一致。")
	note("分享链接和 anywhere:// 深链需要手机上的 Anywhere 支持 NW3。")
	fmt.Fprintln(out, menuDivider)
}

func (n nowhereCLI) egressReport(version string) error {
	values, err := nowhere.Settings("egress")
	if err != nil {
		return err
	}
	uri := values["NOWHERE_EGRESS"]
	connection, err := egress.Parse(uri)
	if err != nil {
		return err
	}
	t := n.loc.T
	var report strings.Builder
	fmt.Fprintln(&report, menuDivider)
	fmt.Fprintf(&report, "  %s (%s / NW3)\n", t("Nowhere Egress 连接信息"), version)
	fmt.Fprintf(&report, "  %s : %s\n", t("更新时间"), time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintln(&report, menuDivider)
	fmt.Fprintln(&report, t("【出口机启动参数（Egress URL，用于 systemd ExecStart）】"))
	fmt.Fprintln(&report, uri)
	fmt.Fprintln(&report)
	fmt.Fprintln(&report, t("【说明】"))
	fmt.Fprintf(&report, "  %s : %s/%s%s:%d\n", t("Portal 地址"), connection.Host, connection.Carrier, connection.Family, connection.Port)
	fmt.Fprintf(&report, "  Morph : %t %s\n", connection.Morph, t("（须与 Portal 一致）"))
	if connection.Morph {
		fmt.Fprintf(&report, "  grade=%s / cipher=%s / %s=%s\n", connection.Grade, connection.Cipher,
			t("Prelude 策略"), portal.Prelude(values["EGRESS_PRELUDE"]))
	}
	fmt.Fprintf(&report, "  %s : %s\n", t(timeoutInfo), firstValue(values["EGRESS_HANDSHAKE_TIMEOUT"], "auto"))
	for _, message := range []string{
		"本机角色    : Egress（主动回连 Portal，无需本机开放入站端口）",
		"v3.3.0 起同一 Portal 可同时接受多台 Egress（TLS / QUIC 可混用，Portal 按先进先出轮转，不保证均衡）。",
		"TLS 载体下每条 Flow 独占一条连接，本机会自动预建待命连接；BUSY 表示 Portal 的待命容量已满。",
		"tls=1 时 pin 随 Portal 重启变化，Portal 重启后需在本机更新 egress.env 里的 pin 并重启服务。",
	} {
		fmt.Fprintf(&report, "  %s\n", t(message))
	}
	fmt.Fprintln(&report, menuDivider)
	if err := config.WriteAtomic("/etc/nowhere/egress-config.txt", []byte(report.String()), 0o600); err != nil {
		fmt.Fprintln(n.control.Runner.Err, err)
	}
	fmt.Fprint(n.out, report.String())
	return nil
}
