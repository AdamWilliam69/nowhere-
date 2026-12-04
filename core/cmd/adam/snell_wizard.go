package main

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/snell"
)

const snellConfigPath = "/etc/snell/snell-server.conf"

func (s snellCLI) guidedSnell(ctx context.Context, cfg *snell.Config, state map[string]string) error {
	g := guide{s.out, s.ui, s.loc}
	settings, err := snell.Settings()
	if err != nil {
		return err
	}
	prior, _ := snell.ReadConfig(snellConfigPath)
	keep := false
	g.heading("安装 Snell Server（Surge 官方，v6）")
	if err := g.preflight("Snell v6", snell.Binary, "/etc/snell", s.opts.AssumeYes); err != nil {
		return err
	}
	state["SNELL_CHANNEL"], err = g.choose("版本通道：", firstValue(settings["SNELL_CHANNEL"], "beta"),
		choice{"beta", "beta - 跟随官方最新测试版（b / rc），正式版发布后自动转到正式版（默认）"},
		choice{"stable", "stable - 只安装和跟随正式版"})
	if err != nil {
		return err
	}
	if prior.Port != 0 && prior.PSK != "" {
		fmt.Fprintf(s.out, s.loc.T("检测到已有 Snell 配置（端口 %d）")+"\n", prior.Port)
		keep, err = g.confirm("保留现有端口和 PSK？（选 n 重新配置）", true)
		if err != nil {
			return err
		}
	}
	if !keep {
		suggested, err := snell.ChoosePort(ctx)
		if err != nil {
			return err
		}
		for {
			port, err := g.port("本机监听端口（1–65535）", strconv.Itoa(suggested))
			if err != nil {
				return err
			}
			cfg.Port, _ = strconv.Atoi(port)
			if cfg.Port == prior.Port {
				break
			}
			if err := snell.CheckPort(ctx, cfg.Port); err == nil {
				break
			} else if ctx.Err() != nil {
				return ctx.Err()
			} else {
				fmt.Fprintln(g.out, err)
				g.print("请重新选择 Snell 监听端口")
			}
		}
		w := portalWizard{guide: g, v: make(map[string]string)}
		w.secret("psk", "PSK（回车自动生成 32-48 位随机串；自定义需 12-255 位，仅限字母、数字、- 和 _）:", func(value string) bool {
			return value == "" || snell.ValidPSK(value)
		}, "PSK 不符合要求")
		if w.err != nil {
			return w.err
		}
		cfg.PSK = w.v["psk"]
		cfg.GeneratePSK = cfg.PSK == ""
		cfg.Mode, err = g.choose("mode（服务端与客户端必须一致）：", "default",
			choice{"default", "default - 流量整形混淆 + AES 加密（推荐）"},
			choice{"unshaped", "unshaped - 仅 AES 加密、不做混淆，吞吐约高 10%（类似 Snell v3）"},
			choice{"unsafe-raw", "unsafe-raw - 不加密、不混淆，明文转发（只适合可信内网 / 专线）"})
		if err != nil {
			return err
		}
		if cfg.Mode == "unsafe-raw" {
			g.print("unsafe-raw 下所有流量明文传输，公网使用等于裸奔")
			use, err := g.confirm("确认使用 unsafe-raw？", false)
			if err != nil {
				return err
			}
			if !use {
				cfg.Mode = "default"
				g.print("继续使用默认加密模式")
			}
		}
		cfg.DNS, err = g.choose("出站 DNS 地址族偏好 dns-ip-preference：", "default",
			choice{"default", "default - 使用 Snell 的默认地址族策略"},
			choice{"prefer-ipv4", "prefer-ipv4 - 优先使用 IPv4"},
			choice{"prefer-ipv6", "prefer-ipv6 - 优先使用 IPv6"},
			choice{"ipv4-only", "ipv4-only - 仅使用 IPv4"},
			choice{"ipv6-only", "ipv6-only - 仅使用 IPv6"})
		if err != nil {
			return err
		}
	}
	host := settings["SNELL_PUBLIC_HOST"]
	if host == "" {
		host = netdl.PublicHost(ctx)
	}
	state["SNELL_PUBLIC_HOST"], err = g.field("客户端连接用的公网地址（域名或 IP）", host, config.IsSafeHost, "地址格式不合法，请输入有效的域名或 IP")
	if err != nil {
		return err
	}
	fallback := firstValue(settings["SNELL_NODE_NAME"], "Snell-v6")
	name, err := g.field("节点名称（用于 Surge 配置）", fallback, nil, "")
	if err != nil {
		return err
	}
	if !snell.ValidNodeName(name) {
		g.print("名称只能包含字母、数字和 . _ -，已使用默认值")
		name = fallback
	}
	state["SNELL_NODE_NAME"] = name
	return nil
}

func (s snellCLI) printInstall(ctx context.Context, version string) error {
	g := guide{s.out, s.ui, s.loc}
	settings, err := snell.Settings()
	if err != nil {
		return err
	}
	if strings.Contains(version, "b") || strings.Contains(version, "rc") {
		g.print("当前安装的是测试版，客户端需使用支持该版本的 Surge 测试渠道，正式发布前协议可能变动。")
	}
	g.heading("Snell 配置")
	fmt.Fprintf(s.out, "  %s : %s\n  %s : %s\n", s.loc.T("版本"), version, s.loc.T("配置文件"), snellConfigPath)
	listeners, err := snell.Listeners()
	if err != nil {
		return err
	}
	if s.control.Init == "none" {
		g.print("无 init 环境，Snell 服务未启动")
	} else {
		g.print("已启动并监听 TCP")
		g.firewallProvisionHint(ctx, s.control.Runner.Err, !s.opts.AssumeYes)
	}
	for _, listener := range listeners {
		fmt.Fprintf(s.out, "  %s : TCP %d · mode %s · %s %s\n", s.loc.T("监听"), listener.Port, listener.Mode, s.loc.T("DNS 偏好"), listener.DNS)
	}
	fmt.Fprintf(s.out, "  %s : %s (%s)\n", s.loc.T("自动更新"), s.loc.T(onOff(settings["SNELL_AUTO_UPDATE"] == "1")), settings["SNELL_CHANNEL"])
	g.print("Surge 节点配置（粘贴到 [Proxy] 段）：")
	if err := s.run("config", nil); err != nil {
		return err
	}
	g.print("说明：",
		"· mode 必须与服务端一致（官方要求），否则无法连通",
		"· v6 的协议特征由 PSK 派生：更换 PSK 等于更换一套流量特征，客户端需同步修改",
		"· v6 使用 UDP over TCP，防火墙只需放行 TCP；客户端可屏蔽 QUIC，让应用回落到 HTTP/2。",
		"· 需要支持 Snell v6 的 Surge 版本；第三方客户端是否支持请以其文档为准。")
	return nil
}
