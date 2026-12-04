package nowhere

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"time"
)

func checkPortalIPv6(ctx context.Context, report func(string)) {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return
	}
	reportIPv6Connectivity(ctx, addresses, func(ctx context.Context) error {
		// Use the IPv6 address directly so a DNS error cannot skew the probe.
		dialer := net.Dialer{Timeout: 3 * time.Second}
		conn, err := dialer.DialContext(ctx, "tcp6", "[2606:4700:4700::1111]:443")
		if err != nil {
			return err
		}
		_ = conn.Close()
		return nil
	}, report)
}

func reportIPv6Connectivity(ctx context.Context, addresses []net.Addr, connect func(context.Context) error, report func(string)) {
	hasIPv6 := slices.ContainsFunc(addresses, func(address net.Addr) bool {
		prefix, err := netip.ParsePrefix(address.String())
		addr := prefix.Addr().Unmap()
		return err == nil && addr.Is6() && addr.IsGlobalUnicast()
	})
	if !hasIPv6 {
		return
	}
	report("检测到本机配置了 IPv6 地址，测试实际是否能连通外网...")
	if err := connect(ctx); err == nil {
		report("IPv6 连通性正常，无需调整")
	} else if ctx.Err() == nil {
		report("IPv6 外网探测失败。请检查 IPv6 路由，或运行 adam tune prefer ipv4 手动优先使用 IPv4。")
	}
}
