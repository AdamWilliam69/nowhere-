package probe

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/nowhere/portal"
	"github.com/siyep/nowhere-/core/internal/nowhere/sharelink"
)

func Run(ctx context.Context, output io.Writer, init string, values map[string]string, host, target string, local bool, translate func(string) string) error {
	targetHost, rawPort, err := net.SplitHostPort(target)
	port, portErr := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || portErr != nil || port == 0 || !config.IsSafeHost(targetHost) {
		return fmt.Errorf("probe target must be host:port")
	}
	pin := ""
	if values["TLS_MODE_VALUE"] != "2" {
		pin = CurrentPin(ctx, init, values)
	}
	uri, err := sharelink.ProbeURL(values, host, pin, local)
	if err != nil {
		return err
	}
	runner := execx.Runner{Env: []string{
		"NOW_MORPH_TCP_PRELUDE=" + portal.Prelude(values["MORPH_TCP_PRELUDE_VALUE"]),
		"NOW_MORPH_UDP_PRELUDE=" + portal.Prelude(values["MORPH_UDP_PRELUDE_VALUE"]),
	}}
	if v := values["HANDSHAKE_TIMEOUT_VALUE"]; v != "" && v != "auto" && portal.ValidTimeout(v) {
		runner.Env = append(runner.Env, "NOW_HANDSHAKE_TIMEOUT="+v)
	} else {
		runner.UnsetEnv = []string{"NOW_HANDSHAKE_TIMEOUT"}
	}
	run := func(uri string) ([]byte, error) {
		try, cancel := context.WithTimeout(ctx, 75*time.Second)
		defer cancel()
		if translate != nil {
			fmt.Fprintln(output, "Vector:", strings.ReplaceAll(uri, values["SHARED_KEY_VALUE"], "[redacted]"))
			fmt.Fprintln(output, "Target:", target)
		}
		out, err := runner.CombinedOutput(try, "/usr/local/bin/nowhere", "probe", uri, target)
		fmt.Fprint(output, strings.ReplaceAll(string(out), values["SHARED_KEY_VALUE"], "[redacted]"))
		return out, err
	}
	out, err := run(uri)
	if err != nil && !local && strings.Contains(string(out), "TRANSPORT_FAILED") {
		localURI, localErr := sharelink.ProbeURL(values, host, pin, true)
		if localErr == nil && localURI != uri {
			if translate == nil {
				fmt.Fprintln(output, "Public endpoint transport failed. Retrying on the Portal's local listener.")
			} else {
				fmt.Fprintln(output, translate("公网地址本机回连超时（云厂商 NAT 常见无回流限制），自动改用本机回环地址复测..."))
			}
			_, err = run(localURI)
			if err == nil && translate != nil {
				fmt.Fprintln(output, translate("本机回环探测通过：Portal 服务端与出口链路均正常（公网回连失败通常仅因云厂商 NAT 无回流或安全组未放行）"))
			}
		}
	}
	if err != nil && translate != nil {
		fmt.Fprintln(output, translate("探测未成功（Result 非 OK）。常见原因：Portal 出口不可达、没有可用的 Egress（会等到 Flow 建立超时）、对端 Morph/grade/cipher/pin/密钥不一致、目标本身不可达"))
	}
	return err
}
