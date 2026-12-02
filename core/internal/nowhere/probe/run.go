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

func Run(ctx context.Context, output io.Writer, init string, values map[string]string, host, target string, local bool) error {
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
		out, err := runner.CombinedOutput(try, "/usr/local/bin/nowhere", "probe", uri, target)
		fmt.Fprint(output, strings.ReplaceAll(string(out), values["SHARED_KEY_VALUE"], "[redacted]"))
		return out, err
	}
	out, err := run(uri)
	if err != nil && !local && strings.Contains(string(out), "TRANSPORT_FAILED") {
		localURI, localErr := sharelink.ProbeURL(values, host, pin, true)
		if localErr == nil && localURI != uri {
			fmt.Fprintln(output, "Public endpoint transport failed. Retrying on the Portal's local listener.")
			_, err = run(localURI)
		}
	}
	return err
}
