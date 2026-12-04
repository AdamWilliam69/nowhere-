package probe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/nowhere/portal"
)

const PinPath = "/etc/nowhere/tls-pin.txt"

var (
	pinPattern        = regexp.MustCompile(`(?i)(?:[a-f0-9]{2}:){31}[a-f0-9]{2}|[a-f0-9]{64}`)
	invocationPattern = regexp.MustCompile(`(?i)^[a-f0-9]{32}$`)
)

func ReadPin() string {
	raw, _ := os.ReadFile(PinPath)
	for line := range strings.SplitSeq(string(raw), "\n") {
		if pin, ok := strings.CutPrefix(line, "fingerprint="); ok {
			if _, err := hex.DecodeString(pin); err == nil && len(pin) == 64 {
				return strings.ToLower(pin)
			}
		}
	}
	return ""
}

func RefreshPin(ctx context.Context, init string) (string, error) {
	pin, _, err := RefreshPinSource(ctx, init)
	return pin, err
}

func RefreshPinSource(ctx context.Context, init string) (string, bool, error) {
	role, _ := os.ReadFile("/etc/nowhere/role")
	cfg, err := config.ParseSafeEnvFile("/etc/nowhere/nowhere.env", nil)
	if os.IsNotExist(err) || strings.TrimSpace(string(role)) == "egress" {
		return "", false, nil
	}
	if err != nil || cfg["TLS_MODE_VALUE"] != "1" {
		return "", false, err
	}
	pin, journal := currentPinSource(ctx, init, cfg)
	if pin == "" {
		return "", false, fmt.Errorf("could not observe the current Nowhere TLS pin")
	}
	content := fmt.Sprintf("fingerprint=%s\nupdated=%s\nnote=tls=1 fingerprint changes on every restart; update client pins\n", pin, time.Now().Format("2006-01-02 15:04:05 MST"))
	return pin, journal, config.WriteAtomic(PinPath, []byte(content), 0o600)
}

// CurrentPin observes the current service instance and falls back to a local TCP probe.
func CurrentPin(ctx context.Context, init string, cfg map[string]string) string {
	pin, _ := currentPinSource(ctx, init, cfg)
	return pin
}

func currentPinSource(ctx context.Context, init string, cfg map[string]string) (string, bool) {
	if init == "systemd" {
		if pin := journalPin(ctx); pin != "" {
			return pin, true
		}
	}
	if cfg["NET_VALUE"] != "udp" || cfg["PORT_MODE_VALUE"] == "split" {
		return probePin(ctx, cfg), false
	}
	return "", false
}

func journalPin(ctx context.Context) string {
	runner := execx.Runner{}
	pid, err := runner.Output(ctx, "systemctl", "show", "-p", "MainPID", "--value", "nowhere")
	value := strings.TrimSpace(string(pid))
	if n, parseErr := strconv.ParseUint(value, 10, 32); err != nil || parseErr != nil || n == 0 {
		return ""
	}
	args := []string{"-b", "-u", "nowhere", "--no-pager", "-n", "300", "_PID=" + value}
	if id, err := runner.Output(ctx, "systemctl", "show", "-p", "InvocationID", "--value", "nowhere"); err == nil {
		if value := strings.TrimSpace(string(id)); invocationPattern.MatchString(value) {
			args = append(args, "_SYSTEMD_INVOCATION_ID="+value)
		}
	}
	log, _ := runner.Output(ctx, "journalctl", args...)
	pin := ""
	for line := range strings.SplitSeq(string(log), "\n") {
		if strings.Contains(strings.ToLower(line), "fingerprint") {
			if match := pinPattern.FindString(line); match != "" {
				pin = strings.ToLower(strings.ReplaceAll(match, ":", ""))
			}
		}
	}
	return pin
}

func probePin(ctx context.Context, cfg map[string]string) string {
	port := cfg["PORT_VALUE"]
	if cfg["PORT_MODE_VALUE"] == "split" && cfg["TCP_PORT_VALUE"] != "" {
		port = cfg["TCP_PORT_VALUE"]
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return ""
	}
	hosts := []string{"127.0.0.1", "::1"}
	host := strings.Trim(cfg["LISTEN_HOST_VALUE"], "[]")
	if host != "" && host != "*" && host != "0.0.0.0" && host != "::" {
		if !isLocalAddress(host) {
			return ""
		}
		hosts = []string{host}
	} else if cfg["TCP_FAMILY_VALUE"] == "4" {
		hosts = hosts[:1]
	} else if cfg["TCP_FAMILY_VALUE"] == "6" {
		hosts = hosts[1:]
	}
	morph := cfg["MORPH_VALUE"] != "0"
	query := portal.MorphQuery(cfg)
	prelude := portal.Prelude(cfg["MORPH_TCP_PRELUDE_VALUE"])

	for _, host := range hosts {
		address := net.JoinHostPort(host, port)
		if key := cfg["SHARED_KEY_VALUE"]; config.IsValidKey(key) {
			u := url.URL{Scheme: "nowhere", User: url.User(key), Host: address, RawQuery: query}
			try, cancel := context.WithTimeout(ctx, 8*time.Second)
			runner := execx.Runner{}
			if morph {
				runner.Env = []string{"NOW_MORPH_TCP_PRELUDE=" + prelude}
			}
			out, _ := runner.Output(try, "/usr/local/bin/nowhere", "fingerprint", u.String())
			cancel()
			if match := pinPattern.FindString(string(out)); match != "" {
				return strings.ToLower(strings.ReplaceAll(match, ":", ""))
			}
		}
		if !morph {
			try, cancel := context.WithTimeout(ctx, 4*time.Second)
			// This probe observes a self-signed certificate to record its fingerprint.
			server := strings.Trim(cfg["PUBLIC_HOST_VALUE"], "[]")
			if _, err := netip.ParseAddr(server); err == nil || !config.IsSafeHost(server) {
				server = "localhost"
			}
			dialer := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, ServerName: server, NextProtos: []string{"nw3"}}}
			conn, err := dialer.DialContext(try, "tcp", address)
			cancel()
			if err != nil {
				continue
			}
			peer := conn.(*tls.Conn).ConnectionState().PeerCertificates
			_ = conn.Close()
			if len(peer) != 0 {
				sum := sha256.Sum256(peer[0].Raw)
				return hex.EncodeToString(sum[:])
			}
		}
	}
	return ""
}

func isLocalAddress(raw string) bool {
	check, err := netip.ParseAddr(raw)
	if err != nil || check.Zone() != "" {
		return false
	}
	if check.IsLoopback() {
		return true
	}
	addresses, _ := net.InterfaceAddrs()
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err == nil && prefix.Addr().Unmap() == check.Unmap() {
			return true
		}
	}
	return false
}
