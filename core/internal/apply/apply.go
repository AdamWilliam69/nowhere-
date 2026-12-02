package apply

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/cert"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/i18n"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/nowhere/portal"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

var profilePSK = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

var dnsPlugin = regexp.MustCompile(`^dns_[a-zA-Z0-9_]+$`)

var allowedProfileKeys = map[string]bool{
	"APPLY_LANG":                 true,
	"APPLY_NOWHERE_ENABLE":       true,
	"APPLY_NOWHERE_ROLE":         true,
	"APPLY_NOWHERE_TLS_MODE":     true,
	"APPLY_NOWHERE_CERT_METHOD":  true,
	"APPLY_NOWHERE_DOMAIN":       true,
	"APPLY_NOWHERE_EMAIL":        true,
	"APPLY_NOWHERE_DNS_API":      true,
	"APPLY_NOWHERE_PUBLIC_HOST":  true,
	"APPLY_NOWHERE_PORT":         true,
	"APPLY_NOWHERE_NET":          true,
	"APPLY_NOWHERE_KEY":          true,
	"APPLY_NOWHERE_CRT":          true,
	"APPLY_NOWHERE_KEY_PEM":      true,
	"APPLY_NOWHERE_MORPH":        true,
	"APPLY_NOWHERE_MORPH_GRADE":  true,
	"APPLY_NOWHERE_MORPH_CIPHER": true,
	"APPLY_NOWHERE_OUT_TYPE":     true,
	"APPLY_SNELL_ENABLE":         true,
	"APPLY_SNELL_PORT":           true,
	"APPLY_SNELL_PSK":            true,
	"APPLY_SNELL_MODE":           true,
	"APPLY_SNELL_DNS_PREF":       true,
	"APPLY_MAINT_WATCHDOG":       true,
	"APPLY_MAINT_SCRIPT_AUTO":    true,
	"APPLY_MAINT_DAILY_RESTART":  true,
	"APPLY_FIREWALL_SYNC":        true,
}

// TargetPaths allows running Execute against real "/" or an isolated sandbox/test root.
type TargetPaths struct {
	RootPrefix        string
	NowhereDir        string
	NowhereBin        string
	SnellDir          string
	SnellBin          string
	MaintDir          string
	UnitDir           string
	ReservedPortsFile string
	InitOverride      string
	FirewallBackend   string
}

func DefaultPaths() TargetPaths {
	return TargetPaths{
		NowhereDir:        "/etc/nowhere",
		NowhereBin:        "/usr/local/bin/nowhere",
		SnellDir:          "/etc/snell",
		SnellBin:          "/usr/local/bin/snell-server",
		MaintDir:          "/etc/adam",
		UnitDir:           "/etc/systemd/system",
		ReservedPortsFile: "/etc/sysctl.d/99-adam-reserved-ports.conf",
	}
}

// ParseProfileFile strictly parses an adam apply profile without shell execution
// (accepting both KEY="VALUE" and safe unquoted KEY=VALUE, matching Bash _apply_parse_profile).
func ParseProfileFile(path string) (map[string]string, error) {
	return config.ParseSafeProfileFile(path, allowedProfileKeys)
}

// ParseProfileEnv collects allowed APPLY_* keys from process environment variables.
func ParseProfileEnv() (map[string]string, error) {
	kv := make(map[string]string)
	for k := range allowedProfileKeys {
		if v, ok := os.LookupEnv(k); ok {
			if !config.SafeProfileValue(v) {
				return nil, fmt.Errorf("forbidden character in env %s", k)
			}
			kv[k] = v
		}
	}
	return kv, nil
}

// Validate validates every field and internal/external port conflict before mutating disk.
func Validate(ctx context.Context, kv map[string]string, p TargetPaths) error {
	if lang := kv["APPLY_LANG"]; lang != "" && lang != "zh" && lang != "en" {
		return fmt.Errorf("invalid APPLY_LANG %q (expected zh or en)", lang)
	}
	for _, key := range []string{"APPLY_NOWHERE_ENABLE", "APPLY_SNELL_ENABLE", "APPLY_MAINT_WATCHDOG", "APPLY_MAINT_SCRIPT_AUTO", "APPLY_MAINT_DAILY_RESTART", "APPLY_FIREWALL_SYNC"} {
		if value := kv[key]; value != "" && value != "0" && value != "1" {
			return fmt.Errorf("%s must be 0 or 1", key)
		}
	}
	reg := p.portRegistry()
	check := func(port int, proto, component, process string) error {
		if owner, conflict := reg.CheckConflict(port, proto, component); conflict {
			return fmt.Errorf("port conflict: %d/%s owned by %s", port, proto, owner)
		}
		if p.RootPrefix != "" {
			return nil
		}
		owner, _ := reg.CheckConflict(port, proto, "")
		if owner != component {
			process = ""
		}
		used, err := ports.ListeningOther(ctx, port, proto, process)
		if err != nil {
			return err
		}
		if used {
			return fmt.Errorf("port conflict: %d/%s already listening", port, proto)
		}
		return nil
	}

	nwEnable := kv["APPLY_NOWHERE_ENABLE"] == "1"
	snEnable := kv["APPLY_SNELL_ENABLE"] == "1"
	nwPort := 443
	if nwEnable {
		role := def(kv["APPLY_NOWHERE_ROLE"], "portal")
		if role != "portal" {
			return fmt.Errorf("declarative Nowhere apply supports the portal role, use adam install-egress")
		}
		switch def(kv["APPLY_NOWHERE_OUT_TYPE"], "direct") {
		case "direct", "egress":
		default:
			return fmt.Errorf("APPLY_NOWHERE_OUT_TYPE must be direct or egress")
		}
		tlsMode := def(kv["APPLY_NOWHERE_TLS_MODE"], "1")
		if tlsMode != "1" && tlsMode != "2" {
			return fmt.Errorf("invalid APPLY_NOWHERE_TLS_MODE %q", tlsMode)
		}
		netMode := def(kv["APPLY_NOWHERE_NET"], "mix")
		if netMode != "mix" && netMode != "tcp" && netMode != "udp" {
			return fmt.Errorf("invalid APPLY_NOWHERE_NET %q", netMode)
		}
		morphVal := def(kv["APPLY_NOWHERE_MORPH"], "1")
		if morphVal != "0" && morphVal != "1" {
			return fmt.Errorf("invalid APPLY_NOWHERE_MORPH %q", morphVal)
		}
		morphGrade := def(kv["APPLY_NOWHERE_MORPH_GRADE"], "full")
		if morphGrade != "full" && morphGrade != "core" {
			return fmt.Errorf("invalid APPLY_NOWHERE_MORPH_GRADE %q", morphGrade)
		}
		morphCipher := def(kv["APPLY_NOWHERE_MORPH_CIPHER"], "chacha")
		if morphCipher != "chacha" && morphCipher != "aes" {
			return fmt.Errorf("invalid APPLY_NOWHERE_MORPH_CIPHER %q", morphCipher)
		}
		var err error
		nwPort, err = parsePort(def(kv["APPLY_NOWHERE_PORT"], "443"))
		if err != nil {
			return fmt.Errorf("invalid APPLY_NOWHERE_PORT: %w", err)
		}
		if key := kv["APPLY_NOWHERE_KEY"]; key != "" && !config.IsValidKey(key) {
			return fmt.Errorf("APPLY_NOWHERE_KEY must be 32 lowercase hex chars")
		}
		if pub := kv["APPLY_NOWHERE_PUBLIC_HOST"]; pub != "" && !config.IsSafeHost(pub) {
			return fmt.Errorf("invalid APPLY_NOWHERE_PUBLIC_HOST %q", pub)
		}
		if tlsMode == "2" {
			dom := kv["APPLY_NOWHERE_DOMAIN"]
			if !config.IsValidDomain(dom) {
				return fmt.Errorf("tls=2 requires valid APPLY_NOWHERE_DOMAIN")
			}
			method := def(kv["APPLY_NOWHERE_CERT_METHOD"], "manual")
			switch method {
			case "manual":
				leaf, err := cert.ParseLeafCert(kv["APPLY_NOWHERE_CRT"])
				if err != nil {
					return err
				}
				now := time.Now()
				if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) || leaf.VerifyHostname(dom) != nil {
					return fmt.Errorf("manual TLS requires a currently valid certificate for %s", dom)
				}
				if err := cert.KeyMatches(kv["APPLY_NOWHERE_CRT"], kv["APPLY_NOWHERE_KEY_PEM"]); err != nil {
					return fmt.Errorf("manual cert/key validation failed: %w", err)
				}
			case "letsencrypt-http", "cloudflare-dns", "letsencrypt-dns":
				if !config.IsValidEmail(kv["APPLY_NOWHERE_EMAIL"]) {
					return fmt.Errorf("ACME method %s requires valid APPLY_NOWHERE_EMAIL", method)
				}
				if method == "letsencrypt-dns" && !dnsPlugin.MatchString(kv["APPLY_NOWHERE_DNS_API"]) {
					return fmt.Errorf("APPLY_NOWHERE_DNS_API is required for letsencrypt-dns (for example, dns_cf)")
				}
			default:
				return fmt.Errorf("unsupported APPLY_NOWHERE_CERT_METHOD %q", method)
			}
		}
		if netMode == "mix" || netMode == "tcp" {
			if err := check(nwPort, "tcp", "nowhere", "nowhere"); err != nil {
				return err
			}
		}
		if netMode == "mix" || netMode == "udp" {
			if err := check(nwPort, "udp", "nowhere", "nowhere"); err != nil {
				return err
			}
		}
	}

	if snEnable {
		sp, err := parsePort(kv["APPLY_SNELL_PORT"])
		if err != nil {
			return fmt.Errorf("invalid APPLY_SNELL_PORT: %w", err)
		}
		sm := def(kv["APPLY_SNELL_MODE"], "default")
		if sm != "default" && sm != "unshaped" && sm != "unsafe-raw" {
			return fmt.Errorf("invalid APPLY_SNELL_MODE %q", sm)
		}
		if psk := kv["APPLY_SNELL_PSK"]; psk != "" && !profilePSK.MatchString(psk) {
			return fmt.Errorf("APPLY_SNELL_PSK must be 16–128 letters, digits, underscores or hyphens")
		}
		if !slices.Contains([]string{"", "default", "prefer-ipv4", "prefer-ipv6", "ipv4-only", "ipv6-only"}, kv["APPLY_SNELL_DNS_PREF"]) {
			return fmt.Errorf("invalid APPLY_SNELL_DNS_PREF")
		}
		if nwEnable && kv["APPLY_NOWHERE_NET"] != "udp" && sp == nwPort {
			return fmt.Errorf("internal profile conflict: Snell and Nowhere share port %d", sp)
		}
		if err := check(sp, "tcp", "snell", "snell-server"); err != nil {
			return err
		}
	}
	return nil
}

// Execute validates and applies a declarative profile (when dryRun is true, no files are written).
func Execute(ctx context.Context, runner execx.Runner, kv map[string]string, p TargetPaths, dryRun bool) ([]string, error) {
	if p.RootPrefix == "" && !dryRun {
		if os.Geteuid() != 0 {
			return nil, fmt.Errorf("live apply requires root")
		}
		lease, err := acquire(ctx)
		if err != nil {
			return nil, err
		}
		defer lease.Close()
	}
	if err := Validate(ctx, kv, p); err != nil {
		return nil, err
	}
	if p.RootPrefix == "" && kv["APPLY_NOWHERE_ENABLE"] == "1" && def(kv["APPLY_NOWHERE_PUBLIC_HOST"], kv["APPLY_NOWHERE_DOMAIN"]) == "" {
		host := netdl.PublicHost(ctx)
		if !config.IsSafeHost(host) {
			return nil, fmt.Errorf("could not determine a public host; specify APPLY_NOWHERE_PUBLIC_HOST")
		}
		kv["APPLY_NOWHERE_PUBLIC_HOST"] = host
	}
	var actions []string
	initB := service.DetectInit(p.InitOverride)
	if lang := kv["APPLY_LANG"]; lang != "" {
		actions = append(actions, fmt.Sprintf("lang=%s", lang))
	}
	if kv["APPLY_NOWHERE_ENABLE"] == "1" {
		actions = append(actions, fmt.Sprintf("nowhere role=%s tls=%s port=%s/%s morph=%s grade=%s cipher=%s",
			def(kv["APPLY_NOWHERE_ROLE"], "portal"),
			def(kv["APPLY_NOWHERE_TLS_MODE"], "1"),
			def(kv["APPLY_NOWHERE_PORT"], "443"),
			def(kv["APPLY_NOWHERE_NET"], "mix"),
			def(kv["APPLY_NOWHERE_MORPH"], "1"),
			def(kv["APPLY_NOWHERE_MORPH_GRADE"], "full"),
			def(kv["APPLY_NOWHERE_MORPH_CIPHER"], "chacha")))
	}
	if kv["APPLY_SNELL_ENABLE"] == "1" {
		actions = append(actions, fmt.Sprintf("snell port=%s/tcp mode=%s", kv["APPLY_SNELL_PORT"], def(kv["APPLY_SNELL_MODE"], "default")))
	}
	if kv["APPLY_FIREWALL_SYNC"] == "1" {
		actions = append(actions, fmt.Sprintf("ports-sync init=%s", initB))
	}
	if dryRun {
		return actions, nil
	}
	if p.RootPrefix == "" {
		return actions, live(ctx, service.Controller{Init: initB, Runner: runner}, p, kv)
	}
	return actions, stage(kv, p, initB)
}

func stage(kv map[string]string, p TargetPaths, initB string) error {
	if lang := kv["APPLY_LANG"]; lang != "" {
		if _, err := i18n.SetLang(filepath.Join(p.MaintDir, "lang"), lang); err != nil {
			return err
		}
	}

	if kv["APPLY_NOWHERE_ENABLE"] == "1" {
		values := portalValues(kv)
		if values["SHARED_KEY_VALUE"] == "" {
			old, err := config.ParseSafeEnvFile(filepath.Join(p.NowhereDir, "nowhere.env"), nil)
			if err == nil {
				values["SHARED_KEY_VALUE"] = old["SHARED_KEY_VALUE"]
				if !config.IsValidKey(values["SHARED_KEY_VALUE"]) {
					return fmt.Errorf("current Nowhere key is invalid, supply APPLY_NOWHERE_KEY explicitly")
				}
			} else if !os.IsNotExist(err) {
				return err
			}
		}
		if err := portal.Prepare(values); err != nil {
			return err
		}
		if values["TLS_MODE_VALUE"] == "2" {
			if values["CERT_METHOD_VALUE"] != "manual" {
				return fmt.Errorf("ACME issuance requires live apply")
			}
			values["CRT_RUNTIME_VALUE"] = filepath.Join(p.NowhereDir, "certs", "fullchain.pem")
			values["KEY_PEM_RUNTIME_VALUE"] = filepath.Join(p.NowhereDir, "certs", "privkey.pem")
			if _, err := cert.SyncCertCopy(values["CRT_VALUE"], values["KEY_PEM_VALUE"], values["CRT_RUNTIME_VALUE"], values["KEY_PEM_RUNTIME_VALUE"], "nowhere"); err != nil {
				return err
			}
		}
		uri, _, err := portal.BuildURL(values)
		if err != nil {
			return err
		}
		values["NOWHERE_PORTAL"] = uri
		if err := config.WriteSafeEnvAtomic(filepath.Join(p.NowhereDir, "nowhere.env"), values, 0o750, 0o600); err != nil {
			return err
		}
		if err := config.WriteAtomic(filepath.Join(p.NowhereDir, "role"), []byte("portal\n"), 0o640); err != nil {
			return err
		}
		if initB != "systemd" {
			return fmt.Errorf("staging a Nowhere service requires the systemd backend")
		}
		if _, err := service.InstallUnit(initB, p.UnitDir, service.UnitSpec{
			Name:         "nowhere",
			Description:  "Adam Nowhere Portal",
			ExecStart:    p.NowhereBin + " ${NOWHERE_PORTAL}",
			ReadWriteDir: p.NowhereDir,
			NetBindCap:   true,
			EnvFile:      filepath.Join(p.NowhereDir, "nowhere.env"),
		}); err != nil {
			return err
		}
	}

	if kv["APPLY_SNELL_ENABLE"] == "1" {
		psk := kv["APPLY_SNELL_PSK"]
		if psk == "" {
			var rnd [18]byte
			if _, err := rand.Read(rnd[:]); err != nil {
				return err
			}
			psk = hex.EncodeToString(rnd[:])
		}
		if err := os.MkdirAll(filepath.Join(p.SnellDir, "ports"), 0o750); err != nil {
			return err
		}
		snConf := filepath.Join(p.SnellDir, "snell-server.conf")
		body := fmt.Sprintf("[snell-server]\nlisten = 0.0.0.0:%s\npsk = %s\nmode = %s\ndns-ip-preference = %s\n",
			kv["APPLY_SNELL_PORT"], psk, def(kv["APPLY_SNELL_MODE"], "default"), def(kv["APPLY_SNELL_DNS_PREF"], "default"))
		if err := os.WriteFile(snConf, []byte(body), 0o640); err != nil {
			return err
		}
		if _, err := service.InstallUnit(initB, p.UnitDir, service.UnitSpec{
			Name:         "snell",
			Description:  "Snell Server v6",
			ExecStart:    fmt.Sprintf("%s -c %s", p.SnellBin, snConf),
			ReadWriteDir: p.SnellDir,
		}); err != nil {
			return err
		}
	}

	if kv["APPLY_MAINT_WATCHDOG"] != "" || kv["APPLY_MAINT_SCRIPT_AUTO"] != "" || kv["APPLY_MAINT_DAILY_RESTART"] != "" {
		mMap := map[string]string{
			"MAINT_WATCHDOG":          def(kv["APPLY_MAINT_WATCHDOG"], "1"),
			"MAINT_SCRIPT_AUTO":       def(kv["APPLY_MAINT_SCRIPT_AUTO"], "0"),
			"MAINT_SCRIPT_STRICT_SHA": "1",
			"MAINT_DAILY_RESTART":     def(kv["APPLY_MAINT_DAILY_RESTART"], "0"),
		}
		if err := config.WriteSafeEnvAtomic(filepath.Join(p.MaintDir, "maintain.env"), mMap, 0o755, 0o600); err != nil {
			return err
		}
	}

	if kv["APPLY_FIREWALL_SYNC"] == "1" {
		reg := p.portRegistry()
		if p.ReservedPortsFile != "" {
			if _, err := reg.WriteReservedPorts(p.ReservedPortsFile); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p TargetPaths) portRegistry() ports.Registry {
	paths := ports.Discover(context.Background(), p.RootPrefix)
	// Declarative apply also checks staged files whose unit is not installed yet.
	paths.NowhereEnv = filepath.Join(p.NowhereDir, "nowhere.env")
	paths.SnellConf = filepath.Join(p.SnellDir, "snell-server.conf")
	paths.SnellPortDir = filepath.Join(p.SnellDir, "ports")
	return ports.Collect(paths)
}

func def(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

func parsePort(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("port %q out of range 1-65535", s)
	}
	return n, nil
}
