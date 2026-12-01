package cert

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
)

// NowhereStatus reads the current Portal certificate or TLS pin and its source configuration.
func NowhereStatus(dir string, now time.Time) (CertStatus, map[string]string, bool) {
	values, err := config.ParseSafeEnvFile(filepath.Join(dir, "nowhere.env"), nil)
	role, _ := os.ReadFile(filepath.Join(dir, "role"))
	if err != nil || strings.TrimSpace(string(role)) == "egress" {
		return CertStatus{}, nil, false
	}
	return InspectStatus(
		"nowhere", values["DOMAIN_VALUE"], values["TLS_MODE_VALUE"],
		values["CERT_METHOD_VALUE"], values["CRT_VALUE"], values["CRT_RUNTIME_VALUE"],
		filepath.Join(dir, "tls-pin.txt"), now,
	), values, true
}

// ManagedStatus lists the registered Portal, Xray TLS and Caddy certificates.
func ManagedStatus(root, nowhereDir string, now time.Time) []CertStatus {
	report := make([]CertStatus, 0)
	if st, _, ok := NowhereStatus(nowhereDir, now); ok {
		report = append(report, st)
	}

	xrayDir := underRoot(root, "/etc/adam-xray")
	nodes, _ := os.ReadDir(filepath.Join(xrayDir, "nodes"))
	for _, entry := range nodes {
		name, ok := strings.CutSuffix(entry.Name(), ".env")
		if !ok || name == "" || !entry.Type().IsRegular() {
			continue
		}
		cfg, err := config.ParseSafeEnvFile(filepath.Join(xrayDir, "nodes", entry.Name()), nil)
		if err != nil || !(cfg["N_TYPE"] == "xhttp-tls" || (cfg["N_TYPE"] == "xhttp-cdn" && cfg["N_ORIGIN"] != "plain")) {
			continue
		}
		runtime := filepath.Join(xrayDir, "certs", name, "fullchain.pem")
		src, method := runtime, "self-signed"
		if source := cfg["N_CERT_SRC"]; filepath.IsAbs(source) {
			src, method = underRoot(root, source), "acme"
		}
		report = append(report, InspectStatus("xray:"+name, cfg["N_DOMAIN"], "2", method, src, runtime, "", now))
	}

	caddyDir := underRoot(root, "/var/lib/adam-caddy/certificates")
	_ = filepath.WalkDir(caddyDir, func(path string, entry fs.DirEntry, err error) error {
		if err == nil && entry.Type().IsRegular() && strings.HasSuffix(path, ".crt") {
			domain := filepath.Base(filepath.Dir(path))
			report = append(report, InspectStatus("caddy", domain, "2", "auto-https", path, path, "", now))
		}
		return nil
	})
	return report
}

func underRoot(root, path string) string {
	if root == "" || strings.HasPrefix(path, root+string(filepath.Separator)) {
		return path
	}
	return filepath.Join(root, path)
}

// NeedsAttention matches the certificate registry's check and expiry alert criteria.
func (st CertStatus) NeedsAttention(days int) bool {
	if st.TLSMode == "1" {
		return st.Fingerprint == ""
	}
	return st.SyncState != "ok" || st.Fingerprint == "" ||
		st.RuntimeDays < days || (st.SourceCert != "" && st.SourceDaysLeft < days)
}
