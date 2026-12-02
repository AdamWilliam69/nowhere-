package doctor

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/service"
)

type TimersReport struct {
	Watchdog string `json:"watchdog"`
	Maintain string `json:"maintain"`
}

type NowhereServiceReport struct {
	Installed bool   `json:"installed"`
	Role      string `json:"role"`
	State     string `json:"state"`
}

type BasicServiceReport struct {
	Installed bool   `json:"installed"`
	State     string `json:"state"`
}

type XrayServiceReport struct {
	Installed bool   `json:"installed"`
	Nodes     int    `json:"nodes"`
	State     string `json:"state"`
}

type ServicesReport struct {
	Nowhere     NowhereServiceReport `json:"nowhere"`
	Snell       BasicServiceReport   `json:"snell"`
	Xray        XrayServiceReport    `json:"xray"`
	Realm       BasicServiceReport   `json:"realm"`
	Caddy       BasicServiceReport   `json:"caddy"`
	Cloudflared BasicServiceReport   `json:"cloudflared"`
}

// Report matches the exact JSON schema produced by Bash _doctor_json().
type Report struct {
	ScriptVersion   string              `json:"script_version"`
	TargetNWVersion string              `json:"target_nw_version"`
	Hostname        string              `json:"hostname"`
	Lang            string              `json:"lang"`
	NTPSync         string              `json:"ntp_sync"`
	DiskAvailMB     uint64              `json:"disk_avail_mb"`
	Firewall        string              `json:"firewall"`
	Timers          TimersReport        `json:"timers"`
	Services        ServicesReport      `json:"services"`
	PermIssueCount  int                 `json:"perm_issue_count"`
	PermIssues      []string            `json:"perm_issues"`
	Listeners       []ports.Reservation `json:"-"`
}

type Options struct {
	CoreVersion      string
	TargetNWVersion  string
	Lang             string
	RootPrefix       string
	InspectListeners bool
}

// Collect gathers host diagnostics in pure Go without crashing in containers or non-systemd VMs.
func Collect(opts Options) Report {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "unknown"
	}
	if idx := strings.IndexByte(host, '.'); idx > 0 {
		host = host[:idx]
	}
	prefix := opts.RootPrefix
	p := func(abs string) string {
		if prefix == "" {
			return abs
		}
		return filepath.Join(prefix, strings.TrimPrefix(abs, "/"))
	}

	nwInstalled := isExec(p("/usr/local/bin/nowhere"))
	snInstalled := isExec(p("/usr/local/bin/snell-server"))
	xrInstalled := isExec(p("/opt/adam-xray/xray"))
	rmInstalled := isExec(p("/usr/local/bin/realm"))
	cdInstalled := isExec(p("/usr/local/bin/caddy"))
	cfInstalled := isExec(p("/usr/local/bin/cloudflared"))

	role := "none"
	if nwInstalled || fileExists(p("/etc/systemd/system/nowhere.service")) {
		if raw, err := os.ReadFile(p("/etc/nowhere/role")); err == nil {
			r := strings.TrimSpace(string(raw))
			if r == "portal" || r == "egress" {
				role = r
			}
		} else if fileExists(p("/etc/nowhere/nowhere.env")) {
			role = "portal"
		}
	}

	xrNodes := 0
	if matches, err := filepath.Glob(p("/etc/adam-xray/nodes/*.env")); err == nil {
		xrNodes = len(matches)
	}

	permIssues := permissionIssues(p)

	initB := service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE"))
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	control := service.Controller{Init: initB}
	state := func(unit string, installed bool) string {
		if prefix == "" && initB != "none" && control.Control(ctx, "is-active", unit) == nil {
			return "active"
		}
		if fileExists(p("/etc/systemd/system/"+unit+".service")) || fileExists(p("/etc/init.d/"+unit)) {
			return "inactive"
		}
		if installed {
			return "unconfigured"
		}
		return "not-installed"
	}
	wdSt, mtSt := "inactive", "inactive"
	if initB == "systemd" {
		if control.Control(ctx, "is-active", "adam-watchdog.timer") == nil {
			wdSt = "active"
		}
		if control.Control(ctx, "is-active", "adam-maintain.timer") == nil {
			mtSt = "active"
		}
	} else if fileExists(p("/etc/cron.d/adam-maintain")) {
		wdSt, mtSt = "cron", "cron"
	}
	report := Report{
		ScriptVersion:   opts.CoreVersion,
		TargetNWVersion: opts.TargetNWVersion,
		Hostname:        host,
		Lang:            opts.Lang,
		NTPSync:         detectNTP(ctx),
		DiskAvailMB:     diskAvailMB("/"),
		Firewall:        detectFirewallState(ctx),
		Timers: TimersReport{
			Watchdog: wdSt,
			Maintain: mtSt,
		},
		Services: ServicesReport{
			Nowhere:     NowhereServiceReport{Installed: nwInstalled, Role: role, State: state("nowhere", nwInstalled)},
			Snell:       BasicServiceReport{Installed: snInstalled, State: state("snell", snInstalled)},
			Xray:        XrayServiceReport{Installed: xrInstalled, Nodes: xrNodes, State: state("adam-xray", xrInstalled)},
			Realm:       BasicServiceReport{Installed: rmInstalled, State: state("adam-realm", rmInstalled)},
			Caddy:       BasicServiceReport{Installed: cdInstalled, State: state("adam-caddy", cdInstalled)},
			Cloudflared: BasicServiceReport{Installed: cfInstalled, State: state("adam-cloudflared", cfInstalled)},
		},
		PermIssueCount: len(permIssues),
		PermIssues:     permIssues,
	}
	if opts.InspectListeners {
		report.Listeners = managedListeners(prefix)
	}
	return report
}

func managedListeners(root string) []ports.Reservation {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	registry := ports.CollectListeners(ports.Discover(ctx, root))
	var listeners []ports.Reservation
	for _, entry := range registry.Entries {
		if ctx.Err() != nil {
			break
		}
		if entry.Service == "ssh" {
			continue
		}
		if listening, _ := ports.Listening(ctx, root, entry.Port, entry.Proto); listening {
			listeners = append(listeners, entry)
		}
	}
	return listeners
}

func (r Report) ToJSON() (string, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

func isExec(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && !fi.IsDir() && (fi.Mode()&0o111) != 0
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func permissionIssues(rooted func(string) string) []string {
	const caddyData = "/var/lib/adam-caddy"
	scopes := []struct {
		mask  os.FileMode
		paths []string
	}{
		{0o077, []string{
			"/etc/nowhere/nowhere.env", "/etc/nowhere/egress.env", "/etc/nowhere/tls-pin.txt",
			"/etc/nowhere/config.txt", "/etc/nowhere/egress-config.txt", "/etc/nowhere/.install-draft.env",
			"/etc/nowhere/.service.env", "/etc/snell/adam-snell.env", "/etc/adam-xray/nodes",
			"/etc/adam-xray/forward", "/etc/adam-xray/adam-xray.env", "/etc/adam-realm/rules",
			caddyData, "/etc/adam-caddy/adam-caddy.env", "/etc/adam-cloudflared",
			"/etc/adam-cloudflared/tunnel.env", "/etc/adam/maintain.env", "/etc/adam/notify.env",
			"/var/log/adam-maintain.log", "/etc/cloudflare/credentials.ini",
			"/etc/adam-xray/nodes/*.env", "/etc/adam-xray/forward/*.env",
			"/etc/adam-realm/rules/*.env", "/etc/adam-caddy/sites/*.env",
		}},
		{0o027, []string{
			"/etc/nowhere", "/etc/nowhere/certs", "/etc/snell", "/etc/snell/snell-server.conf",
			"/etc/snell/ports", "/etc/adam-xray", "/etc/adam-xray/conf.d", "/etc/adam-xray/certs",
			"/etc/adam-realm", "/etc/adam-realm/conf.d", "/etc/adam-caddy", "/etc/adam-caddy/sites",
			"/etc/adam-caddy/Caddyfile", "/etc/snell/ports/*.conf", "/etc/nowhere/certs/*.pem",
			"/etc/nowhere/certs/active/*.pem",
		}},
	}
	issues := make([]string, 0)
	for _, scope := range scopes {
		for _, path := range scope.paths {
			paths := []string{rooted(path)}
			if strings.Contains(path, "*") {
				paths, _ = filepath.Glob(paths[0])
			}
			for _, name := range paths {
				if !permOK(name, scope.mask, path != caddyData) {
					issues = append(issues, name)
				}
			}
		}
	}
	return issues
}

func permOK(path string, forbidMask os.FileMode, rootOwned bool) bool {
	fi, err := os.Lstat(path)
	if err != nil {
		return true // absent file has no permission violation
	}
	const unsafeModes = os.ModeSymlink | os.ModeSetuid | os.ModeSetgid | os.ModeSticky
	if fi.Mode()&(unsafeModes|forbidMask) != 0 {
		return false
	}
	return !rootOwned || os.Geteuid() != 0 || fi.Sys().(*syscall.Stat_t).Uid == 0
}

func diskAvailMB(path string) uint64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0
	}
	return (st.Bavail * uint64(st.Bsize)) / (1024 * 1024)
}

func detectNTP(ctx context.Context) string {
	if _, err := exec.LookPath("timedatectl"); err == nil {
		if out, err := (execx.Runner{}).Output(ctx, "timedatectl", "show", "-p", "NTPSynchronized", "--value"); err == nil {
			v := strings.TrimSpace(string(out))
			if v == "yes" {
				return "synced"
			}
			if v == "no" {
				return "unsynced"
			}
		}
	}
	return "unknown"
}

func detectFirewallState(ctx context.Context) string {
	if _, err := exec.LookPath("ufw"); err == nil {
		runner := execx.Runner{Env: []string{"LC_ALL=C"}}
		if out, err := runner.Output(ctx, "ufw", "status"); err == nil {
			fields := strings.Fields(strings.Split(string(out), "\n")[0])
			if len(fields) >= 2 {
				return fields[1]
			}
		}
		return "unknown"
	}
	if _, err := exec.LookPath("firewall-cmd"); err == nil {
		if (execx.Runner{}).Run(ctx, "firewall-cmd", "--state") == nil {
			return "firewalld-active"
		}
		return "firewalld-inactive"
	}
	return "not-installed"
}
