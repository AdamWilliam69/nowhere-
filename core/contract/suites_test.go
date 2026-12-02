package contract

import "testing"

type contractCase struct {
	name string
	run  func(*testing.T, []string)
	args []string
}

var suites = []struct {
	name  string
	cases []contractCase
}{
	{"e2e_install_flows", []contractCase{
		{"nowhere-repair", contractNowhereRepair, []string{"/fixtures/adam-core"}},
		{"snell-cli", contractSnellCli, []string{"/fixtures/adam-core", "/fixtures/release-proxy"}},
		{"realm-cli", contractRealmCli, []string{"/fixtures/adam-core", "/fixtures/release-proxy"}},
		{"xray-forward", contractXrayForward, []string{"/fixtures/adam-core"}},
		{"proxy-cli", contractProxyCli, []string{"/fixtures/adam-core", "/fixtures/release-proxy"}},
	}},
	{"nowhere_audit_fixes", []contractCase{
		{"nowhere-cli", contractNowhereCli, []string{"/fixtures/adam-core", "/fixtures/release-proxy", "/fixtures/cert-fixture"}},
	}},
	{"nowhere_v350", []contractCase{
		{"nowhere-update", contractNowhereUpdate, []string{"/fixtures/adam-core", "/fixtures/release-proxy"}},
	}},
	{"r2_security", []contractCase{
		{"backup", contractBackup, []string{"/fixtures/adam-core"}},
		{"firewall", contractFirewall, []string{"/fixtures/adam-core"}},
		{"cert-registry", contractCertRegistry, []string{"/fixtures/adam-core", "/fixtures/cert-fixture"}},
	}},
	{"r3_bugfixes", []contractCase{
		{"tuning", contractTuning, []string{"/fixtures/adam-core", "/fixtures/release-proxy"}},
		{"proxy-updates", contractProxyUpdates, []string{"/fixtures/adam-core", "/fixtures/release-proxy"}},
		{"tunnel-repair", contractTunnelRepair, []string{"/fixtures/adam-core"}},
		{"realm-update", contractRealmUpdate, []string{"/fixtures/adam-core", "/fixtures/release-proxy"}},
	}},
	{"v85_regressions", []contractCase{
		{"ports", contractPorts, []string{"/fixtures/adam-core", "--container-live"}},
		{"maintenance-jobs", contractMaintenanceJobs, []string{"/fixtures/adam-core"}},
		{"xray-repair", contractXrayRepair, []string{"/fixtures/adam-core", "/fixtures/cert-fixture"}},
	}},
	{"v86_enhancements", []contractCase{
		{"transition", contractTransition, []string{"/fixtures/adam-core", "/fixtures/release-proxy", "/fixtures/transition", "/fixtures/legacy-manager"}},
		{"client-export", contractClientExport, []string{"/fixtures/adam-core"}},
		{"xray-cli", contractXrayCli, []string{"/fixtures/adam-core", "/fixtures/release-proxy"}},
		{"maintenance-alerts", contractMaintenanceAlerts, []string{"/fixtures/adam-core"}},
	}},
	{"v87_ux_fixes", []contractCase{
		{"routing", contractRouting, []string{"/fixtures/adam-core"}},
		{"maintenance-log", contractMaintenanceLog, []string{"/fixtures/adam-core"}},
		{"maintenance-settings", contractMaintenanceSettings, []string{"/fixtures/adam-core"}},
		{"caddy-repair", contractCaddyRepair, []string{"/fixtures/adam-core"}},
	}},
	{"v88_hardening", []contractCase{
		{"acme-renew", contractAcmeRenew, []string{"/fixtures/adam-core", "/fixtures/cert-fixture"}},
		{"fail2ban", contractFail2ban, []string{"/fixtures/adam-core"}},
		{"snell-repair", contractSnellRepair, []string{"/fixtures/adam-core"}},
		{"xray-update", contractXrayUpdate, []string{"/fixtures/adam-core", "/fixtures/release-proxy"}},
		{"live-restore", contractLiveRestore, []string{"/fixtures/adam-core"}},
	}},
	{"v90_subsystems", []contractCase{
		{"certs", contractCerts, []string{"/fixtures/adam-core", "/fixtures/cert-fixture"}},
		{"apply", contractApply, []string{"/fixtures/adam-core"}},
		{"apply-live", contractApplyLive, []string{"/fixtures/adam-core", "/fixtures/release-proxy", "/fixtures/cert-fixture"}},
		{"maintenance-timers", contractMaintenanceTimers, []string{"/fixtures/adam-core"}},
		{"maintenance-daily", contractMaintenanceDaily, []string{"/fixtures/adam-core", "/fixtures/cert-fixture"}},
		{"realm-repair", contractRealmRepair, []string{"/fixtures/adam-core"}},
		{"snell-update", contractSnellUpdate, []string{"/fixtures/adam-core", "/fixtures/release-proxy"}},
	}},
}
