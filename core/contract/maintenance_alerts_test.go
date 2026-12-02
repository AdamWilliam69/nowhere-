package contract

import (
	"testing"
)

func contractMaintenanceAlerts(t *testing.T, args []string) {
	f := newFixture(t)
	// An isolated certificate audit reports missing files without sending alerts.
	adam := argument(args, 0)
	root := t.TempDir()
	f.setenv("ADAM_ROOT_PREFIX", root)
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.mkdirAll(root + "/etc/adam-xray/nodes")
	f.write(root+"/etc/adam-xray/nodes/test.env", newlineLines("N_TYPE=\"xhttp-tls\"", "N_DOMAIN=\"xray.test\""))
	f.success(f.save(root+"/output", false, f.command(adam, "maintain", "cert-check")))
	f.success(f.grep("", "-q", "Certificate Runtime Copy Missing.*xray:test", root+"/output"))
	f.checkFile(root+"/var/log/adam-maintain.log", "-e", false)
}
