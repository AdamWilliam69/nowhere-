package contract

import (
	"testing"
)

func contractCertRegistry(t *testing.T, args []string) {
	f := newFixture(t)
	// Verify multi-service certificate discovery using generated certificate fixtures.
	adam := argument(args, 0)
	fixture := argument(args, 1)
	root := t.TempDir()
	f.setenv("ADAM_ROOT_PREFIX", root)
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("ADAM_NOWHERE_DIR", root+"/etc/nowhere")
	xray := root + "/etc/adam-xray"
	caddy := root + "/var/lib/adam-caddy/certificates/local/site.test"
	f.mkdirAll(xray+"/nodes", xray+"/certs/web", caddy)
	f.write(xray+"/nodes/web.env", newlineLines("N_TYPE=\"xhttp-tls\"", "N_DOMAIN=\"xray.test\""))
	f.write(xray+"/nodes/plain.env", newlineLines("N_TYPE=\"xhttp-cdn\"", "N_ORIGIN=\"plain\""))
	f.copy(fixture+"/fullchain.pem", xray+"/certs/web/fullchain.pem")
	f.copy(fixture+"/fullchain.pem", caddy+"/site.test.crt")
	f.success(f.save(root+"/output", false, f.command(adam, "certs", "list", "--json")))
	f.success(f.grep("", "-q", "\"service\": \"xray:web\"", root+"/output"))
	f.success(f.grep("", "-q", "\"service\": \"caddy\"", root+"/output"))
	f.reject(f.grep("", "-q", "xray:plain", root+"/output"), "plain origin appeared in TLS certificate inventory")
	f.success(f.command(adam, "certs", "check", "14"))
	f.reject(f.command(adam, "certs", "check", "150"), "certificate expiry threshold was ignored")
	f.remove(xray + "/certs/web/fullchain.pem")
	f.reject(f.save(root+"/output", false, f.command(adam, "certs", "check", "--json")), "missing Xray certificate was not reported")
	f.success(f.grep("", "-q", "\"sync_state\": \"runtime-missing\"", root+"/output"))
}
