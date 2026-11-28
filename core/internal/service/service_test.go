package service

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDistroInitUnitsAndRollback(t *testing.T) {
	dir := t.TempDir()
	rhelOS := filepath.Join(dir, "os-rhel")
	_ = os.WriteFile(rhelOS, []byte("ID=rocky\nID_LIKE=\"rhel centos fedora\"\n"), 0o644)
	if got := DetectDistro(rhelOS); got != "rhel" {
		t.Fatalf("expected rhel, got %q", got)
	}
	caps := DetectCapabilities(rhelOS, "none")
	if err := RequireCapability(caps, "xanmod"); err == nil {
		t.Fatalf("expected xanmod gated on rhel")
	}
	if err := RequireCapability(caps, "init"); err == nil {
		t.Fatalf("expected init gated when none")
	}

	// Systemd unit sandbox directives
	sdUnit, err := InstallUnit("systemd", filepath.Join(dir, "systemd"), UnitSpec{
		Name: "nowhere", Description: "Nowhere", ExecStart: "/usr/local/bin/nowhere", NetBindCap: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	rawSD, _ := os.ReadFile(sdUnit)
	for _, want := range []string{"NoNewPrivileges=true", "ProtectSystem=strict", "RestrictSUIDSGID=true", "AmbientCapabilities=CAP_NET_BIND_SERVICE"} {
		if !strings.Contains(string(rawSD), want) {
			t.Fatalf("missing directive %q in systemd unit", want)
		}
	}

	// OpenRC init script
	orcUnit, err := InstallUnit("openrc", filepath.Join(dir, "openrc"), UnitSpec{
		Name: "snell", Description: "Snell", ExecStart: "/usr/local/bin/snell-server -c /etc/snell/snell.conf",
	})
	if err != nil {
		t.Fatal(err)
	}
	rawORC, _ := os.ReadFile(orcUnit)
	if !strings.HasPrefix(string(rawORC), "#!/sbin/openrc-run\n") {
		t.Fatalf("expected openrc-run shebang")
	}

	// Atomic upgrade + automatic rollback on health failure
	tgt := filepath.Join(dir, "app")
	newB := filepath.Join(dir, "app.new")
	bak := filepath.Join(dir, "app.previous")
	_ = os.WriteFile(tgt, []byte("V1_GOOD"), 0o755)
	_ = os.WriteFile(newB, []byte("V2_BAD"), 0o755)
	err = UpgradeBinary(tgt, newB, bak, nil, func() error {
		b, _ := os.ReadFile(tgt)
		if string(b) != "V1_GOOD" {
			return errors.New("unhealthy")
		}
		return nil
	})
	if err == nil {
		t.Fatalf("expected upgrade failure + rollback")
	}
	got, _ := os.ReadFile(tgt)
	if string(got) != "V1_GOOD" {
		t.Fatalf("expected rollback to V1_GOOD, got %q", got)
	}
}
