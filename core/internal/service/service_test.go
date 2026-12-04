package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/siyep/nowhere-/core/internal/execx"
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

func TestMain(m *testing.M) {
	name := filepath.Base(os.Args[0])
	switch name {
	case "managed-test-daemon", "unrelated-test-daemon":
		fmt.Println("ready")
		time.Sleep(time.Minute)
		os.Exit(0)
	case "systemctl", "rc-service", "rc-update", "dnf", "rpm":
		log, err := os.OpenFile(os.Getenv("MOCK_COMMAND_LOG"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		_, err = fmt.Fprintln(log, name, strings.Join(os.Args[1:], " "))
		if err := errors.Join(err, log.Close()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if os.Getenv("MOCK_RC_STOP_FAILURE") == "1" {
			if name == "rc-service" && len(os.Args) == 3 && os.Args[2] == "stop" {
				fmt.Fprintln(os.Stderr, "No launcher found running")
				os.Exit(1)
			}
			if name == "rc-update" && len(os.Args) > 1 && os.Args[1] == "show" {
				fmt.Println("managed-test-unit | default")
			}
		}
		if name == "rpm" {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestServiceControlUsesFixedArguments(t *testing.T) {
	dir := t.TempDir()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"systemctl", "rc-service", "rc-update", "dnf", "rpm"} {
		if err := os.Symlink(executable, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	logPath := filepath.Join(dir, "calls")
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("MOCK_COMMAND_LOG", logPath)
	ctx := context.Background()
	systemd := Controller{Init: "systemd"}
	openrc := Controller{Init: "openrc"}
	if err := systemd.Control(ctx, "restart", "nowhere"); err != nil {
		t.Fatal(err)
	}
	if err := openrc.Control(ctx, "enable", "snell"); err != nil {
		t.Fatal(err)
	}
	if err := openrc.Control(ctx, "restart", "snell"); err != nil {
		t.Fatal(err)
	}
	if err := systemd.Control(ctx, "start", "--bad"); err == nil {
		t.Fatal("accepted option as service name")
	}
	if err := EnsureEPEL(ctx, "rhel", "dnf", execx.Runner{}); err != nil {
		t.Fatal(err)
	}
	log, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	const want = "systemctl restart -- nowhere\nrc-update add snell default\nrc-service snell restart\nrpm -q epel-release\ndnf install -y -q epel-release\n"
	if string(log) != want {
		t.Fatalf("tool calls = %q, want %q", log, want)
	}
}

func TestRestartFailureRestoresExistingBinary(t *testing.T) {
	dir := t.TempDir()
	target, candidate, backup := filepath.Join(dir, "target"), filepath.Join(dir, "new"), filepath.Join(dir, "previous")
	for path, version := range map[string]string{target: "working", candidate: "candidate"} {
		if err := os.WriteFile(path, []byte(version), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fail := errors.New("test restart failure")
	count := 0
	err := UpgradeBinary(target, candidate, backup, func() error {
		count++
		if count == 1 {
			return fail
		}
		return nil
	}, nil)
	if !errors.Is(err, fail) || count != 2 {
		t.Fatalf("restart attempts = %d, error = %v", count, err)
	}
	if data, err := os.ReadFile(target); err != nil || string(data) != "working" {
		t.Fatalf("previous binary was not restored: %q, %v", data, err)
	}
}
