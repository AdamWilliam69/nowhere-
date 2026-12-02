package contract

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func contractMaintenanceLog(t *testing.T, args []string) {
	f := newFixture(t)
	// Run against adam-core in a disposable container with a mock journal.
	adam := argument(args, 0)
	tmp := t.TempDir()
	f.setenv("ADAM_LANG", "en")
	f.setenv("ADAM_LEGACY_SCRIPT", "/nonexistent")
	f.setenv("JOURNAL_CALLS", tmp+"/calls")
	f.unsetenv("ADAM_ROOT_PREFIX")
	f.unsetenv("ADAM_ASSUME_YES")
	f.unsetenv("ADAM_NON_INTERACTIVE")
	f.mkdirAll(tmp+"/bin", "/var/log")
	f.setenv("PATH", tmp+"/bin:"+os.Getenv("PATH"))
	f.stub(tmp+"/bin/journalctl", "maintenance-log-journalctl")
	f.executable(tmp + "/bin/journalctl")
	var entries strings.Builder
	for i := 1; i <= 35; i++ {
		fmt.Fprintf(&entries, "event %d\n", i)
	}
	f.write("/var/log/adam-maintain.log", entries.String())
	f.success(f.save(tmp+"/results", false, f.command(adam, "maintain-log")))
	f.success(f.grep("", "-Fxq", "event 6", tmp+"/results"))
	f.success(f.grep("", "-Fxq", "event 35", tmp+"/results"))
	f.success(f.grep("", "-Fxq", "last daily output", tmp+"/results"))
	f.reject(f.grep("", "-Fxq", "event 5", tmp+"/results"), "maintenance log displayed more than 30 entries")
	f.success(f.save(tmp+"/results", false, f.command(adam, "--non-interactive", "log-cleanup")))
	f.reject(f.grep("", "-Fxqe", "--vacuum-size=200M", os.Getenv("JOURNAL_CALLS")), "journal vacuum ran without confirmation")
	f.success(f.save(tmp+"/results", false, f.command(adam, "--yes", "log-cleanup")))
	f.success(f.grep("", "-Fxqe", "--vacuum-size=200M", os.Getenv("JOURNAL_CALLS")))
	if !f.grep("", "-q", "Log cleanup", tmp+"/results").ok() {
		f.success(f.grep("", "-iq", "cleanup complete", tmp+"/results"))
	}
}

func stubMaintenanceLogJournalctl(f *fixture, program string, args []string) int {
	f.append(os.Getenv("JOURNAL_CALLS"), newlineLines(strings.Join(args, " ")))
	switch subject := strings.Join(args, " "); {
	case subject == "-u adam-maintain --no-pager -n 20 -o cat":
		f.success(output("last daily output\n"))
	}
	return 0
}

func init() {
	stubHandlers["maintenance-log-journalctl"] = stubMaintenanceLogJournalctl
}
