package realm

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/siyep/nowhere-/core/internal/netdl"
)

func TestRealmVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "realm")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nprintf '%s\\n' \"$REALM_VERSION_OUTPUT\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	want, err := netdl.ParseVersion("v2.9.6")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ name, output string }{
		{"upstream", "Realm 2.9.6 [brutal][batched-udp][proxy][balance][transport][multi-thread]"},
		{"legacy", "realm 2.9.6"},
		{"bare", "v2.9.6"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Setenv("REALM_VERSION_OUTPUT", test.output)
			got, err := realmVersion(context.Background(), path)
			if err != nil || got.Compare(want) != 0 {
				t.Fatalf("realmVersion returned %v, %v, want %v", got, err, want)
			}
		})
	}
}
