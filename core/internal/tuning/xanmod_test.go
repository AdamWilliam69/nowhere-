package tuning

import (
	"slices"
	"testing"
)

func TestXanmodIndexUpdateScope(t *testing.T) {
	want := []string{"update", "-qq",
		"-o", "Dir::Etc::sourcelist=/etc/apt/sources.list.d/xanmod-release.list",
		"-o", "Dir::Etc::sourceparts=-",
		"-o", "APT::Get::List-Cleanup=0",
		"-o", "APT::Update::Error-Mode=any",
	}
	if got := xanmodIndexArgs(); !slices.Equal(got, want) {
		t.Fatalf("XanMod must refresh only its own index and fail on index errors: %q", got)
	}
}
