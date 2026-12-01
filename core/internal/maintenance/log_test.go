package maintenance

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAppendRotatesAndProtectsLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.log")
	var contents strings.Builder
	for i := range 500 {
		fmt.Fprintf(&contents, "%03d %s\n", i, strings.Repeat("x", 480))
	}
	if err := os.WriteFile(path, []byte(contents.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := AppendEvent(context.Background(), path, "first\nsecond", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	lines, err := Tail(path, 500)
	if err != nil || len(lines) != 400 {
		t.Fatalf("tail has %d lines: %v", len(lines), err)
	}
	if !strings.HasPrefix(lines[0], "101 ") || lines[399] != "2026-01-02 03:04:05 first second" {
		t.Fatalf("unexpected first and last lines %q and %q", lines[0], lines[399])
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("bad log permissions: %v, %v", info, err)
	}
}
