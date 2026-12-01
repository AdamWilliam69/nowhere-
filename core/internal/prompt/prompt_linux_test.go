package prompt

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestScriptedResponsesAndTerminalOnlySecret(t *testing.T) {
	var output bytes.Buffer
	ui := New(strings.NewReader("  answer  \r\nlast"), &output)
	if ui.IsTerminal() {
		t.Fatal("buffer reported as a terminal")
	}
	if _, err := ui.Secret("secret"); err == nil || output.Len() != 0 {
		t.Fatal("secret prompt should reject a non-terminal before reading or writing")
	}
	for _, want := range []string{"  answer  ", "last"} {
		got, err := ui.Line("> ")
		if err != nil || got != want {
			t.Fatalf("Line = %q, %v; want %q", got, err, want)
		}
	}
	if _, err := ui.Line(""); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF, got %v", err)
	}
	if got := output.String(); got != "> > " {
		t.Fatalf("prompt output = %q", got)
	}
}
