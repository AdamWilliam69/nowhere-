package ports

import (
	"slices"
	"testing"
)

// TestParseUFWAddedApostropheComment is the regression test for the UFW
// single-quote fix (5dec9c1): a comment containing an apostrophe must not
// lose the rule. UFW prints the comment verbatim inside single quotes,
// so the tokenizer stops at the comment keyword and the rule is parsed
// as if the comment were absent.
func TestParseUFWAddedApostropheComment(t *testing.T) {
	got := parseUFWAdded("ufw limit log 2022/tcp comment 'operator's primary SSH port'")
	want := []ufwRule{{target: "2022", proto: "tcp"}}
	if !slices.Equal(got, want) {
		t.Fatalf("parseUFWAdded(apostrophe comment) = %#v, want %#v", got, want)
	}
	if !got[0].allows(2022, "tcp") {
		t.Fatal("apostrophe rule does not allow port 2022/tcp")
	}
	if got[0].allows(2022, "udp") {
		t.Fatal("apostrophe rule wrongly allows port 2022/udp")
	}
}

func TestParseUFWAddedForms(t *testing.T) {
	output := `Status: active
To                         Action      From
--                         ------      ----
ufw allow 22/tcp
ufw allow in on eth0 to any port 22 proto tcp
ufw allow from 10.0.0.0/8 to any port 22 proto tcp
ufw deny 22/tcp
ufw allow from any to any port 443 proto tcp
`
	got := parseUFWAdded(output)
	want := []ufwRule{{target: "22", proto: "tcp"}, {target: "443", proto: "tcp"}}
	if !slices.Equal(got, want) {
		t.Fatalf("parseUFWAdded(forms) = %#v, want %#v", got, want)
	}
}

func TestUFWWords(t *testing.T) {
	cases := []struct {
		line string
		want []string
	}{
		{"ufw allow 22/tcp", []string{"ufw", "allow", "22/tcp"}},
		{`ufw allow "22/tcp"`, []string{"ufw", "allow", "22/tcp"}},
		{"ufw limit log 2022/tcp comment 'operator's primary SSH port'", []string{"ufw", "limit", "log", "2022/tcp"}},
		{"ufw allow 22/tcp comment 'unclosed", []string{"ufw", "allow", "22/tcp"}},
		{"ufw allow '22/tcp", nil},
	}
	for _, tc := range cases {
		if got := ufwWords(tc.line); !slices.Equal(got, tc.want) {
			t.Errorf("ufwWords(%q) = %#v, want %#v", tc.line, got, tc.want)
		}
	}
}
