package config

import "testing"

func TestParseEnvStrictVsProfileUnquoted(t *testing.T) {
	unquoted := []byte("APPLY_LANG=en\nAPPLY_NOWHERE_PORT=443\nAPPLY_NOWHERE_DOMAIN=example.com\n")

	// Strict env parser (C1/C2 hardened for /etc/nowhere/nowhere.env) must still reject unquoted values.
	if _, err := ParseEnvBytes(unquoted, nil); err == nil {
		t.Fatalf("expected ParseEnvBytes to reject unquoted KEY=VAL")
	}

	// Profile parser (for adam apply) must accept safe unquoted KEY=VAL and quoted KEY="VAL".
	kv, err := ParseProfileBytes(unquoted, nil)
	if err != nil {
		t.Fatalf("expected ParseProfileBytes to accept safe unquoted KEY=VAL: %v", err)
	}
	if kv["APPLY_LANG"] != "en" || kv["APPLY_NOWHERE_PORT"] != "443" || kv["APPLY_NOWHERE_DOMAIN"] != "example.com" {
		t.Fatalf("unexpected parsed profile kv: %+v", kv)
	}

	mixed := []byte("APPLY_LANG=\"zh\"\nAPPLY_NOWHERE_MORPH=1\nAPPLY_NOWHERE_MORPH_GRADE=core\n")
	kv2, err := ParseProfileBytes(mixed, nil)
	if err != nil || kv2["APPLY_LANG"] != "zh" || kv2["APPLY_NOWHERE_MORPH_GRADE"] != "core" {
		t.Fatalf("mixed quoted/unquoted profile failed: %+v (%v)", kv2, err)
	}

	// Unsafe shell metacharacters must still be rejected in unquoted profile values.
	for _, bad := range []string{
		"APPLY_LANG=$(id)\n",
		"APPLY_LANG=en;id\n",
		"APPLY_LANG=en|id\n",
		"APPLY_LANG=`id`\n",
		"APPLY_LANG=en&id\n",
		"APPLY_LANG=en'x\n",
		"APPLY_LANG=en\"x\n",
		"APPLY_LANG=en\\x\n",
	} {
		if _, err := ParseProfileBytes([]byte(bad), nil); err == nil {
			t.Fatalf("expected ParseProfileBytes to reject %q", bad)
		}
	}
}

func TestProfileAndEnvironmentValueSafetyAgree(t *testing.T) {
	for _, value := range []string{"foo;bar", "foo|bar", "foo\tbar", "foo\\bar"} {
		if SafeProfileValue(value) {
			t.Fatalf("accepted profile value %q", value)
		}
		if _, err := ParseProfileBytes([]byte("APPLY_LANG=\""+value+"\"\n"), nil); err == nil {
			t.Fatalf("profile file accepted %q", value)
		}
	}
	values, err := ParseEnvBytes([]byte("PSK=\"literal\\$secret\"\n"), nil)
	if err != nil || values["PSK"] != "literal$secret" {
		t.Fatalf("persisted env = %v, %v", values, err)
	}
}
