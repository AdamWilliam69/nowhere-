package i18n

import "testing"

func TestEmbeddedCatalog(t *testing.T) {
	catalog, err := parseCatalog(catalogTSV)
	if err != nil {
		t.Fatal(err)
	}
	if len(catalog) < 2498 {
		t.Fatalf("catalog has %d entries", len(catalog))
	}
	for key, want := range map[string]string{
		"请选择操作":                          "Choose an action",
		"当前语言:":                          "Current language:",
		"发布通道 [stable/prerelease/pin]: ": "Release channel [stable/prerelease/pin]: ",
		"未登记的测试条目":                       "未登记的测试条目",
	} {
		if got := (Localizer{Lang: "en"}).T(key); got != want {
			t.Errorf("English %q = %q, want %q", key, got, want)
		}
		if got := (Localizer{Lang: "zh"}).T(key); got != key {
			t.Errorf("Chinese %q = %q", key, got)
		}
	}
}

func TestCatalogEscapesAndDuplicates(t *testing.T) {
	catalog, err := parseCatalog("key\t" + `Line 1\nTab\tLiteral \\nUnknown \d` + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := catalog["key"]; got != "Line 1\nTab\tLiteral \\nUnknown \\d" {
		t.Errorf("decoded translation = %q", got)
	}
	if _, err := parseCatalog("x\tone\nx\ttwo"); err == nil {
		t.Fatal("catalog accepted duplicate keys")
	}
}
