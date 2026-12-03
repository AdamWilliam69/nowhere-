package i18n

import (
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const DefaultLangFile = "/etc/adam/lang"

//go:embed en.tsv
var catalogTSV string

var enCatalog = sync.OnceValue(func() map[string]string {
	catalog, err := parseCatalog(catalogTSV)
	if err != nil {
		panic(err)
	}
	return catalog
})

func parseCatalog(tsv string) (map[string]string, error) {
	catalog := make(map[string]string)
	unescape := strings.NewReplacer(`\t`, "\t", `\n`, "\n", `\s`, " ", `\\`, `\`)
	lineNumber := 0
	for line := range strings.SplitSeq(tsv, "\n") {
		lineNumber++
		line = strings.TrimSuffix(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, translation, ok := strings.Cut(line, "\t")
		if !ok || key == "" || strings.Contains(translation, "\t") {
			return nil, fmt.Errorf("en.tsv:%d: expected two tab-separated fields", lineNumber)
		}
		key = unescape.Replace(key)
		if _, exists := catalog[key]; exists {
			return nil, fmt.Errorf("en.tsv:%d: duplicate key %q", lineNumber, key)
		}
		catalog[key] = unescape.Replace(translation)
	}
	return catalog, nil
}

// Localizer resolves localized messages for zh or en.
type Localizer struct {
	Lang string
}

// ResolveLang applies precedence: CLI flag > ADAM_LANG env > langFile > "zh".
func ResolveLang(cliFlag, envVal, langFile string) string {
	for _, cand := range []string{cliFlag, envVal} {
		if norm := normalize(cand); norm != "" {
			return norm
		}
	}
	if langFile != "" {
		if raw, err := os.ReadFile(langFile); err == nil {
			if norm := normalize(string(raw)); norm != "" {
				return norm
			}
		}
	}
	return "zh"
}

// SetLang persists zh or en to langFile atomically.
func SetLang(langFile, want string) (string, error) {
	norm := normalize(want)
	if norm == "" {
		return "", fmt.Errorf("invalid language %q (expected zh or en)", want)
	}
	if err := os.MkdirAll(filepath.Dir(langFile), 0o755); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(langFile), ".lang.*")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	if _, err := tmp.WriteString(norm + "\n"); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := os.Rename(tmpName, langFile); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	return norm, nil
}

// T translates a key to the active language.
func (l Localizer) T(key string) string {
	if l.Lang != "en" {
		return key
	}
	if v, ok := enCatalog()[key]; ok {
		return v
	}
	return key
}

func normalize(v string) string {
	s := strings.ToLower(strings.TrimSpace(v))
	if s == "zh" || s == "en" {
		return s
	}
	return ""
}
