package i18n

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const DefaultLangFile = "/etc/adam/lang"

// Catalog stores bilingual UI strings keyed by Simplified Chinese source text.
var enCatalog = map[string]string{
	"用法":               "Usage",
	"全局选项:":            "Global options:",
	"当前语言:":            "Current language:",
	"语言已切换为":           "Language switched to",
	"系统环境与能力检测":        "System Environment & Capabilities",
	"声明式配置应用":          "Declarative configuration apply",
	"预演校验通过（未做任何修改）":   "Dry-run validation passed (no changes made)",
	"声明式配置全部应用完成":      "All declarative configurations applied",
	"当前没有已登记的受管 TLS 证书": "No managed TLS certificates registered",
	"全部受管 TLS 证书状态正常":  "All managed TLS certificates are healthy",
	"端口可用，无冲突:":        "Port available, no conflict:",
	"备份归档安全校验通过":       "Backup archive security validation passed",
	"恢复完成":             "Restore complete",
	"备份完成":             "Backup complete",
	"一键诊断":             "One-Click Diagnostics",
	"未知命令:":            "Unknown command:",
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
	if v, ok := enCatalog[key]; ok {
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
