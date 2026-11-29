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
	"用法":        "Usage",
	"命令":        "command",
	"全局选项:":     "Global options:",
	"命令:":       "Commands:",
	"当前语言:":     "Current language:",
	"语言已切换为":    "Language switched to",
	"系统环境与能力检测": "System Environment & Capabilities",
	"声明式配置应用":   "Declarative configuration apply",
	"预演校验通过（未做任何修改）":          "Dry-run validation passed (no changes made)",
	"声明式配置全部应用完成":             "All declarative configurations applied",
	"当前未登记 Nowhere 受管 TLS 证书": "No Nowhere managed TLS certificate registered",
	"当前没有已登记的受管 TLS 证书":       "No managed TLS certificates registered",
	"Nowhere 受管 TLS 证书状态正常":   "Nowhere managed TLS certificate is healthy",
	"全部受管 TLS 证书状态正常":         "All managed TLS certificates are healthy",
	"端口可用，无冲突:":               "Port available, no conflict:",
	"备份归档安全校验通过":              "Backup archive security validation passed",
	"恢复完成":                    "Restore complete",
	"备份完成":                    "Backup complete",
	"一键诊断":                    "One-Click Diagnostics",
	"未知命令:":                   "Unknown command:",
	"定时任务:":                   "Timers:",
	"服务状态:":                   "Services:",
	"权限告警项:":                  "Permission issues:",
	"指定本次运行界面语言（zh 或 en）":     "Override UI language for this run (zh or en)",
	"自动确认非高风险交互提示":            "Auto-confirm non-dangerous prompts",
	"以非交互模式运行":                "Run without interactive prompts",
	"打印 adam-core 版本号":        "Print adam-core version",
	"打开交互式主菜单（直接输入 adam 也可打开；委派给 Bash 管理脚本）":                                                            "Open interactive menu (also bare 'adam'; delegates to Bash manager)",
	"检测发行版、init 后端、防火墙与内核能力":                                                                            "Detect distro, init, firewall & kernel capabilities",
	"检查/同步 Nowhere 证书（仅限 Nowhere；ACME 签发续期及 Caddy/Xray 走 Bash 版）":                                       "Inspect/sync Nowhere certs only (ACME issue/renew & Caddy/Xray use Bash manager)",
	"查看 Nowhere tls=1/tls=2 证书状态（ACME 续期走 Bash 版）":                                                      "Inspect Nowhere tls=1/tls=2 cert status (ACME renew uses Bash manager)",
	"统一 TCP/UDP 端口注册表（ports sync 委派给 Bash 版）":                                                           "Unified TCP/UDP port registry ('ports sync' delegates to Bash manager)",
	"声明式无头部署（支持 KEY=VAL 或 KEY=\"VAL\" 配置档）":                                                             "Declarative headless deployment (accepts KEY=VAL or KEY=\"VAL\" profiles)",
	"系统、服务与权限一键诊断":                                                                                      "System, service & permission diagnostics",
	"C1/C2 加固归档安全校验与恢复":                                                                                 "C1/C2 hardened archive validation & restore",
	"纯 Go 加密已有 .tgz（不带 --in/--out 时委派给 Bash 创建备份）":                                                      "Encrypt an existing .tgz (without --in/--out delegates to Bash full backup)",
	"查看或切换持久化界面语言":                                                                                      "Show or switch persisted UI language",
	"生成 32 位十六进制 Nowhere v3 共享密钥":                                                                       "Generate CSPRNG 32-hex Nowhere v3 shared key",
	"其他交互向导、协议子命令（status/config/migrate-tls2 等）及快捷命令（zt/pz/cxpz/cq）均自动委派给 Bash 管理脚本。":                   "Other interactive wizards, protocol commands (status/config/migrate-tls2, etc.), and shortcuts (zt/pz/cxpz/cq) automatically delegate to the Bash manager.",
	"说明：32 位小写十六进制 Nowhere v3 (NW3) 共享密钥（16 字节 CSPRNG），Portal / Vector / Egress / Anywhere 四端须填完全相同的值。": "Note: 32-char lowercase hex Nowhere v3 (NW3) shared key (16-byte CSPRNG); Portal, Vector, Egress, and Anywhere must all use the exact same key.",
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
