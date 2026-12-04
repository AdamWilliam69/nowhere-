package portal

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/siyep/nowhere-/core/internal/config"
)

const DraftPath = "/etc/nowhere/.install-draft.env"

func ReadDraft() (map[string]string, error) {
	draft, err := config.ParseSafeEnvFile(DraftPath, nil)
	if err != nil {
		return nil, err
	}
	values := make(map[string]string, len(draft))
	for key, value := range draft {
		if strings.HasSuffix(key, "_VALUE") {
			values[key] = value
			continue
		}
		if key == "EMAIL" {
			key = "CERT_EMAIL"
		}
		if _, exists := draft[key+"_VALUE"]; !exists {
			values[key+"_VALUE"] = value
		}
	}
	return values, nil
}

func SaveDraft(values map[string]string) error {
	info, err := os.Lstat(filepath.Dir(DraftPath))
	if err == nil && !info.IsDir() {
		return fmt.Errorf("Nowhere configuration path must be a directory")
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return config.WriteSafeEnvAtomic(DraftPath, values, 0o750, 0o600)
}

func ClearDraft() error {
	err := os.Remove(DraftPath)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
