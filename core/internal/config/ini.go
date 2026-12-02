package config

import (
	"fmt"
	"strings"
)

func ReadINI(path string) (map[string]string, error) {
	data, err := readAssignments(path)
	if err != nil {
		return nil, err
	}
	if len(data) > 65536 {
		return nil, fmt.Errorf("INI configuration is too large")
	}
	fields := make(map[string]string)
	for line := range strings.SplitSeq(string(data), "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		key = strings.TrimSpace(key)
		if ok && key != "" && !strings.HasPrefix(key, "#") && !strings.HasPrefix(key, ";") && !strings.HasPrefix(key, "[") {
			fields[key] = strings.TrimSpace(value)
		}
	}
	return fields, nil
}
