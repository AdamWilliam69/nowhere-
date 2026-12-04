package selfupdate

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/siyep/nowhere-/core/internal/config"
)

var aliases = []string{"adam", "zt", "pz", "cxpz", "cq"}

// ShortcutsReady reports whether the installed command names invoke this executable.
func ShortcutsReady(executable string) bool {
	program, err := os.Stat(executable)
	if err != nil || !program.Mode().IsRegular() || program.Mode().Perm()&0o111 == 0 {
		return false
	}
	for _, name := range aliases {
		shortcut, err := os.Stat(filepath.Join(filepath.Dir(executable), name))
		if err != nil || !os.SameFile(program, shortcut) {
			return false
		}
	}
	return true
}

type oldAlias struct {
	name, target string
	mode         os.FileMode
	data         []byte
}

// Shortcuts atomically points the entrypoints at this adam-core executable.
func Shortcuts(executable string) (result error) {
	if !filepath.IsAbs(executable) || filepath.Base(executable) != "adam-core" {
		return fmt.Errorf("shortcuts require an installed adam-core executable")
	}
	dir := filepath.Dir(executable)
	var changed []oldAlias
	defer func() {
		if result != nil {
			for i := len(changed) - 1; i >= 0; i-- {
				item := changed[i]
				path := filepath.Join(dir, item.name)
				switch {
				case item.target != "":
					result = errors.Join(result, replaceAlias(dir, item.name, item.target))
				case item.data != nil:
					result = errors.Join(result, config.WriteAtomic(path, item.data, item.mode))
				default:
					result = errors.Join(result, os.Remove(path))
				}
			}
		}
	}()
	for _, name := range aliases {
		path := filepath.Join(dir, name)
		old := oldAlias{name: name}
		if info, err := os.Lstat(path); err == nil {
			switch {
			case info.Mode()&os.ModeSymlink != 0:
				old.target, err = os.Readlink(path)
				if err == nil {
					switch old.target {
					case "adam-core":
						continue
					case "./adam-core", executable, "adam-nowhere-manager.sh", "./adam-nowhere-manager.sh",
						filepath.Join(dir, "adam-nowhere-manager.sh"):
					default:
						return fmt.Errorf("cannot replace unrelated symlink %s", path)
					}
				}
			case info.Mode().IsRegular() && info.Size() <= 32<<10:
				old.mode = info.Mode().Perm()
				old.data, err = os.ReadFile(path)
				if err == nil && !(bytes.HasPrefix(old.data, []byte("#!")) && (bytes.Contains(old.data, []byte("adam-core")) || bytes.Contains(old.data, []byte("adam-nowhere-manager.sh")))) {
					return fmt.Errorf("cannot replace unrelated executable %s", path)
				}
			default:
				return fmt.Errorf("cannot replace non-shortcut file %s", path)
			}
			if err != nil {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		if err := replaceAlias(dir, name, "adam-core"); err != nil {
			return err
		}
		changed = append(changed, old)
	}
	return nil
}

func replaceAlias(dir, name, target string) error {
	stage, err := os.MkdirTemp(dir, ".adam-link-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	link := filepath.Join(stage, "link")
	if err := os.Symlink(target, link); err != nil {
		return err
	}
	return os.Rename(link, filepath.Join(dir, name))
}

// RemoveShortcuts removes Adam's entrypoints while retaining the manager.
func RemoveShortcuts(dir string) error {
	var result error
	for _, name := range aliases {
		path := filepath.Join(dir, name)
		if target, err := os.Readlink(path); err == nil {
			switch target {
			case "adam-core", "./adam-core", filepath.Join(dir, "adam-core"),
				"adam-nowhere-manager.sh", "./adam-nowhere-manager.sh", filepath.Join(dir, "adam-nowhere-manager.sh"):
				result = errors.Join(result, os.Remove(path))
			}
			continue
		}
		if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() && info.Size() <= 32<<10 {
			data, err := os.ReadFile(path)
			if err == nil && bytes.HasPrefix(data, []byte("#!")) &&
				(bytes.Contains(data, []byte("/usr/local/bin/adam-core")) || bytes.Contains(data, []byte("/usr/local/bin/adam-nowhere-manager.sh"))) {
				result = errors.Join(result, os.Remove(path))
			}
		}
	}
	return result
}

// RemoveManager unlinks Adam's installed entrypoints and legacy copies.
// The caller holds AcquireInstallLock. Unlink the running manager last.
func RemoveManager(dir string) ([]string, error) {
	var installed []string
	for _, name := range aliases {
		path := filepath.Join(dir, name)
		if _, err := os.Lstat(path); err == nil {
			installed = append(installed, path)
		}
	}
	if err := RemoveShortcuts(dir); err != nil {
		return nil, err
	}
	var removed []string
	for _, path := range installed {
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			removed = append(removed, path)
		}
	}
	for _, name := range []string{"adam-nowhere-manager.sh", "adam-nowhere-manager.sh.bak", "nowhere-install.sh", "adam-core.previous", "adam-core"} {
		path := filepath.Join(dir, name)
		if err := os.Remove(path); err == nil {
			removed = append(removed, path)
		} else if !os.IsNotExist(err) {
			return removed, err
		}
	}
	return removed, nil
}
