package backup

import (
	"archive/tar"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

type stagedEntry struct {
	name string
	kind byte
	link string
	data string
}

// ExtractValidated stages and checks the complete archive before applying any entries.
func ExtractValidated(archivePath, rootDir string) error {
	input, err := openArchiveFile(archivePath)
	if err != nil {
		return err
	}
	defer input.Close()
	stage, err := os.MkdirTemp("", "adam-restore-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)

	var entries []stagedEntry
	err = inspectArchive(input, func(hdr *tar.Header, name string, data []byte) error {
		entry := stagedEntry{name: name, kind: hdr.Typeflag, link: hdr.Linkname}
		if hdr.Typeflag == tar.TypeReg {
			entry.data = filepath.Join(stage, strconv.Itoa(len(entries)))
			if err := os.WriteFile(entry.data, data, 0o600); err != nil {
				return err
			}
		}
		entries = append(entries, entry)
		return nil
	})
	if err != nil {
		return err
	}

	if err := checkRole(rootDir, entries); err != nil {
		return err
	}
	if err := os.MkdirAll(rootDir, 0o750); err != nil {
		return err
	}
	root, err := os.OpenFile(rootDir, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer root.Close()
	// Create directories and files before swapping the approved certificate links.
	for _, linkPass := range []bool{false, true} {
		for _, entry := range entries {
			if (entry.kind == tar.TypeSymlink) != linkPass {
				continue
			}
			if err := entry.install(root); err != nil {
				return fmt.Errorf("restore %s: %w", entry.name, err)
			}
		}
	}
	return nil
}

func checkRole(rootDir string, entries []stagedEntry) error {
	current, err := os.ReadFile(filepath.Join(rootDir, "etc/nowhere/role"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	currentRole := strings.ToLower(strings.TrimSpace(string(current)))
	if currentRole != "portal" && currentRole != "egress" {
		return nil
	}
	for _, entry := range entries {
		if entry.name == "etc/nowhere/role" && entry.kind == tar.TypeReg {
			role, err := os.ReadFile(entry.data)
			if err != nil {
				return err
			}
			if strings.ToLower(strings.TrimSpace(string(role))) != currentRole {
				return fmt.Errorf("backup Nowhere role differs from the current %s role", currentRole)
			}
			break
		}
	}
	return nil
}

func (e stagedEntry) install(root *os.File) error {
	if e.kind == tar.TypeDir {
		dir, err := openDirectory(root, e.name)
		if err != nil {
			return err
		}
		return dir.Close()
	}
	dir, err := openDirectory(root, path.Dir(e.name))
	if err != nil {
		return err
	}
	defer dir.Close()
	dst := filepath.Join(fdPath(dir), path.Base(e.name))
	if e.kind == tar.TypeSymlink {
		stage, err := os.MkdirTemp(fdPath(dir), ".restore-link-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(stage)
		p := filepath.Join(stage, "link")
		if err := os.Symlink(e.link, p); err != nil {
			return err
		}
		return os.Rename(p, dst)
	}
	mode := os.FileMode(0o600)
	if strings.HasSuffix(e.name, ".conf") || strings.HasSuffix(e.name, ".pem") || strings.HasSuffix(e.name, ".local") {
		mode = 0o640
	}
	input, err := os.Open(e.data)
	if err != nil {
		return err
	}
	defer input.Close()
	return publishFile(dst, func(output *os.File) error {
		if _, err := io.Copy(output, input); err != nil {
			return err
		}
		return output.Chmod(mode)
	})
}

// Thread every lookup through an already-open directory and refuse symlink parents.
func openDirectory(root *os.File, relative string) (*os.File, error) {
	flags := os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_DIRECTORY
	parent, err := os.OpenFile(filepath.Join(fdPath(root), "."), flags&^syscall.O_NOFOLLOW, 0)
	if err != nil || relative == "." {
		return parent, err
	}
	for component := range strings.SplitSeq(relative, "/") {
		childPath := filepath.Join(fdPath(parent), component)
		if err := os.Mkdir(childPath, 0o750); err != nil && !os.IsExist(err) {
			parent.Close()
			return nil, err
		}
		child, err := os.OpenFile(childPath, flags, 0)
		parent.Close()
		if err != nil {
			return nil, err
		}
		parent = child
	}
	return parent, nil
}

func fdPath(file *os.File) string {
	return "/proc/self/fd/" + strconv.FormatUint(uint64(file.Fd()), 10)
}
