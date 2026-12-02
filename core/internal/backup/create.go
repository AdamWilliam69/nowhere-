package backup

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

var sourcePaths = []string{
	"etc/nowhere", "etc/snell", "etc/adam-xray", "etc/adam-realm", "etc/adam-caddy",
	"etc/adam-cloudflared", "etc/adam", "etc/fail2ban/jail.d/adam-sshd.local",
	"etc/cloudflare/credentials.ini", "etc/letsencrypt", "var/lib/adam-caddy/certificates", "root/.acme.sh",
}

var backupName = regexp.MustCompile(`^adam-backup-[0-9]{8}-[0-9]{6}(\.[0-9]{9})?\.tgz(\.enc)?$`)

// Create writes a new backup of supported manager state and keeps the latest five.
func Create(sourceRoot, directory, passphrase string) (string, error) {
	root, err := os.OpenRoot(sourceRoot)
	if err != nil {
		return "", err
	}
	defer root.Close()
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return "", err
	}
	destination := filepath.Join(directory, "adam-backup-"+time.Now().Format("20060102-150405.000000000")+".tgz")
	if passphrase != "" {
		destination += ".enc"
	}
	err = publishFile(destination, func(output *os.File) error {
		if passphrase == "" {
			return createArchive(root, output, sourcePaths)
		}
		reader, writer := io.Pipe()
		go func() {
			writer.CloseWithError(createArchive(root, writer, sourcePaths))
		}()
		defer reader.Close()
		return encrypt(reader, output, passphrase)
	})
	if err != nil {
		return "", err
	}
	return destination, pruneBackups(directory)
}

func createArchive(root *os.Root, output io.Writer, sources []string) error {
	gz := gzip.NewWriter(output)
	budget := &archiveSizeWriter{output: gz, remaining: maxArchiveBytes}
	tw := tar.NewWriter(budget)
	members, files := 0, 0
	for _, source := range sources {
		st, err := root.Lstat(source)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			continue
		}
		err = fs.WalkDir(root.FS(), source, func(name string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			header, contents, err := backupMember(root, name, entry)
			if err != nil {
				return err
			}
			if header == nil {
				if entry.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			members++
			if members > maxMembers {
				return fmt.Errorf("too many backup entries")
			}
			if header.Typeflag != tar.TypeDir {
				files++
			}
			if err := tw.WriteHeader(header); err != nil {
				return err
			}
			_, err = tw.Write(contents)
			return err
		})
		if err != nil {
			return err
		}
	}
	if files == 0 {
		return fmt.Errorf("no managed configuration files found")
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

func backupMember(root *os.Root, name string, entry fs.DirEntry) (*tar.Header, []byte, error) {
	header := &tar.Header{Name: name, Mode: 0o600, Typeflag: tar.TypeReg}
	switch {
	case entry.IsDir():
		if !matchesAny(name, allowedDirs) {
			return nil, nil, nil
		}
		header.Typeflag, header.Mode = tar.TypeDir, 0o750
	case entry.Type()&os.ModeSymlink != 0:
		if name != "etc/nowhere/certs/active" && !symSrcRe.MatchString(name) {
			return nil, nil, nil
		}
		target, err := os.Readlink(filepath.Join(root.Name(), name))
		if err != nil {
			return nil, nil, err
		}
		header.Typeflag, header.Linkname, header.Mode = tar.TypeSymlink, target, 0o777
	case entry.Type().IsRegular():
		if strings.HasSuffix(name, ".sh") || !matchesAny(name, allowedFiles) {
			return nil, nil, nil
		}
	default:
		return nil, nil, nil
	}
	if _, err := inspectHeader(header); err != nil {
		return nil, nil, err
	}
	if header.Typeflag != tar.TypeReg {
		return header, nil, nil
	}
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil {
		return nil, nil, err
	} else if !info.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("backup input is not a regular file: %s", name)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxMemberBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if len(data) > maxMemberBytes {
		return nil, nil, fmt.Errorf("backup input exceeds %d bytes: %s", maxMemberBytes, name)
	}
	if err := inspectPayload(name, data); err != nil {
		return nil, nil, err
	}
	header.Size = int64(len(data))
	return header, data, nil
}

type archiveSizeWriter struct {
	output    io.Writer
	remaining int
}

func (w *archiveSizeWriter) Write(data []byte) (int, error) {
	if len(data) > w.remaining {
		return 0, fmt.Errorf("backup exceeds %d uncompressed bytes", maxArchiveBytes)
	}
	n, err := w.output.Write(data)
	w.remaining -= n
	return n, err
}

func pruneBackups(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var backups []fs.FileInfo
	for _, entry := range entries {
		if entry.Type().IsRegular() && backupName.MatchString(entry.Name()) {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			backups = append(backups, info)
		}
	}
	slices.SortFunc(backups, func(a, b fs.FileInfo) int {
		if byTime := b.ModTime().Compare(a.ModTime()); byTime != 0 {
			return byTime
		}
		return strings.Compare(b.Name(), a.Name())
	})
	for _, backup := range backups[min(len(backups), 5):] {
		if err := os.Remove(filepath.Join(dir, backup.Name())); err != nil {
			return err
		}
	}
	return nil
}

// ExportRealm writes only the files belonging to Realm using the managed archive format.
func ExportRealm(destination string) error {
	root, err := os.OpenRoot("/")
	if err != nil {
		return err
	}
	defer root.Close()
	return publishFile(destination, func(output *os.File) error {
		return createArchive(root, output, []string{"etc/adam-realm"})
	})
}
