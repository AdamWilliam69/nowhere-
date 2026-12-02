package cert

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"
	"time"

	"github.com/siyep/nowhere-/core/internal/lock"
)

var validGeneration = regexp.MustCompile(`^\.pair\.[A-Za-z0-9]{6}$`)

// SyncCertCopy verifies the exact bytes it publishes, with mode 0640 on both files.
// Generation-based Nowhere paths can be swapped by a single atomic rename.
func SyncCertCopy(srcCrt, srcKey, dstCrt, dstKey, groupName string) (bool, error) {
	dest := filepath.Dir(dstCrt)
	if dest != filepath.Dir(dstKey) || dstCrt == dstKey {
		return false, fmt.Errorf("certificate and private key must use distinct paths in one directory")
	}
	certPEM, err := os.ReadFile(srcCrt)
	if err != nil {
		return false, err
	}
	keyPEM, err := os.ReadFile(srcKey)
	if err != nil {
		return false, err
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return false, fmt.Errorf("cert/key mismatch: %w", err)
	}
	gid, err := certificateGroup(groupName)
	if err != nil {
		return false, err
	}
	isGeneration := filepath.Base(dest) == "active" &&
		filepath.Base(dstCrt) == "fullchain.pem" && filepath.Base(dstKey) == "privkey.pem"
	if isGeneration {
		dest = filepath.Dir(dest)
	}
	if err := os.MkdirAll(dest, 0o750); err != nil {
		return false, err
	}
	if info, err := os.Lstat(dest); err != nil {
		return false, err
	} else if !info.IsDir() {
		return false, fmt.Errorf("certificate directory must be a regular directory: %s", dest)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	lease, err := lock.Acquire(ctx, filepath.Join(dest, ".pair.lock"))
	cancel()
	if err != nil {
		return false, err
	}
	defer lease.Close()
	if gid >= 0 {
		if err := os.Chown(dest, 0, gid); err != nil {
			return false, err
		}
	}
	if err := os.Chmod(dest, 0o750); err != nil {
		return false, err
	}
	generationOK := true
	if isGeneration {
		path := filepath.Join(dest, "active")
		if info, err := os.Lstat(path); err == nil && info.IsDir() {
			// Earlier installations used a real active directory.
			isGeneration = false
			if gid >= 0 {
				if err := os.Chown(path, 0, gid); err != nil {
					return false, err
				}
			}
			if err := os.Chmod(path, 0o750); err != nil {
				return false, err
			}
		} else {
			active, err := os.Readlink(path)
			generationOK = err == nil && validGeneration.MatchString(active)
		}
	}
	if generationOK && samePair(dstCrt, dstKey, certPEM, keyPEM, gid) {
		return false, nil
	}
	if isGeneration {
		err = publishGeneration(dest, certPEM, keyPEM, gid)
	} else {
		err = publishLegacyPair(dstCrt, dstKey, certPEM, keyPEM, gid)
	}
	return err == nil, err
}

func certificateGroup(name string) (int, error) {
	if os.Geteuid() != 0 {
		return -1, nil
	}
	if name == "" || name == "root" {
		return 0, nil
	}
	group, err := user.LookupGroup(name)
	if err != nil {
		var unknown user.UnknownGroupError
		if errors.As(err, &unknown) {
			return 0, nil
		}
		return 0, err
	}
	return strconv.Atoi(group.Gid)
}

func samePair(certFile, keyFile string, certPEM, keyPEM []byte, gid int) bool {
	for _, item := range []struct {
		name string
		data []byte
	}{{certFile, certPEM}, {keyFile, keyPEM}} {
		info, err := os.Lstat(item.name)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o640 {
			return false
		}
		if gid >= 0 {
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok || stat.Uid != 0 || stat.Gid != uint32(gid) {
				return false
			}
		}
		existing, err := os.ReadFile(item.name)
		if err != nil || !bytes.Equal(existing, item.data) {
			return false
		}
	}
	return true
}

func writePairFile(path string, data []byte, gid int) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return err
	}
	defer file.Close()
	if _, err := file.Write(data); err != nil {
		return err
	}
	if gid >= 0 {
		if err := file.Chown(0, gid); err != nil {
			return err
		}
	}
	if err := file.Chmod(0o640); err != nil {
		return err
	}
	return file.Sync()
}

// SaveActiveGeneration records the active link before a service transaction.
func SaveActiveGeneration(dir string) (restore func() error, legacy bool, err error) {
	active := filepath.Join(dir, "active")
	info, err := os.Lstat(active)
	if os.IsNotExist(err) {
		return func() error {
			if current, err := os.Readlink(active); err == nil && validGeneration.MatchString(current) {
				return os.Remove(active)
			} else if os.IsNotExist(err) {
				return nil
			}
			return fmt.Errorf("invalid live certificate generation")
		}, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if info.IsDir() {
		return nil, true, nil
	}
	target, err := os.Readlink(active)
	if err != nil || !validGeneration.MatchString(target) {
		return nil, false, fmt.Errorf("invalid active certificate generation")
	}
	return func() error { return publishGenerationLink(dir, target) }, false, nil
}

func publishGenerationLink(dir, name string) error {
	links, err := os.MkdirTemp(dir, ".link.")
	if err != nil {
		return err
	}
	defer os.RemoveAll(links)
	pending := filepath.Join(links, "active")
	if err := os.Symlink(name, pending); err != nil {
		return err
	}
	return os.Rename(pending, filepath.Join(dir, "active"))
}

func publishGeneration(dir string, crt, key []byte, gid int) error {
	active := filepath.Join(dir, "active")
	previous, _ := os.Readlink(active)
	generation, err := makeGeneration(dir)
	if err != nil {
		return err
	}
	published := false
	defer func() {
		if !published {
			os.RemoveAll(generation)
		}
	}()
	if err := writePairFile(filepath.Join(generation, "fullchain.pem"), crt, gid); err != nil {
		return err
	}
	if err := writePairFile(filepath.Join(generation, "privkey.pem"), key, gid); err != nil {
		return err
	}
	if gid >= 0 {
		if err := os.Chown(generation, 0, gid); err != nil {
			return err
		}
	}
	if err := os.Chmod(generation, 0o750); err != nil {
		return err
	}
	name := filepath.Base(generation)
	if err := publishGenerationLink(dir, name); err != nil {
		return err
	}
	published = true
	removeOldGenerations(dir, name, previous)
	return nil
}

func makeGeneration(dir string) (string, error) {
	for {
		path := filepath.Join(dir, ".pair."+rand.Text()[:6])
		if err := os.Mkdir(path, 0o700); !os.IsExist(err) {
			return path, err
		}
	}
}

func removeOldGenerations(dir, current, previous string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-7 * 24 * time.Hour)
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || name == current || name == previous || !validGeneration.MatchString(name) {
			continue
		}
		if info, err := entry.Info(); err == nil && info.ModTime().Before(cutoff) {
			_ = os.RemoveAll(filepath.Join(dir, name))
		}
	}
}

func publishLegacyPair(dstCrt, dstKey string, crt, key []byte, gid int) error {
	dir := filepath.Dir(dstCrt)
	stage, err := os.MkdirTemp(dir, ".previous-pair.")
	if err != nil {
		return err
	}
	preserve := false
	defer func() {
		if !preserve {
			os.RemoveAll(stage)
		}
	}()
	certFile, keyFile := filepath.Join(stage, "fullchain.pem"), filepath.Join(stage, "privkey.pem")
	if err := writePairFile(certFile, crt, gid); err != nil {
		return err
	}
	if err := writePairFile(keyFile, key, gid); err != nil {
		return err
	}
	backup := filepath.Join(stage, "previous")
	save := os.Link(dstCrt, backup)
	if save != nil && !os.IsNotExist(save) {
		return save
	}
	if err := os.Rename(certFile, dstCrt); err != nil {
		return err
	}
	if err := os.Rename(keyFile, dstKey); err != nil {
		var restore error
		if save == nil {
			restore = os.Rename(backup, dstCrt)
		} else {
			restore = os.Remove(dstCrt)
		}
		if restore != nil {
			preserve = true
			return errors.Join(err, fmt.Errorf("restore previous certificate from %s: %w", stage, restore))
		}
		return err
	}
	return nil
}
