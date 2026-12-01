// Package maintenance coordinates host maintenance and records its events.
package maintenance

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/lock"
)

const (
	LogPath  = "/var/log/adam-maintain.log"
	logLimit = 200 << 10
)

// AppendEvent appends one event, rotating the file under a separate lock.
func AppendEvent(ctx context.Context, path, event string, now time.Time) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	lease, err := lock.Acquire(ctx, path+".lock")
	if err != nil {
		return err
	}
	defer lease.Close()
	file, err := openLog(path, os.O_RDWR|os.O_APPEND|os.O_CREATE)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := file.Chmod(0o600); err != nil {
		return err
	}
	event = strings.NewReplacer("\r", " ", "\n", " ").Replace(event)
	if _, err := fmt.Fprintf(file, "%s %s\n", now.Format("2006-01-02 15:04:05"), event); err != nil {
		return err
	}
	stat, err := file.Stat()
	if err != nil || stat.Size() <= logLimit {
		return err
	}
	lines, err := tail(file, stat.Size(), 400)
	if err != nil {
		return err
	}
	return config.WriteAtomic(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600)
}

// Tail returns the last count complete log lines without reading an unbounded file.
func Tail(path string, count int) ([]string, error) {
	file, err := openLog(path, os.O_RDONLY)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil {
		return nil, err
	}
	return tail(file, stat.Size(), count)
}

func openLog(path string, flags int) (*os.File, error) {
	file, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("maintenance log is not a regular file")
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func tail(file *os.File, size int64, count int) ([]string, error) {
	if size == 0 || count <= 0 {
		return nil, nil
	}
	limit := int64(logLimit * 2)
	data, err := io.ReadAll(io.NewSectionReader(file, max(size-limit, 0), min(size, limit)))
	if err != nil {
		return nil, err
	}
	text := string(data)
	if size > limit {
		_, text, _ = strings.Cut(text, "\n")
	}
	if text == "" {
		return nil, nil
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	return lines[max(len(lines)-count, 0):], nil
}
