// Package lock coordinates adam processes via kernel file locks.
package lock

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// Acquire takes an exclusive flock on a regular file under a trusted directory.
// Closing the returned file releases the lock. Keep the file in place so waiters
// and future callers continue to lock the same inode.
func Acquire(ctx context.Context, path string) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	stat, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	if !stat.Mode().IsRegular() {
		file.Close()
		return nil, fmt.Errorf("lock path must be a regular file: %s", path)
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case err == nil:
			if err := ctx.Err(); err != nil {
				file.Close()
				return nil, err
			}
			return file, nil
		case errors.Is(err, syscall.EINTR):
			if ctx.Err() == nil {
				continue
			}
		case errors.Is(err, syscall.EWOULDBLOCK):
			select {
			case <-ticker.C:
				continue
			case <-ctx.Done():
			}
		default:
			file.Close()
			return nil, fmt.Errorf("flock %s: %w", path, err)
		}
		file.Close()
		return nil, fmt.Errorf("lock %s: %w", path, ctx.Err())
	}
}
