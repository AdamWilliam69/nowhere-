package service

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"syscall"

	"github.com/siyep/nowhere-/core/internal/execx"
)

// EnsureSystemUser returns the GID of a service account, creating it when necessary.
func EnsureSystemUser(ctx context.Context, name string) (int, error) {
	if !serviceName.MatchString(name) {
		return 0, fmt.Errorf("invalid service account name %q", name)
	}
	runner := execx.Runner{}
	alpine := DetectDistro("") == "alpine"
	group, err := user.LookupGroup(name)
	if err != nil {
		var missing user.UnknownGroupError
		if !errors.As(err, &missing) {
			return 0, err
		}
		if alpine {
			err = runner.Run(ctx, "addgroup", "-S", name)
		} else {
			err = runner.Run(ctx, "groupadd", "--system", name)
		}
		if err != nil {
			return 0, err
		}
		group, err = user.LookupGroup(name)
		if err != nil {
			return 0, err
		}
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil || gid <= 0 {
		return 0, fmt.Errorf("invalid GID for service account %s", name)
	}
	account, err := user.Lookup(name)
	if err == nil {
		if account.Uid == "0" {
			return 0, fmt.Errorf("service account %s has UID 0", name)
		}
		return gid, nil
	}
	var missing user.UnknownUserError
	if !errors.As(err, &missing) {
		return 0, err
	}
	if alpine {
		err = runner.Run(ctx, "adduser", "-S", "-D", "-H", "-G", name, "-s", "/sbin/nologin", name)
	} else {
		err = runner.Run(ctx, "useradd", "--system", "--gid", name, "--no-create-home", "--shell", "/usr/sbin/nologin", name)
	}
	return gid, err
}

// RemoveSystemUser removes a component's service account without touching home data.
func RemoveSystemUser(ctx context.Context, name string) error {
	if !serviceName.MatchString(name) {
		return fmt.Errorf("invalid service account name %q", name)
	}
	account, err := user.Lookup(name)
	var missing user.UnknownUserError
	if errors.As(err, &missing) {
		return nil
	}
	if err != nil {
		return err
	}
	if account.Uid == "0" {
		return fmt.Errorf("refusing to remove account %s with UID 0", name)
	}
	command := "userdel"
	if DetectDistro("") == "alpine" {
		command = "deluser"
	}
	return (execx.Runner{}).Run(ctx, command, name)
}

// ProtectPath adjusts an existing regular file or directory without following a symlink.
func ProtectPath(path string, mode os.FileMode, gid int) error {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() && !st.IsDir() {
		return fmt.Errorf("cannot repair permissions on %s", path)
	}
	if err := file.Chown(0, gid); err != nil {
		return err
	}
	return file.Chmod(mode)
}
