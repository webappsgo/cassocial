//go:build !windows

package main

import (
	"errors"
	"os"
	osuser "os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/webappsgo/cassocial/src/config"
	appPaths "github.com/webappsgo/cassocial/src/path"
	"golang.org/x/sys/unix"
)

func installWindowsServerUpdate(*config.Config, string, string, string, string, string) error {
	return errors.New("windows service updates are unavailable on this platform")
}

func installWindowsUserUpdate(*config.Config, string, string, string, string, string) error {
	return errors.New("windows user updates are unavailable on this platform")
}

func canReplaceCurrentBinary() bool {
	executable, err := os.Executable()
	if err != nil {
		return false
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return false
	}
	info, err := os.Lstat(executable)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	fileStat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	dirInfo, err := os.Stat(filepath.Dir(executable))
	if err != nil || !dirInfo.IsDir() {
		return false
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	uid := uint32(os.Geteuid())
	return uid == 0 || fileStat.Uid == uid && dirStat.Uid == uid && dirInfo.Mode().Perm()&0200 != 0
}

func replaceBinary(currentPath, newBinaryPath string) error {
	previousPath := currentPath + ".previous"
	if _, err := os.Lstat(previousPath); err == nil {
		return errors.New("previous update backup already exists")
	} else if !os.IsNotExist(err) {
		return err
	}
	info, err := os.Stat(currentPath)
	if err != nil {
		return err
	}
	if err := os.Chmod(newBinaryPath, info.Mode().Perm()); err != nil {
		return err
	}
	if err := os.Rename(currentPath, previousPath); err != nil {
		return err
	}
	if err := os.Rename(newBinaryPath, currentPath); err != nil {
		rollbackErr := os.Rename(previousPath, currentPath)
		return errors.Join(err, rollbackErr)
	}
	return nil
}

func restorePreviousBinary(currentPath string) error {
	previousPath := currentPath + ".previous"
	if _, err := os.Lstat(previousPath); err != nil {
		return err
	}
	return os.Rename(previousPath, currentPath)
}

func openStagedUpdateAt(directory *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat(int(directory.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	return validateStagedUpdateFile(file)
}

func validateStagedUpdateFile(file *os.File) (*os.File, error) {
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("staged update is not a regular file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		_ = file.Close()
		return nil, errors.New("cannot determine staged update owner")
	}
	expectedUID := strconv.FormatUint(uint64(os.Geteuid()), 10)
	if os.Geteuid() == 0 {
		account, err := osuser.Lookup(strings.ToLower(appPaths.InternalName()))
		if err != nil {
			_ = file.Close()
			return nil, errors.New("cannot resolve expected service account")
		}
		expectedUID = account.Uid
	}
	if strconv.FormatUint(uint64(stat.Uid), 10) != expectedUID {
		_ = file.Close()
		return nil, errors.New("staged update is not owned by the expected account")
	}
	return file, nil
}

func reexecUpdateCandidate(binaryPath, version string) error {
	env := make([]string, 0, len(os.Environ())+1)
	for _, item := range os.Environ() {
		if !strings.HasPrefix(item, "CASSOCIAL_UPDATE_ATTEMPT=") {
			env = append(env, item)
		}
	}
	env = append(env, "CASSOCIAL_UPDATE_ATTEMPT="+version)
	return syscall.Exec(binaryPath, os.Args, env)
}
