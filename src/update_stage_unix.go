//go:build !windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	osuser "os/user"
	"path/filepath"
	"strconv"
	"strings"

	appPaths "github.com/webappsgo/cassocial/src/path"
	"golang.org/x/sys/unix"
)

func openUpdateStageDirectory(dataDir string) (*os.File, error) {
	dataFD, err := unix.Open(dataDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(dataFD) }()
	stageFD, err := unix.Openat(dataFD, "update", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(stageFD), "update-stage"), nil
}

func openUpdateStageDirectoryForWrite(dataDir string) (*os.File, error) {
	dataFD, err := unix.Open(dataDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(dataFD) }()
	if err := unix.Mkdirat(dataFD, "update", 0750); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, err
	}
	stageFD, err := unix.Openat(dataFD, "update", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(stageFD), "update-stage"), nil
}

func openUpdateMarkerDirectory(dataDir string, create bool) (*os.File, error) {
	if create {
		return openUpdateStageDirectoryForWrite(dataDir)
	}
	return openUpdateStageDirectory(dataDir)
}

func createStagedTempAt(directory *os.File, prefix string, mode uint32) (*os.File, string, error) {
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, "", err
	}
	name := prefix + hex.EncodeToString(nonce[:])
	fd, err := unix.Openat(int(directory.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
	if err != nil {
		return nil, "", err
	}
	return os.NewFile(uintptr(fd), name), name, nil
}

func renameStagedFileAt(directory *os.File, oldName, newName string) error {
	if !safeStagedName(oldName) || !safeStagedName(newName) {
		return errors.New("staged update filename is invalid")
	}
	return unix.Renameat(int(directory.Fd()), oldName, int(directory.Fd()), newName)
}

func readUpdateMarkerFile(path string, limit int64) ([]byte, error) {
	directory, name, err := openMarkerDirectoryFromPath(path, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = directory.Close() }()
	return readRegularFileAt(directory, name, limit)
}

func createUpdateMarkerFile(path string, content []byte) error {
	directory, name, err := openMarkerDirectoryFromPath(path, true)
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	file, err := openCreateFileAt(directory, name, 0600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(content)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = unlinkStagedFileAt(directory, name)
		return err
	}
	return nil
}

func renameUpdateMarkerFile(source, destination string) error {
	directory, oldName, err := openMarkerDirectoryFromPath(source, false)
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	newDirectory, newName, err := markerPathName(destination)
	if err != nil || filepath.Clean(newDirectory) != filepath.Clean(filepath.Dir(source)) {
		return errors.New("update markers must be renamed within one directory")
	}
	if _, err := readRegularFileAt(directory, oldName, 256); err != nil {
		return err
	}
	if err := renameStagedFileAt(directory, oldName, newName); err != nil {
		return err
	}
	_, err = readRegularFileAt(directory, newName, 256)
	return err
}

func removeUpdateMarkerFile(path string) error {
	directory, name, err := openMarkerDirectoryFromPath(path, false)
	if err != nil {
		return err
	}
	defer func() { _ = directory.Close() }()
	if _, err := readRegularFileAt(directory, name, 256); err != nil {
		return err
	}
	return unlinkStagedFileAt(directory, name)
}

func openMarkerDirectoryFromPath(path string, create bool) (*os.File, string, error) {
	directory, name, err := markerPathName(path)
	if err != nil {
		return nil, "", err
	}
	if filepath.Base(directory) != "update" {
		return nil, "", errors.New("update marker is outside the update directory")
	}
	handle, err := openUpdateMarkerDirectory(filepath.Dir(directory), create)
	return handle, name, err
}

func markerPathName(path string) (string, string, error) {
	name := filepath.Base(path)
	if !safeStagedName(name) || strings.ContainsAny(name, ":\x00") {
		return "", "", errors.New("update marker filename is invalid")
	}
	return filepath.Dir(path), name, nil
}

func openCreateFileAt(directory *os.File, name string, mode uint32) (*os.File, error) {
	if !safeStagedName(name) {
		return nil, errors.New("update marker filename is invalid")
	}
	fd, err := unix.Openat(int(directory.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, mode)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func readRegularFileAt(directory *os.File, name string, limit int64) ([]byte, error) {
	if !safeStagedName(name) || limit <= 0 {
		return nil, errors.New("update marker read request is invalid")
	}
	fd, err := unix.Openat(int(directory.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("update marker is not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("update marker exceeds the size limit")
	}
	return data, nil
}

func setManualStagedUpdateOwnerAt(directory *os.File, files ...*os.File) error {
	uid, gid := os.Geteuid(), os.Getegid()
	if uid == 0 {
		account, err := osuser.Lookup(strings.ToLower(appPaths.InternalName()))
		if err != nil {
			return errors.New("cannot resolve expected service account")
		}
		uid, err = strconv.Atoi(account.Uid)
		if err != nil {
			return errors.New("invalid service account UID")
		}
		gid, err = strconv.Atoi(account.Gid)
		if err != nil {
			return errors.New("invalid service account GID")
		}
	}
	if err := directory.Chown(uid, gid); err != nil {
		return err
	}
	for _, file := range files {
		if err := file.Chown(uid, gid); err != nil {
			return err
		}
	}
	return nil
}

func stagedFileInfoAt(directory *os.File, name string) (os.FileInfo, error) {
	fd, err := unix.Openat(int(directory.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() { _ = file.Close() }()
	return file.Stat()
}

func readStagedFileAt(directory *os.File, name string) ([]byte, error) {
	fd, err := unix.Openat(int(directory.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("staged update metadata is not a regular file")
	}
	return io.ReadAll(io.LimitReader(file, 4096))
}

func cleanupStagedUpdateAt(directory *os.File) {
	for _, name := range []string{appPaths.InternalName() + ".new", appPaths.InternalName() + ".sha256", appPaths.InternalName() + ".version"} {
		_ = removeStagedArtifactAt(directory, name)
	}
}

func unlinkStagedFileAt(directory *os.File, name string) error {
	return unix.Unlinkat(int(directory.Fd()), name, 0)
}

func removeStagedArtifactAt(directory *os.File, name string) error {
	return unlinkStagedFileAt(directory, name)
}

func writeFailedStagedVersionAt(directory *os.File, version string) error {
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return fmt.Errorf("create failed-version marker name: %w", err)
	}
	tempName := ".cassocial-failed-version-" + hex.EncodeToString(nonce[:])
	fd, err := unix.Openat(int(directory.Fd()), tempName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), tempName)
	_, writeErr := io.WriteString(file, version+"\n")
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		_ = unlinkStagedFileAt(directory, tempName)
		return fmt.Errorf("write failed-version marker: %w", err)
	}
	if err := unix.Renameat(int(directory.Fd()), tempName, int(directory.Fd()), appPaths.InternalName()+".failed-version"); err != nil {
		_ = unlinkStagedFileAt(directory, tempName)
		return fmt.Errorf("install failed-version marker: %w", err)
	}
	return nil
}
