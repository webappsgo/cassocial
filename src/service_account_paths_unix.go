//go:build linux || darwin || freebsd

package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/cassocial/src/config"
	"golang.org/x/sys/unix"
)

var fchownServicePathFn = unix.Fchown
var fchmodServicePathFn = unix.Fchmod

func serviceOwnedDirectories(cfg *config.Config) []string {
	dirs := []string{
		cfg.ConfigDir,
		filepath.Join(cfg.ConfigDir, "ssl"),
		filepath.Join(cfg.ConfigDir, "security"),
		filepath.Join(cfg.ConfigDir, "tor"),
		filepath.Join(cfg.ConfigDir, "i2p"),
		cfg.DataDir,
		filepath.Join(cfg.DataDir, "db"),
		filepath.Join(cfg.DataDir, "assets"),
		filepath.Join(cfg.DataDir, "security"),
		filepath.Join(cfg.DataDir, "tor"),
		filepath.Join(cfg.DataDir, "tor", "site"),
		cfg.CacheDir,
		cfg.LogDir,
	}
	for _, optional := range []string{filepath.Join(cfg.ConfigDir, "server.d"), filepath.Join(cfg.ConfigDir, "yaml.d")} {
		if _, err := os.Lstat(optional); err == nil {
			dirs = append(dirs, optional)
		}
	}
	return dirs
}

func serviceDirectoryMode(path string, cfg *config.Config) os.FileMode {
	if servicePathIsPrivate(path, cfg) {
		return 0700
	}
	return 0755
}

func serviceFileMode(path string, cfg *config.Config) os.FileMode {
	if servicePathIsPrivate(path, cfg) {
		return 0600
	}
	configDir := cfg.ConfigDir
	if resolved, err := filepath.EvalSymlinks(configDir); err == nil {
		configDir = resolved
	}
	for _, name := range []string{"server.yml", "server.yaml", "secrets.yml", "secrets.yml.new", "setup_token.txt"} {
		if path == filepath.Join(configDir, name) {
			return 0600
		}
	}
	return 0644
}

func servicePathIsPrivate(path string, cfg *config.Config) bool {
	privateRoots := []string{
		filepath.Join(cfg.ConfigDir, "ssl"),
		filepath.Join(cfg.ConfigDir, "security"),
		filepath.Join(cfg.ConfigDir, "server.d"),
		filepath.Join(cfg.ConfigDir, "yaml.d"),
		filepath.Join(cfg.ConfigDir, "tor"),
		filepath.Join(cfg.ConfigDir, "i2p"),
		filepath.Join(cfg.DataDir, "assets"),
		filepath.Join(cfg.DataDir, "security"),
		filepath.Join(cfg.DataDir, "tor"),
	}
	for _, root := range privateRoots {
		candidates := []string{root}
		if resolved, err := filepath.EvalSymlinks(root); err == nil {
			candidates = append(candidates, resolved)
		}
		for _, candidate := range candidates {
			if path == candidate || strings.HasPrefix(path, candidate+string(filepath.Separator)) {
				return true
			}
		}
	}
	return false
}

func ownServiceDirectory(path string, cfg *config.Config, uid, gid int) error {
	target, err := config.ResolvePathForWrite(path)
	if err != nil {
		return fmt.Errorf("resolve service directory %q: %w", path, err)
	}
	if err := os.MkdirAll(target, serviceDirectoryMode(path, cfg)); err != nil {
		return fmt.Errorf("create service directory %q: %w", path, err)
	}
	if err := chownServicePath(target, uid, gid, true, func(entryPath string) os.FileMode { return serviceDirectoryMode(entryPath, cfg) }, func(entryPath string) os.FileMode { return serviceFileMode(entryPath, cfg) }); err != nil {
		return fmt.Errorf("set ownership under %q: %w", path, err)
	}
	return nil
}

func ownBackupDirectory(path string, uid, gid int) error {
	target, err := config.ResolvePathForWrite(path)
	if err != nil {
		return fmt.Errorf("resolve backup directory %q: %w", path, err)
	}
	if err := os.MkdirAll(target, 0755); err != nil {
		return fmt.Errorf("create backup directory %q: %w", path, err)
	}
	return chownServicePath(target, uid, gid, false, func(string) os.FileMode { return 0755 }, func(string) os.FileMode { return 0644 })
}

func ownPrivateServiceFiles(cfg *config.Config, uid, gid int) error {
	for _, name := range []string{"server.yml", "server.yaml", "secrets.yml", "secrets.yml.new", "setup_token.txt"} {
		path := filepath.Join(cfg.ConfigDir, name)
		if err := ownPrivateServiceFile(path, uid, gid); err != nil {
			return fmt.Errorf("repair private file %q: %w", path, err)
		}
	}
	return nil
}

func ownPrivateServiceFile(path string, uid, gid int) (resultErr error) {
	target, err := config.ResolvePathForWrite(path)
	if err != nil {
		return err
	}
	fd, err := openResolvedFile(target)
	if err == unix.ENOENT {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := unix.Close(fd); resultErr == nil && closeErr != nil {
			resultErr = closeErr
		}
	}()
	var current unix.Stat_t
	if err := unix.Fstat(fd, &current); err != nil {
		return err
	}
	if current.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("private file target %q is not a regular file", target)
	}
	if int(current.Uid) != uid || int(current.Gid) != gid {
		if err := fchownServicePathFn(fd, uid, gid); err != nil {
			if current.Mode&0222 == 0 && current.Mode&0022 == 0 {
				log.Printf("WARN: private file %s remains read-only because ownership could not be repaired; using it under the read-only permission rules: %v", target, err)
				return nil
			}
			return fmt.Errorf("cannot repair owner of writable private file %q from %d:%d to %d:%d: %w", target, current.Uid, current.Gid, uid, gid, err)
		} else {
			log.Printf("INFO: repaired ownership for %s from %d:%d to %d:%d", target, current.Uid, current.Gid, uid, gid)
		}
	}
	if os.FileMode(current.Mode&07777) != 0600 {
		if err := fchmodServicePathFn(fd, 0600); err != nil {
			if current.Mode&0022 != 0 {
				return fmt.Errorf("cannot remove group or world write permission from mode %04o: %w", current.Mode&07777, err)
			}
			log.Printf("WARN: private file %s remains read-only and its mode could not be repaired; using it under the read-only permission rules: %v", target, err)
		} else {
			log.Printf("INFO: repaired mode for %s from %04o to 0600", target, current.Mode&07777)
		}
	}
	return nil
}

func openResolvedFile(path string) (fileFD int, resultErr error) {
	parentFD, err := openResolvedDirectory(filepath.Dir(path))
	if err != nil {
		return -1, err
	}
	defer func() {
		if closeErr := unix.Close(parentFD); resultErr == nil && closeErr != nil {
			resultErr = closeErr
		}
	}()
	return unix.Openat(parentFD, filepath.Base(path), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
}

func chownServicePath(path string, uid, gid int, recursive bool, directoryMode, fileMode func(string) os.FileMode) (resultErr error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("resolve service path %q: %w", path, err)
	}
	fd, err := openResolvedDirectory(resolved)
	if err != nil {
		return fmt.Errorf("open service path %q: %w", path, err)
	}
	defer func() {
		if closeErr := unix.Close(fd); resultErr == nil && closeErr != nil {
			resultErr = closeErr
		}
	}()
	return chownServicePathFD(fd, resolved, uid, gid, recursive, directoryMode, fileMode)
}

func openResolvedDirectory(path string) (int, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return -1, err
	}
	fd, err := unix.Open(string(filepath.Separator), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, segment := range strings.Split(strings.TrimPrefix(filepath.Clean(absolute), string(filepath.Separator)), string(filepath.Separator)) {
		if segment == "" || segment == "." {
			continue
		}
		next, openErr := unix.Openat(fd, segment, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		_ = unix.Close(fd)
		if openErr != nil {
			return -1, openErr
		}
		fd = next
	}
	return fd, nil
}

func chownServicePathFD(fd int, path string, uid, gid int, recursive bool, directoryMode, fileMode func(string) os.FileMode) error {
	var current unix.Stat_t
	if err := unix.Fstat(fd, &current); err != nil {
		return err
	}
	if int(current.Uid) != uid || int(current.Gid) != gid {
		if err := fchownServicePathFn(fd, uid, gid); err != nil {
			return err
		}
		log.Printf("INFO: repaired ownership for %s from %d:%d to %d:%d", path, current.Uid, current.Gid, uid, gid)
	}
	var mode os.FileMode
	switch current.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		mode = directoryMode(path)
	case unix.S_IFREG:
		mode = fileMode(path)
	}
	if mode != 0 && os.FileMode(current.Mode&07777) != mode {
		if err := fchmodServicePathFn(fd, uint32(mode.Perm())); err != nil {
			return err
		}
		log.Printf("INFO: repaired mode for %s from %04o to %04o", path, current.Mode&07777, mode.Perm())
	}
	if !recursive || current.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil
	}
	duplicate, err := unix.Dup(fd)
	if err != nil {
		return err
	}
	directory := os.NewFile(uintptr(duplicate), path)
	names, readErr := directory.Readdirnames(-1)
	closeErr := directory.Close()
	if readErr != nil {
		return readErr
	}
	if closeErr != nil {
		return closeErr
	}
	for _, name := range names {
		childFD, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err == unix.ELOOP {
			continue
		}
		if err != nil {
			return fmt.Errorf("open %q without following links: %w", filepath.Join(path, name), err)
		}
		childPath := filepath.Join(path, name)
		var childStat unix.Stat_t
		if err := unix.Fstat(childFD, &childStat); err != nil {
			_ = unix.Close(childFD)
			return err
		}
		kind := childStat.Mode & unix.S_IFMT
		if kind != unix.S_IFDIR && kind != unix.S_IFREG {
			_ = unix.Close(childFD)
			return fmt.Errorf("unsupported service path entry %q", childPath)
		}
		err = chownServicePathFD(childFD, childPath, uid, gid, recursive, directoryMode, fileMode)
		_ = unix.Close(childFD)
		if err != nil {
			return err
		}
	}
	return nil
}
