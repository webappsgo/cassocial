//go:build !windows

package config

import (
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
)

var chmodPrivatePathFn = os.Chmod

func prepareConfigDropInDirectory(path string) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	if info.Mode().Perm() == 0700 {
		return false, nil
	}
	if err := chmodConfigPathFn(path, 0700); err != nil {
		if info.Mode().Perm()&0077 != 0 {
			return true, nil
		}
		log.Printf("WARN: config drop-in directory %s is read-only at mode %04o; loading it without changing permissions: %v", path, info.Mode().Perm(), err)
	}
	return false, nil
}

func prepareConfigDropInFile(path string, symlink bool) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	if symlink {
		if info.Mode().Perm()&0077 != 0 {
			return true, nil
		}
		if info.Mode().Perm() != 0600 {
			log.Printf("WARN: config drop-in symlink target %s is read-only at mode %04o; loading without changing permissions", path, info.Mode().Perm())
		}
		return false, nil
	}
	if info.Mode().Perm() == 0600 {
		return false, nil
	}
	if err := chmodConfigPathFn(path, 0600); err != nil {
		if info.Mode().Perm()&0077 != 0 {
			return true, nil
		}
		log.Printf("WARN: config drop-in %s is read-only at mode %04o; loading without changing permissions: %v", path, info.Mode().Perm(), err)
	}
	return false, nil
}

func enforcePrivatePath(path string, directory bool) error {
	if directory {
		resolved, err := resolvePathForWrite(path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(resolved, 0700); err != nil {
			return err
		}
		return filepath.WalkDir(resolved, func(entryPath string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return nil
			}
			mode := os.FileMode(0600)
			if entry.IsDir() {
				mode = 0700
			} else if !entry.Type().IsRegular() {
				return fmt.Errorf("unsupported private path entry type %s", entry.Type())
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if info.Mode().Perm() != mode {
				if err := chmodPrivatePathFn(entryPath, mode); err != nil {
					if info.Mode().Perm()&0077 != 0 {
						return fmt.Errorf("cannot remove group or world access from mode %04o: %w", info.Mode().Perm(), err)
					}
					log.Printf("WARN: private path %s remains mode %04o on a read-only path: %v", entryPath, info.Mode().Perm(), err)
				}
			}
			return nil
		})
	}
	resolved, exists, err := existingPrivateFile(path)
	if err != nil || !exists {
		return err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return err
	}
	if info.Mode().Perm() != 0600 {
		if err := chmodPrivatePathFn(resolved, 0600); err != nil {
			if info.Mode().Perm()&0077 != 0 {
				return fmt.Errorf("cannot remove group or world access from mode %04o: %w", info.Mode().Perm(), err)
			}
			log.Printf("WARN: private path %s remains mode %04o on a read-only path: %v", resolved, info.Mode().Perm(), err)
		}
	}
	return nil
}
