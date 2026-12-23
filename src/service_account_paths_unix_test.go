//go:build linux || darwin || freebsd

package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
	"golang.org/x/sys/unix"
)

func TestChownServicePathResolvesRootSymlinkAndSkipsNestedLinks(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target")
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(filepath.Join(target, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0700); err != nil {
		t.Fatal(err)
	}
	linkedFile := filepath.Join(outside, "secret")
	if err := os.WriteFile(linkedFile, []byte("keep owner"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(linkedFile, filepath.Join(target, "nested", "linked")); err != nil {
		t.Fatal(err)
	}
	appPath := filepath.Join(root, "app")
	if err := os.Symlink(target, appPath); err != nil {
		t.Fatal(err)
	}

	var chowned []uint64
	original := fchownServicePathFn
	fchownServicePathFn = func(fd, _, _ int) error {
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil {
			return err
		}
		chowned = append(chowned, stat.Ino)
		return nil
	}
	t.Cleanup(func() { fchownServicePathFn = original })
	if err := chownServicePath(appPath, 987654, 987654, true, func(string) os.FileMode { return 0700 }, func(string) os.FileMode { return 0600 }); err != nil {
		t.Fatalf("chownServicePath: %v", err)
	}
	if len(chowned) != 2 {
		t.Fatalf("chowned inodes = %v, want the root and nested directory only", chowned)
	}
	rootInfo, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	nestedInfo, err := os.Stat(filepath.Join(target, "nested"))
	if err != nil {
		t.Fatal(err)
	}
	linkedInfo, err := os.Stat(linkedFile)
	if err != nil {
		t.Fatal(err)
	}
	rootInode := rootInfo.Sys().(*syscall.Stat_t).Ino
	nestedInode := nestedInfo.Sys().(*syscall.Stat_t).Ino
	linkedInode := linkedInfo.Sys().(*syscall.Stat_t).Ino
	if chowned[0] != rootInode || chowned[1] != nestedInode {
		t.Fatalf("root symlink target was not securely traversed: %v", chowned)
	}
	if chowned[0] == linkedInode || chowned[1] == linkedInode {
		t.Fatalf("nested symlink target inode was chowned: %v", chowned)
	}
}

func TestServiceDirectoryModeKeepsPrivateTreesPrivateOnCreation(t *testing.T) {
	cfg := &config.Config{ConfigDir: "/etc/webappsgo/cassocial", DataDir: "/var/lib/webappsgo/cassocial"}
	for _, path := range []string{
		filepath.Join(cfg.ConfigDir, "ssl"),
		filepath.Join(cfg.ConfigDir, "server.d"),
		filepath.Join(cfg.ConfigDir, "yaml.d"),
		filepath.Join(cfg.DataDir, "assets"),
		filepath.Join(cfg.DataDir, "tor", "site"),
	} {
		if got := serviceDirectoryMode(path, cfg); got != 0700 {
			t.Errorf("serviceDirectoryMode(%q) = %04o, want 0700", path, got)
		}
	}
	if got := serviceDirectoryMode(cfg.ConfigDir, cfg); got != 0755 {
		t.Errorf("serviceDirectoryMode(config root) = %04o, want 0755", got)
	}
	for _, path := range []string{
		filepath.Join(cfg.ConfigDir, "server.yml"),
		filepath.Join(cfg.ConfigDir, "secrets.yml"),
		filepath.Join(cfg.ConfigDir, "setup_token.txt"),
		filepath.Join(cfg.ConfigDir, "server.d", "20-private.yml"),
	} {
		if got := serviceFileMode(path, cfg); got != 0600 {
			t.Errorf("serviceFileMode(%q) = %04o, want 0600", path, got)
		}
	}
	if got := serviceFileMode(filepath.Join(cfg.ConfigDir, "README.txt"), cfg); got != 0644 {
		t.Errorf("serviceFileMode(general file) = %04o, want 0644", got)
	}
}

func TestOwnPrivateServiceFilesProtectsSetupTokenHash(t *testing.T) {
	configDir := t.TempDir()
	path := filepath.Join(configDir, "setup_token.txt")
	if err := os.WriteFile(path, []byte(strings.Repeat("a", 64)+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := ownPrivateServiceFiles(&config.Config{ConfigDir: configDir}, os.Getuid(), os.Getgid()); err != nil {
		t.Fatalf("ownPrivateServiceFiles: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("setup token hash mode = %04o, want 0600", info.Mode().Perm())
	}
}

func TestOwnPrivateServiceFileRepairsTopLevelSymlinkTargetByDescriptor(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "external-server.yml")
	if err := os.WriteFile(target, []byte("server: {}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(configDir, "server.yml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	var changedInodes []uint64
	var changedModes []uint32
	originalChown, originalChmod := fchownServicePathFn, fchmodServicePathFn
	fchownServicePathFn = func(fd, _, _ int) error {
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil {
			return err
		}
		changedInodes = append(changedInodes, stat.Ino)
		return nil
	}
	fchmodServicePathFn = func(fd int, mode uint32) error {
		var stat unix.Stat_t
		if err := unix.Fstat(fd, &stat); err != nil {
			return err
		}
		changedInodes = append(changedInodes, stat.Ino)
		changedModes = append(changedModes, mode)
		return nil
	}
	t.Cleanup(func() {
		fchownServicePathFn = originalChown
		fchmodServicePathFn = originalChmod
	})
	if err := ownPrivateServiceFiles(&config.Config{ConfigDir: configDir}, 987654, 987654); err != nil {
		t.Fatalf("ownPrivateServiceFiles: %v", err)
	}
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("server.yml symlink was replaced: mode=%v", info.Mode())
	}
	targetInfo, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	targetInode := targetInfo.Sys().(*syscall.Stat_t).Ino
	if len(changedInodes) != 2 || changedInodes[0] != targetInode || changedInodes[1] != targetInode {
		t.Fatalf("repaired inodes = %v, want target inode %d for chown and chmod", changedInodes, targetInode)
	}
	if len(changedModes) != 1 || changedModes[0] != 0600 {
		t.Fatalf("repaired modes = %v, want [0600]", changedModes)
	}
}

func TestOwnPrivateServiceFileRejectsWritableTargetWhenOwnershipRepairFails(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "server.yml")
	if err := os.WriteFile(path, []byte("server: {}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	originalChown, originalChmod := fchownServicePathFn, fchmodServicePathFn
	fchownServicePathFn = func(int, int, int) error { return syscall.EPERM }
	chmodCalled := false
	fchmodServicePathFn = func(int, uint32) error {
		chmodCalled = true
		return nil
	}
	t.Cleanup(func() {
		fchownServicePathFn = originalChown
		fchmodServicePathFn = originalChmod
	})
	err := ownPrivateServiceFile(path, os.Getuid()+1, os.Getgid()+1)
	if err == nil {
		t.Fatal("expected writable config target with unrepaired owner to be rejected")
	}
	if chmodCalled {
		t.Fatal("chmod ran after ownership repair failed")
	}
}
