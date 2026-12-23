package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
	appPaths "github.com/webappsgo/cassocial/src/path"
	"github.com/webappsgo/cassocial/tests/testutil"
)

func TestInstallSystemdUserServiceWritesUnitAndStartsService(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("systemd user units are Linux-specific")
	}
	tempDir := testutil.ProjectRunDir(t)
	oldUnitPath := systemdUnitPath
	systemdUnitPath = filepath.Join(tempDir, "system-unit.service")
	t.Cleanup(func() { systemdUnitPath = oldUnitPath })
	t.Setenv("HOME", tempDir)
	unitPath := systemdUnitPathForCurrentUser()

	binDir := filepath.Join(tempDir, "bin")
	if err := os.MkdirAll(binDir, 0700); err != nil {
		t.Fatal(err)
	}
	commandLog := filepath.Join(tempDir, "systemctl.args")
	systemctl := "#!/bin/sh\nset -u\nprintf '%s\\n' \"$*\" >> \"$SYSTEMCTL_LOG\"\n"
	if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte(systemctl), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SYSTEMCTL_LOG", commandLog)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	cfg := &config.Config{
		ConfigDir: filepath.Join(tempDir, "config"),
		DataDir:   filepath.Join(tempDir, "data"),
		CacheDir:  filepath.Join(tempDir, "cache"),
		LogDir:    filepath.Join(tempDir, "logs"),
		BackupDir: filepath.Join(tempDir, "backups"),
	}
	if code := installSystemdUserService(cfg); code != 0 {
		t.Fatalf("installSystemdUserService returned %d", code)
	}
	info, err := os.Stat(unitPath)
	if err != nil {
		t.Fatalf("stat installed unit: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("unit permissions = %04o, want 0600", info.Mode().Perm())
	}
	unit, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"Type=simple", "--mode production", cfg.ConfigDir, cfg.DataDir} {
		if !strings.Contains(string(unit), expected) {
			t.Errorf("installed systemd unit is missing %q", expected)
		}
	}
	commands, err := os.ReadFile(commandLog)
	if err != nil {
		t.Fatalf("read systemctl arguments: %v", err)
	}
	want := strings.Join(systemctlArgsForUser(os.Geteuid() != 0, "daemon-reload"), " ") + "\n" +
		strings.Join(systemctlArgsForUser(os.Geteuid() != 0, "enable", "--now", appPaths.InternalName()), " ") + "\n"
	if string(commands) != want {
		t.Fatalf("systemctl calls = %q, want %q", commands, want)
	}
}
