package service

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteBackupAtomicallyPublishesWithoutReplacing(t *testing.T) {
	directory := t.TempDir()
	destination := filepath.Join(directory, "backup.tar.gz")
	if err := writeBackupAtomically(directory, destination, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := writeBackupAtomically(directory, destination, []byte("second")); err == nil {
		t.Fatal("writeBackupAtomically replaced an existing backup")
	}
	data, err := os.ReadFile(destination)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "first" {
		t.Fatalf("existing backup contents = %q, want first", data)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("temporary backup files left behind: %v", entries)
	}
}

func TestAvailableBackupPathKeepsTimestampedNamesParseable(t *testing.T) {
	directory := t.TempDir()
	base := "cassocial_backup_2026-12-06_090000"
	if err := os.WriteFile(filepath.Join(directory, base+".tar.gz.enc"), []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	filename, _, err := availableBackupPath(directory, base, "tar.gz.enc")
	if err != nil {
		t.Fatal(err)
	}
	if filename != "cassocial_backup_2026-12-06_090001.tar.gz.enc" {
		t.Fatalf("available timestamped filename = %q", filename)
	}
	if _, ok := fullBackupFilenameDate(filename, "cassocial_backup_"); !ok {
		t.Fatalf("collision filename is not recognized as a full backup: %q", filename)
	}
}
