//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/webappsgo/cassocial/src/config"
)

func TestRecoverPendingUpdateRestoresPreviousWhenNotReady(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, "cassocial")
	if err := os.WriteFile(binary, []byte("candidate"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary+".previous", []byte("previous"), 0700); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(root, "data")
	if err := writeUpdatePending(binary, updatePendingRecord{PreviousVersion: "v1", AttemptedVersion: "v2"}); err != nil {
		t.Fatal(err)
	}
	err := recoverPendingUpdate(binary, dataDir, "v2", "", nil)
	if err == nil || !strings.Contains(err.Error(), "failed readiness") {
		t.Fatalf("recover missing ready marker = %v, want failed-readiness error", err)
	}
	content, err := os.ReadFile(binary)
	if err != nil || string(content) != "previous" {
		t.Fatalf("restored binary content = (%q, %v), want (%q, nil)", content, err, "previous")
	}
	if _, err := os.Lstat(updatePendingPath(binary)); !os.IsNotExist(err) {
		t.Errorf("rollback left pending record: %v", err)
	}
}

func TestStagedCleanupStaysOnOpenedDirectoryAfterPathReplacement(t *testing.T) {
	dataDir := t.TempDir()
	stageDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(stageDir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{".new", ".sha256", ".version"} {
		if err := os.WriteFile(filepath.Join(stageDir, "cassocial"+suffix), []byte("old"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	opened, err := openUpdateStageDirectory(dataDir)
	if err != nil {
		t.Fatalf("open update staging directory: %v", err)
	}
	defer func() { _ = opened.Close() }()
	if err := os.Rename(stageDir, filepath.Join(dataDir, "update-held")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(stageDir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{".new", ".sha256", ".version"} {
		if err := os.WriteFile(filepath.Join(stageDir, "cassocial"+suffix), []byte("replacement"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cleanupStagedUpdateAt(opened)
	for _, suffix := range []string{".new", ".sha256", ".version"} {
		path := filepath.Join(stageDir, "cassocial"+suffix)
		content, err := os.ReadFile(path)
		if err != nil || string(content) != "replacement" {
			t.Errorf("replacement staging file %q = (%q, %v), want preserved", filepath.Base(path), content, err)
		}
	}
}

func TestPendingUpdateDoesNotCleanCurrentStage(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, "cassocial")
	if err := os.WriteFile(binary, []byte("current"), 0700); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(root, "data")
	stageDir := filepath.Join(dataDir, "update")
	if err := os.MkdirAll(stageDir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"cassocial.new": "staged", "cassocial.version": "v2\n", "cassocial.sha256": "digest\n"} {
		if err := os.WriteFile(filepath.Join(stageDir, name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeUpdatePending(binary, updatePendingRecord{PreviousVersion: "v1", AttemptedVersion: "v2"}); err != nil {
		t.Fatal(err)
	}
	if applied, err := applyStagedUpdate(&config.Config{DataDir: dataDir}, binary); err == nil || !applied {
		t.Fatalf("apply with an existing pending update = (%v, %v), want (true, error)", applied, err)
	}
	for name, want := range map[string]string{"cassocial.new": "staged", "cassocial.version": "v2\n", "cassocial.sha256": "digest\n"} {
		got, err := os.ReadFile(filepath.Join(stageDir, name))
		if err != nil || string(got) != want {
			t.Errorf("stage file %s after pending update = (%q, %v), want preserved", name, got, err)
		}
	}
}

func TestStagedCleanupRemovesSymlinkWithoutFollowingIt(t *testing.T) {
	dataDir := t.TempDir()
	stageDir := filepath.Join(dataDir, "update")
	if err := os.Mkdir(stageDir, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dataDir, "target")
	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(stageDir, "cassocial.new")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	directory, err := openUpdateStageDirectory(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = directory.Close() }()
	cleanupStagedUpdateAt(directory)
	if _, err := os.Lstat(filepath.Join(stageDir, "cassocial.new")); !os.IsNotExist(err) {
		t.Fatalf("staged symlink remains after cleanup: %v", err)
	}
	content, err := os.ReadFile(target)
	if err != nil || string(content) != "keep" {
		t.Fatalf("symlink target after cleanup = (%q, %v), want preserved", content, err)
	}
}

func TestUpdateMarkerReadsAreBoundedAndRejectLinks(t *testing.T) {
	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(filepath.Join(dataDir, "update"), 0750); err != nil {
		t.Fatal(err)
	}
	marker := updateMarkerPath(dataDir, "v2", ".ready")
	if err := writeUpdateMarker(marker, "v2"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte(strings.Repeat("x", 300)), 0600); err != nil {
		t.Fatal(err)
	}
	if matched, err := updateMarkerMatches(marker, "v2"); err == nil || matched {
		t.Fatalf("oversized marker = (%v, %v), want bounded read error", matched, err)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "target")
	if err := os.WriteFile(target, []byte("v2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, marker); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if err := removeUpdateMarkerFile(marker); err == nil {
		t.Fatal("removeUpdateMarkerFile accepted a symlink")
	}
	if _, err := os.Lstat(marker); err != nil {
		t.Fatalf("symlink marker was removed after rejection: %v", err)
	}
}
