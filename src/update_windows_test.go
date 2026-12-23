//go:build windows

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestWindowsUpdateReadinessTimeoutMatchesContract(t *testing.T) {
	if windowsUpdateReadinessTimeout != 90*time.Second {
		t.Fatalf("Windows update readiness timeout = %s, want 90s", windowsUpdateReadinessTimeout)
	}
}

func TestWindowsUserUpdateArgsRemoveOnlyUpdateCommand(t *testing.T) {
	input := []string{"--config", `C:\cassocial\config`, "--update", "yes", "--port=8080", "--update=check"}
	want := []string{"--config", `C:\cassocial\config`, "--port=8080"}
	if got := windowsUserUpdateArgs(input); !reflect.DeepEqual(got, want) {
		t.Fatalf("windowsUserUpdateArgs() = %#v, want %#v", got, want)
	}
}

func TestWindowsUpdateAttemptEnvironmentReplacesExistingValue(t *testing.T) {
	got := updateAttemptEnvironment([]string{"PATH=system", "CASSOCIAL_UPDATE_ATTEMPT=old", "X=1"}, "v2")
	want := []string{"PATH=system", "X=1", "CASSOCIAL_UPDATE_ATTEMPT=v2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("updateAttemptEnvironment() = %#v, want %#v", got, want)
	}
}

func TestWindowsUpdateMarkerReadRejectsOversizedContent(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dataDir, "update"), 0750); err != nil {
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
}

func TestWindowsStagedCleanupStaysOnOpenedDirectoryAfterPathReplacement(t *testing.T) {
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
	defer opened.Close()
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
			t.Errorf("replacement stage file %q = (%q, %v), want preserved", filepath.Base(path), content, err)
		}
	}
}
