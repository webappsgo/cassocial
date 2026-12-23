package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConsumeWindowsUpdateAttemptRequiresPendingVersion(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, "cassocial.exe")
	if err := os.WriteFile(binary, []byte("binary"), 0700); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(filepath.Join(dataDir, "update"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := writeUpdatePending(binary, updatePendingRecord{PreviousVersion: "v1", AttemptedVersion: "v2", Attempt: "v2"}); err != nil {
		t.Fatal(err)
	}
	marker := updateMarkerPath(dataDir, "v2", ".attempt")
	if err := writeUpdateMarker(marker, "v2"); err != nil {
		t.Fatal(err)
	}
	consumed, err := consumeWindowsUpdateAttempt(binary, dataDir, "v3")
	if err != nil || consumed {
		t.Fatalf("consume mismatched version = (%v, %v), want (false, nil)", consumed, err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("mismatched attempt removed marker: %v", err)
	}
}
func TestConsumeWindowsUpdateAttemptRenamesOnce(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, "cassocial.exe")
	if err := os.WriteFile(binary, []byte("binary"), 0700); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(filepath.Join(dataDir, "update"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := writeUpdatePending(binary, updatePendingRecord{PreviousVersion: "v1", AttemptedVersion: "v2", Attempt: "v2"}); err != nil {
		t.Fatal(err)
	}
	marker := updateMarkerPath(dataDir, "v2", ".attempt")
	consumedMarker := updateMarkerPath(dataDir, "v2", ".attempt.consumed")
	if err := writeUpdateMarker(marker, "v2"); err != nil {
		t.Fatal(err)
	}
	consumed, err := consumeWindowsUpdateAttempt(binary, dataDir, "v2")
	if err != nil || !consumed {
		t.Fatalf("consume matching attempt = (%v, %v), want (true, nil)", consumed, err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("attempt marker remains after consume: %v", err)
	}
	content, err := os.ReadFile(consumedMarker)
	if err != nil || string(content) != "v2\n" {
		t.Fatalf("consumed marker content = (%q, %v), want (%q, nil)", content, err, "v2\n")
	}
	consumed, err = consumeWindowsUpdateAttempt(binary, dataDir, "v2")
	if err != nil || consumed {
		t.Fatalf("replay attempt = (%v, %v), want (false, nil)", consumed, err)
	}
}

func TestConsumeWindowsUpdateAttemptRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, "cassocial.exe")
	if err := os.WriteFile(binary, []byte("binary"), 0700); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(dataDir, 0750); err != nil {
		t.Fatal(err)
	}
	if err := writeUpdatePending(binary, updatePendingRecord{PreviousVersion: "v1", AttemptedVersion: "v2", Attempt: "v2"}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(updateMarkerPath(dataDir, "v2", ".attempt")), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(binary, updateMarkerPath(dataDir, "v2", ".attempt")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if consumed, err := consumeWindowsUpdateAttempt(binary, dataDir, "v2"); err == nil || consumed {
		t.Fatalf("consume symlink marker = (%v, %v), want error", consumed, err)
	}
}

func TestRecoverPendingUpdateFinalizesMatchingReadyMarker(t *testing.T) {
	root := t.TempDir()
	binary := filepath.Join(root, "cassocial")
	if err := os.WriteFile(binary, []byte("candidate"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binary+".previous", []byte("previous"), 0700); err != nil {
		t.Fatal(err)
	}
	dataDir := filepath.Join(root, "data")
	if err := os.MkdirAll(filepath.Join(dataDir, "update"), 0750); err != nil {
		t.Fatal(err)
	}
	if err := writeUpdatePending(binary, updatePendingRecord{PreviousVersion: "v1", AttemptedVersion: "v2"}); err != nil {
		t.Fatal(err)
	}
	if err := writeUpdateReady(dataDir, "v2"); err != nil {
		t.Fatal(err)
	}
	if err := recoverPendingUpdate(binary, dataDir, "v2", "", nil); err != nil {
		t.Fatalf("recover ready update: %v", err)
	}
	for _, path := range []string{updatePendingPath(binary), binary + ".previous", updateMarkerPath(dataDir, "v2", ".ready")} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("finalized update left %q: %v", filepath.Base(path), err)
		}
	}
}
